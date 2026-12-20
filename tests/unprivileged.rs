mod common;

#[cfg(all(windows, target_env = "msvc", feature = "legacy-windows"))]
#[path = "../src/win7_ole32_thunk.rs"]
mod win7_ole32_thunk;

use bytes::Bytes;
use common::{TestClient, make_client, python_executable, spawn_gateway, spawn_http1_harness};
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use oauth2_mcp_gateway::config::GatewayConfig;
use oauth2_mcp_gateway::crypto::{PasswordVerifier, sha256_b64};
use oauth2_mcp_gateway::store::{PersistedState, StateStore};
use oauth2_mcp_gateway::types::{ReplyBody, bytes_body, empty_body};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use url::Url;

const OWNER_PASSWORD: &str = "unpriv-owner-correct-horse-staple-99";
const PUBLIC_URL: &str = "https://unpriv.example.com";

fn required_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("missing required env var {name}"))
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

fn pkce_pair(seed: &str) -> (String, String) {
    let verifier = format!("unpriv-pkce-verifier-{seed:0<40}");
    let challenge = sha256_b64(&verifier);
    (verifier, challenge)
}

fn extract_hidden_input(html: &str, field_name: &str) -> String {
    let marker = format!("name=\"{field_name}\" value=\"");
    let start = html.find(&marker).expect("hidden input field present") + marker.len();
    let rest = &html[start..];
    let end = rest.find('"').expect("closing quote on hidden input");
    rest[..end].to_owned()
}

fn extract_cookie_pair(headers: &HeaderMap) -> String {
    let raw = headers
        .get(header::SET_COOKIE)
        .expect("Set-Cookie header present")
        .to_str()
        .expect("ASCII Set-Cookie");
    raw.split(';').next().expect("cookie key=value").to_owned()
}

async fn send_http(
    client: &TestClient,
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
    body: ReplyBody,
) -> (StatusCode, HeaderMap, Bytes) {
    let mut builder = Request::builder().method(method).uri(url);
    let has_host = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    if !has_host {
        builder = builder.header(header::HOST, "unpriv.example.com");
    }
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let resp = client
        .request(builder.body(body).expect("build request"))
        .await
        .expect("execute HTTP request");
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect response body")
        .to_bytes();
    (status, resp_headers, bytes)
}

fn parse_json(bytes: &Bytes) -> Value {
    serde_json::from_slice(bytes).expect("valid JSON payload")
}

#[cfg(unix)]
fn current_unix_username() -> String {
    use std::ffi::CStr;
    unsafe {
        let uid = libc::geteuid();
        let pwd = libc::getpwuid(uid);
        assert!(!pwd.is_null(), "getpwuid({uid}) returned null");
        CStr::from_ptr((*pwd).pw_name)
            .to_string_lossy()
            .into_owned()
    }
}

#[cfg(unix)]
fn assert_current_identity(expected_user: &str) {
    let euid = unsafe { libc::geteuid() };
    let uid = unsafe { libc::getuid() };
    let egid = unsafe { libc::getegid() };
    let expected_uid: libc::uid_t = required_env("GATEWAY_UNPRIV_UID").parse().unwrap();
    assert_eq!(uid, expected_uid);
    assert_eq!(euid, expected_uid);
    assert_ne!(euid, 0, "effective UID must not be root");
    assert_ne!(uid, 0, "real UID must not be root");
    assert_ne!(egid, 0, "effective GID must not be root group");
    let actual_user = current_unix_username();
    assert_eq!(actual_user, expected_user, "unexpected Unix username");
}

#[cfg(windows)]
fn assert_current_identity(expected_user: &str) {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        GetTokenInformation, IsWellKnownSid, TOKEN_ELEVATION, TOKEN_GROUPS, TOKEN_QUERY,
        TOKEN_USER, TokenElevation, TokenGroups, TokenUser, WinBuiltinAdministratorsSid,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        assert_ne!(
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token),
            0,
            "OpenProcessToken failed"
        );
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 1 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elevation).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        assert_ne!(ok, 0, "GetTokenInformation(TokenElevation) failed");
        assert_eq!(
            elevation.TokenIsElevated, 0,
            "token must not be elevated (TokenIsElevated != 0)"
        );

        let mut user_len = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut user_len);
        let mut buf = vec![0usize; (user_len as usize).div_ceil(std::mem::size_of::<usize>())];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            user_len,
            &mut ret_len,
        );
        assert_ne!(ok, 0, "GetTokenInformation(TokenUser) failed");
        let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_str_ptr: *mut u16 = std::ptr::null_mut();
        assert_ne!(
            ConvertSidToStringSidW(token_user.User.Sid, &mut sid_str_ptr),
            0,
            "ConvertSidToStringSidW failed"
        );
        let mut len = 0usize;
        while *sid_str_ptr.add(len) != 0 {
            len += 1;
        }
        let sid_str = String::from_utf16_lossy(std::slice::from_raw_parts(sid_str_ptr, len));
        LocalFree(sid_str_ptr.cast());
        assert_ne!(sid_str, "S-1-5-18", "must not run as LOCAL SYSTEM");

        assert_eq!(sid_str, required_env("GATEWAY_UNPRIV_SID"));

        // TokenGroups includes deny-only entries on filtered administrator tokens.
        let mut size = 0;
        GetTokenInformation(token, TokenGroups, std::ptr::null_mut(), 0, &mut size);
        let mut groups = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
        assert_ne!(
            GetTokenInformation(
                token,
                TokenGroups,
                groups.as_mut_ptr().cast(),
                size,
                &mut ret_len
            ),
            0
        );
        let info = groups.as_ptr().cast::<TOKEN_GROUPS>();
        let entries = std::slice::from_raw_parts(
            (&raw const (*info).Groups).cast::<windows_sys::Win32::Security::SID_AND_ATTRIBUTES>(),
            (*info).GroupCount as usize,
        );
        assert!(
            !entries
                .iter()
                .any(|entry| IsWellKnownSid(entry.Sid, WinBuiltinAdministratorsSid) != 0),
            "must not be a member of BUILTIN\\Administrators"
        );
        CloseHandle(token);
    }
    let username = std::env::var("USERNAME").unwrap_or_default();
    assert!(
        username.eq_ignore_ascii_case(expected_user),
        "expected USERNAME {expected_user:?}, got {username:?}"
    );
}

#[cfg(unix)]
fn assert_state_permissions(state_path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let parent = state_path.parent().expect("state parent");
    let parent_mode = std::fs::metadata(parent).unwrap().permissions().mode() & 0o777;
    let file_mode = std::fs::metadata(state_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        parent_mode, 0o700,
        "state parent dir must be 0700, got {parent_mode:o}"
    );
    assert_eq!(
        file_mode, 0o600,
        "state file must be 0600, got {file_mode:o}"
    );
}

#[cfg(windows)]
fn assert_state_permissions(state_path: &Path) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

    const SDDL_REVISION_1: u32 = 1;
    let wide: Vec<u16> = OsStr::new(state_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let status = GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        assert_eq!(status, 0, "GetNamedSecurityInfoW failed: {status}");
        let mut sddl_ptr: *mut u16 = std::ptr::null_mut();
        let mut sddl_len = 0u32;
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
            &mut sddl_ptr,
            &mut sddl_len,
        );
        assert_ne!(
            ok, 0,
            "ConvertSecurityDescriptorToStringSecurityDescriptorW failed"
        );
        let sddl =
            String::from_utf16_lossy(std::slice::from_raw_parts(sddl_ptr, sddl_len as usize));
        LocalFree(sddl_ptr.cast());
        LocalFree(sd);
        assert!(
            sddl.contains("D:P("),
            "expected protected DACL (D:P(...)) on state.json, got {sddl}"
        );
        assert!(
            !sddl.contains(";HI)"),
            "unprivileged state.json must not require High MIC label, got {sddl}"
        );
    }
}

fn write_stdio_identity_script(dir: &Path) -> PathBuf {
    let script = r#"import json, os, sys
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {
            "protocolVersion": "2025-03-26",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "unpriv-stdio", "version": "1.0"}
        }}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "tools/call":
        if os.name == "nt":
            import subprocess
            try:
                whoami = os.path.join(
                    os.environ.get("SystemRoot", r"C:\Windows"),
                    "System32",
                    "whoami.exe",
                )
                out = subprocess.check_output([whoami, "/user", "/fo", "csv", "/nh"], stderr=subprocess.STDOUT)
                info = {"sid": out.decode("utf-8", "replace").strip().rsplit(",", 1)[-1].strip('"')}
            except Exception as exc:
                info = {"user": "", "error": repr(exc)}
        else:
            info = {"uid": os.getuid(), "euid": os.geteuid(), "gid": os.getgid()}
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {
            "content": [{"type": "text", "text": json.dumps(info)}]
        }}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif req_id is not None:
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
"#;
    let path = dir.join("unpriv_stdio.py");
    std::fs::write(&path, script).expect("write unpriv_stdio.py");
    path
}

async fn run_oauth_lifecycle(
    client: &TestClient,
    gw_addr: SocketAddr,
    seed: &str,
) -> (String, String, String) {
    let (hz_status, _, _) = send_http(
        client,
        Method::GET,
        &format!("http://{gw_addr}/healthz"),
        &[],
        empty_body(),
    )
    .await;
    assert_eq!(hz_status, StatusCode::OK);

    let redirect_uri = "http://127.0.0.1:43210/cb";
    let (reg_status, _, reg_body) = send_http(
        client,
        Method::POST,
        &format!("http://{gw_addr}/oauth/register"),
        &[("content-type", "application/json")],
        bytes_body(
            json!({
                "client_name": "unpriv-client",
                "redirect_uris": [redirect_uri],
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(reg_status, StatusCode::CREATED);
    let client_id = parse_json(&reg_body)["client_id"]
        .as_str()
        .expect("client_id")
        .to_owned();

    let (verifier, challenge) = pkce_pair(seed);
    let state = format!("state-{seed}");
    let auth_query = form_encode(&[
        ("response_type", "code"),
        ("client_id", &client_id),
        ("redirect_uri", redirect_uri),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("state", &state),
    ]);
    let (get_status, get_headers, get_body) = send_http(
        client,
        Method::GET,
        &format!("http://{gw_addr}/oauth/authorize?{auth_query}"),
        &[],
        empty_body(),
    )
    .await;
    assert_eq!(get_status, StatusCode::OK);
    let cookie_pair = extract_cookie_pair(&get_headers);
    let html = std::str::from_utf8(&get_body).expect("UTF-8 authorize HTML");
    let ar_id = extract_hidden_input(html, "ar_id");
    let csrf_token = extract_hidden_input(html, "csrf_token");

    let post_form = form_encode(&[
        ("ar_id", &ar_id),
        ("csrf_token", &csrf_token),
        ("password", OWNER_PASSWORD),
    ]);
    let (post_status, post_headers, _) = send_http(
        client,
        Method::POST,
        &format!("http://{gw_addr}/oauth/authorize"),
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &cookie_pair),
            ("origin", PUBLIC_URL),
        ],
        bytes_body(post_form),
    )
    .await;
    assert_eq!(post_status, StatusCode::SEE_OTHER);
    let location = post_headers
        .get(header::LOCATION)
        .expect("Location header")
        .to_str()
        .expect("ASCII Location");
    let parsed_loc = Url::parse(location).expect("valid redirect URI");
    let params: BTreeMap<String, String> = parsed_loc.query_pairs().into_owned().collect();
    let code = params.get("code").expect("auth code").to_owned();

    let token_form = form_encode(&[
        ("grant_type", "authorization_code"),
        ("client_id", &client_id),
        ("code", &code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", &verifier),
    ]);
    let (tok_status, _, tok_body) = send_http(
        client,
        Method::POST,
        &format!("http://{gw_addr}/oauth/token"),
        &[("content-type", "application/x-www-form-urlencoded")],
        bytes_body(token_form),
    )
    .await;
    assert_eq!(tok_status, StatusCode::OK);
    let tok_json = parse_json(&tok_body);
    let access_token = tok_json["access_token"].as_str().unwrap().to_owned();
    let refresh_token = tok_json["refresh_token"].as_str().unwrap().to_owned();

    let refresh_form = form_encode(&[
        ("grant_type", "refresh_token"),
        ("client_id", &client_id),
        ("refresh_token", &refresh_token),
    ]);
    let (ref_status, _, ref_body) = send_http(
        client,
        Method::POST,
        &format!("http://{gw_addr}/oauth/token"),
        &[("content-type", "application/x-www-form-urlencoded")],
        bytes_body(refresh_form),
    )
    .await;
    assert_eq!(ref_status, StatusCode::OK);
    let ref_json = parse_json(&ref_body);
    let new_access = ref_json["access_token"].as_str().unwrap().to_owned();
    let new_refresh = ref_json["refresh_token"].as_str().unwrap().to_owned();
    let _ = access_token;
    (client_id, new_access, new_refresh)
}

async fn revoke_token(
    client: &TestClient,
    gw_addr: SocketAddr,
    client_id: &str,
    token: &str,
    state_path: &Path,
) {
    let count_grants = || {
        let state: PersistedState =
            serde_json::from_slice(&std::fs::read(state_path).unwrap()).unwrap();
        state
            .grants
            .iter()
            .filter(|grant| grant.client_id == client_id)
            .count()
    };
    assert_eq!(count_grants(), 1);
    let revoke_form = form_encode(&[("client_id", client_id), ("token", token)]);
    let (rev_status, _, _) = send_http(
        client,
        Method::POST,
        &format!("http://{gw_addr}/oauth/revoke"),
        &[("content-type", "application/x-www-form-urlencoded")],
        bytes_body(revoke_form),
    )
    .await;
    assert_eq!(rev_status, StatusCode::OK);
    assert_eq!(count_grants(), 0);
}

#[test]
fn unprivileged_identity_contract() {
    let expected_user = required_env("GATEWAY_UNPRIV_USER");
    assert_current_identity(&expected_user);
}

#[tokio::test]
async fn unprivileged_ordinary_lifecycle() {
    let bin = required_env("GATEWAY_UNPRIV_BIN");
    let expected_user = required_env("GATEWAY_UNPRIV_USER");
    let work_dir = PathBuf::from(required_env("GATEWAY_UNPRIV_WORK_DIR"));
    assert_current_identity(&expected_user);

    // 1. CLI hash-password
    let mut hp_child = Command::new(&bin)
        .arg("hash-password")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hash-password");
    hp_child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{OWNER_PASSWORD}\n").as_bytes())
        .unwrap();
    let hp_out = hp_child.wait_with_output().expect("wait hash-password");
    assert!(
        hp_out.status.success(),
        "hash-password failed: {}",
        String::from_utf8_lossy(&hp_out.stderr)
    );
    let encoded_hash = String::from_utf8(hp_out.stdout).unwrap().trim().to_owned();
    assert!(
        encoded_hash.starts_with("pbkdf2-sha256$"),
        "unexpected hash format: {encoded_hash}"
    );

    let fast_hash = PasswordVerifier::from_plaintext_with_iterations(OWNER_PASSWORD, 10_000)
        .unwrap()
        .encode();
    let client = make_client();

    // 2. HTTP upstream + check + full OAuth lifecycle + permissions
    let (up_addr, up_cancel) = spawn_http1_harness(|_req| async {
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(bytes_body(
                json!({"jsonrpc":"2.0","id":1,"result":{"ok":true}}).to_string(),
            ))
            .unwrap()
    })
    .await;

    let http_state = work_dir.join("http-state").join("state.json");
    let http_cfg_path = work_dir.join("http-gateway.json");
    let http_cfg_json = json!({
        "listen": "127.0.0.1:0",
        "public_url": PUBLIC_URL,
        "state_path": http_state,
        "oauth": { "owner_password_hash": fast_hash },
        "upstream": {
            "transport": "http",
            "url": format!("http://{up_addr}/mcp"),
            "bearer_tokens": ["unpriv-test-token"],
        }
    });
    std::fs::write(&http_cfg_path, http_cfg_json.to_string()).unwrap();

    let check_http = Command::new(&bin)
        .args(["check", "--config"])
        .arg(&http_cfg_path)
        .output()
        .unwrap();
    assert!(
        check_http.status.success(),
        "http check failed: {}",
        String::from_utf8_lossy(&check_http.stderr)
    );

    let http_cfg = Arc::new(GatewayConfig::from_file(&http_cfg_path).unwrap());
    let (gw_addr, gw_shutdown, gw_handle) = spawn_gateway(http_cfg).await;
    let (client_id, access, refresh) = run_oauth_lifecycle(&client, gw_addr, "http").await;
    assert_state_permissions(&http_state);
    let (mcp_st, _, _) = send_http(
        &client,
        Method::POST,
        &format!("http://{gw_addr}/mcp"),
        &[
            ("content-type", "application/json"),
            ("authorization", &format!("Bearer {access}")),
        ],
        bytes_body(json!({"jsonrpc":"2.0","id":1,"method":"ping"}).to_string()),
    )
    .await;
    assert_eq!(mcp_st, StatusCode::OK);
    revoke_token(&client, gw_addr, &client_id, &refresh, &http_state).await;
    gw_shutdown.cancel();
    gw_handle.await.unwrap().unwrap();
    up_cancel.cancel();

    // 3. Stdio upstream + check + full OAuth lifecycle + child identity inheritance
    let script_path = write_stdio_identity_script(&work_dir);
    let stdio_state = work_dir.join("stdio-state").join("state.json");
    let stdio_cfg_path = work_dir.join("stdio-gateway.json");
    let stdio_cfg_json = json!({
        "listen": "127.0.0.1:0",
        "public_url": PUBLIC_URL,
        "state_path": stdio_state,
        "oauth": { "owner_password_hash": fast_hash },
        "upstream": {
            "transport": "stdio",
            "command": python_executable(),
            "args": [script_path],
        }
    });
    std::fs::write(&stdio_cfg_path, stdio_cfg_json.to_string()).unwrap();

    let check_stdio = Command::new(&bin)
        .args(["check", "--config"])
        .arg(&stdio_cfg_path)
        .output()
        .unwrap();
    assert!(
        check_stdio.status.success(),
        "stdio check failed: {}",
        String::from_utf8_lossy(&check_stdio.stderr)
    );

    let stdio_cfg = Arc::new(GatewayConfig::from_file(&stdio_cfg_path).unwrap());
    let (stdio_addr, stdio_shutdown, stdio_handle) = spawn_gateway(stdio_cfg).await;
    let (stdio_client_id, stdio_access, stdio_refresh) =
        run_oauth_lifecycle(&client, stdio_addr, "stdio").await;
    assert_state_permissions(&stdio_state);

    let (init_st, init_headers, _) = send_http(
        &client,
        Method::POST,
        &format!("http://{stdio_addr}/mcp"),
        &[
            ("content-type", "application/json"),
            ("authorization", &format!("Bearer {stdio_access}")),
        ],
        bytes_body(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "unpriv", "version": "1.0"}
                }
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(init_st, StatusCode::OK);
    let auth_header = format!("Bearer {stdio_access}");
    let mut call_headers = vec![
        ("content-type", "application/json"),
        ("authorization", auth_header.as_str()),
    ];
    let session_id = init_headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    if let Some(ref sid) = session_id {
        call_headers.push(("mcp-session-id", sid.as_str()));
    }

    let (call_st, _, call_body) = send_http(
        &client,
        Method::POST,
        &format!("http://{stdio_addr}/mcp"),
        &call_headers,
        bytes_body(
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "whoami", "arguments": {}}
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(
        call_st,
        StatusCode::OK,
        "tools/call failed: {}",
        String::from_utf8_lossy(&call_body)
    );
    let call_json = parse_json(&call_body);
    let text = call_json["result"]["content"][0]["text"].as_str().unwrap();
    let child_id: Value = serde_json::from_str(text).unwrap();
    #[cfg(unix)]
    {
        assert_eq!(
            child_id["uid"].as_u64(),
            Some(unsafe { libc::getuid() } as u64)
        );
        assert_eq!(
            child_id["euid"].as_u64(),
            Some(unsafe { libc::geteuid() } as u64)
        );
        assert_eq!(
            child_id["gid"].as_u64(),
            Some(unsafe { libc::getgid() } as u64)
        );
    }
    #[cfg(windows)]
    {
        assert_eq!(
            child_id["sid"],
            required_env("GATEWAY_UNPRIV_SID"),
            "{child_id}"
        );
    }

    revoke_token(
        &client,
        stdio_addr,
        &stdio_client_id,
        &stdio_refresh,
        &stdio_state,
    )
    .await;
    stdio_shutdown.cancel();
    stdio_handle.await.unwrap().unwrap();
}

fn assert_no_tmp_residue(dir: &Path) {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|err| panic!("cannot list {}: {err}", dir.display()));
    for entry in entries {
        let name = entry
            .unwrap_or_else(|err| panic!("cannot read entry in {}: {err}", dir.display()))
            .file_name();
        let name = name.to_string_lossy();
        assert!(
            !name.contains(".tmp.") && !name.ends_with(".lock"),
            "unexpected residue in {}: {}",
            dir.display(),
            name
        );
    }
}

#[test]
fn unprivileged_permission_denied_and_no_residue() {
    let expected_user = required_env("GATEWAY_UNPRIV_USER");
    let work_dir = PathBuf::from(required_env("GATEWAY_UNPRIV_WORK_DIR"));
    let ro_dir = PathBuf::from(required_env("GATEWAY_UNPRIV_RO_DIR"));
    let sticky_dir = PathBuf::from(required_env("GATEWAY_UNPRIV_STICKY_DIR"));
    let foreign_file = PathBuf::from(required_env("GATEWAY_UNPRIV_FOREIGN_FILE"));
    assert_current_identity(&expected_user);

    #[cfg(windows)]
    for dir in [&ro_dir, &sticky_dir] {
        let error = std::fs::File::create_new(dir.join("state.json"))
            .expect_err("the standard account must not be able to create state files here");
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{}",
            dir.display()
        );
    }

    // 1. Read-only directory
    let ro_state = ro_dir.join("state.json");
    assert!(
        StateStore::open(ro_state, 0).is_err(),
        "must reject state_path inside read-only dir"
    );
    assert_no_tmp_residue(&ro_dir);

    // 2. Sticky directory (simulating /tmp)
    let sticky_state = sticky_dir.join("state.json");
    assert!(
        StateStore::open(sticky_state, 0).is_err(),
        "must reject state_path inside sticky/foreign dir"
    );
    assert_no_tmp_residue(&sticky_dir);

    // 3. Foreign file owned by root/Administrators
    assert!(
        StateStore::open(foreign_file.clone(), 0).is_err(),
        "must reject foreign-owned state_path"
    );
    if let Some(parent) = foreign_file.parent() {
        assert_no_tmp_residue(parent);
    }

    // 4. Symlink target inside owned dir
    let sym_dir = work_dir.join("sym-test");
    std::fs::create_dir_all(&sym_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sym_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let sentinel = sym_dir.join("sentinel.json");
    let sentinel_bytes = serde_json::to_vec(&PersistedState::empty()).unwrap();
    let sym_state = sym_dir.join("state.json");
    #[cfg(unix)]
    {
        std::fs::write(&sentinel, &sentinel_bytes).unwrap();
        std::os::unix::fs::symlink(&sentinel, &sym_state).unwrap();
    }
    assert!(std::fs::symlink_metadata(&sym_state).unwrap().is_symlink());
    assert_eq!(std::fs::read(&sym_state).unwrap(), sentinel_bytes);
    StateStore::open(sentinel.clone(), 0).expect("normal state target must open");
    let error = StateStore::open(sym_state, 0).expect_err("must reject a symbolic link");
    assert!(error.contains("must not be a symbolic link"), "{error}");
    assert_eq!(std::fs::read(&sentinel).unwrap(), sentinel_bytes);
    assert_no_tmp_residue(&sym_dir);

    // 5. Multi-hardlink target inside owned dir
    let hl_dir = work_dir.join("hl-test");
    std::fs::create_dir_all(&hl_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hl_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let hl_state = hl_dir.join("state.json");
    let hl_other = hl_dir.join("other-link.json");
    std::fs::write(&hl_state, &sentinel_bytes).unwrap();
    std::fs::hard_link(&hl_state, &hl_other).unwrap();
    let error = StateStore::open(hl_state.clone(), 0).expect_err("must reject multiple hard links");
    assert!(
        error.contains("must not have multiple hard links"),
        "{error}"
    );
    assert_eq!(std::fs::read(&hl_state).unwrap(), sentinel_bytes);
    assert_eq!(std::fs::read(&hl_other).unwrap(), sentinel_bytes);
    assert_no_tmp_residue(&hl_dir);
}

//! Optional Windows 7 thunking hook for `legacy-windows` builds.

use std::env;
use std::path::Path;

fn main() {
    if env::var_os("CARGO_FEATURE_LEGACY_WINDOWS").is_none() {
        return;
    }
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    println!("cargo:rerun-if-env-changed=GATEWAY_YY_THUNKS_OBJ");

    let Some(obj) = env::var_os("GATEWAY_YY_THUNKS_OBJ").filter(|value| !value.is_empty()) else {
        return;
    };

    let path = Path::new(&obj);
    let Ok(meta) = std::fs::metadata(path) else {
        panic!("GATEWAY_YY_THUNKS_OBJ does not exist: {}", path.display());
    };
    if !meta.is_file() {
        panic!(
            "GATEWAY_YY_THUNKS_OBJ is not a regular file: {}",
            path.display()
        );
    }

    let obj_str = path.to_str().unwrap_or_else(|| {
        panic!(
            "GATEWAY_YY_THUNKS_OBJ path is not valid UTF-8: {}",
            path.display()
        )
    });

    println!("cargo:rerun-if-changed={obj_str}");
    println!("cargo:rustc-link-arg={obj_str}");
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg=/SUBSYSTEM:CONSOLE,6.01");
    }
}

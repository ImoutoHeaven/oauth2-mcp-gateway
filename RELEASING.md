# Releasing

Use SemVer. Before 1.0, bump the minor version for features or breaking changes, and the patch version for fixes alone.

1. Update `Cargo.toml` and run `cargo check` to update `Cargo.lock`. Commit both as `Release X.Y.Z`, push `main`, and ensure CI passes.
2. Create and push the annotated tag: `git tag -a vX.Y.Z -m "oauth2-mcp-gateway X.Y.Z"` then `git push origin vX.Y.Z`.
3. Pushing a `v*` tag runs `.github/workflows/release.yml`:
   - `check` (`ubuntu-24.04`) verifies that the tag matches `Cargo.toml` (`v<version>`) and that `HEAD` is on `origin/main`.
   - Seven platform jobs compile `--release --locked` binaries and package them with `scripts/ci/package-release.py`:
     - `linux-amd64` (`ubuntu-24.04`) and `linux-arm64` (`ubuntu-24.04-arm`): native static musl builds inside `rust:1.92.0-alpine3.23` containers (`.tar.gz`).
     - `macos-amd64` and `macos-arm64`: built on `macos-15` (ARM64 runner, cross-compiling `x86_64-apple-darwin`) (`.tar.gz`).
     - `windows-amd64` (`windows-latest`) and `windows-arm64` (`windows-11-arm`): native MSVC builds with `+crt-static` (`.zip`).
     - `freebsd-amd64` (`ubuntu-24.04`): cross-compiled `x86_64-unknown-freebsd` (`.tar.gz`).
   - `release` verifies all seven archives exist, generates `SHA256SUMS`, verifies the live tag commit SHA, and publishes the GitHub Release directly.

Triggering `release.yml` manually via `workflow_dispatch` runs `check`, the seven platform archive jobs, and archive/checksum verification without publishing a GitHub Release. Never move a published tag; fix a published release in a new version.

//! Stage the built WebUI where `rust-embed` can find it.
//!
//! The frontend writes `web/build/` in the repository, but `rust-embed` must
//! not depend on a path inside the source tree (a checkout without a frontend
//! build still has to compile). This script copies the directory to
//! `$OUT_DIR/web` before the crate is compiled; `src/server.rs` embeds that
//! copy.
//!
//! When `web/build` is absent the script writes a marker file instead, so the
//! folder always exists and the crate compiles. At runtime the static handler
//! sees no `index.html` and answers 503 with an explanation.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// Marker written when the frontend has not been built. The name is
/// deliberately not an asset the server would ever serve.
const MARKER: &str = "NO_WEB_BUILD";
const MARKER_TEXT: &str = "\
web/build was missing when this binary was compiled, so no WebUI is embedded.

Build the frontend and rebuild:

    pnpm -C web build
    cargo build -p sentinel

Alternatively run the server with `server.web_root` pointing at a built
web/build directory to serve the files from disk.
";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
    // crates/sentinel -> crates -> repository root.
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("crate lives two levels below the repository root");
    let web_build = repo_root.join("web").join("build");

    // Rebuild the crate when the frontend output appears or changes. Cargo
    // watches a non-existent path too, so `cargo build` after `pnpm build`
    // picks the assets up without touching Rust sources.
    println!("cargo:rerun-if-changed={}", web_build.display());

    let out_web = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR")).join("web");
    // cargo reuses OUT_DIR between builds, so stale files from a previous run
    // must go: an old index.html would otherwise be embedded next to the
    // marker.
    if out_web.exists() {
        fs::remove_dir_all(&out_web).expect("failed to clear the staged web directory");
    }
    fs::create_dir_all(&out_web).expect("failed to create the staged web directory");

    if web_build.is_dir() {
        copy_tree(&web_build, &out_web);
        println!("cargo:warning=embedding WebUI from {}", web_build.display());
    } else {
        fs::write(out_web.join(MARKER), MARKER_TEXT)
            .expect("failed to write the WebUI placeholder");
        println!(
            "cargo:warning=web/build not found; embedding a placeholder (static routes will answer 503)"
        );
    }
}

/// Copy `src` into `dst` recursively, creating directories as needed.
fn copy_tree(src: &Path, dst: &Path) {
    for entry in fs::read_dir(src).expect("failed to read the WebUI build directory") {
        let entry = entry.expect("failed to read a WebUI build entry");
        let file_type = entry
            .file_type()
            .expect("failed to stat a WebUI build entry");
        let target = dst.join(entry.file_name());
        if file_type.is_dir() {
            fs::create_dir_all(&target).expect("failed to create a staged WebUI directory");
            copy_tree(&entry.path(), &target);
        } else if file_type.is_file() {
            fs::copy(entry.path(), &target).expect("failed to copy a WebUI file");
        }
        // Symlinks are skipped on purpose: the SvelteKit build does not create
        // any, and following them could escape the build directory.
    }
}

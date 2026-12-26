use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.join("../..");
    let dist_dir = workspace_root.join("web/dist");
    let index_path = dist_dir.join("index.html");
    let app_js_path = dist_dir.join("app.js");
    let map_path = dist_dir.join("app.js.map");

    println!("cargo:rerun-if-changed={}", index_path.display());
    println!("cargo:rerun-if-changed={}", app_js_path.display());
    let git_dir = workspace_root.join(".git");
    let head_path = git_dir.join("HEAD");
    println!("cargo:rerun-if-changed={}", head_path.display());
    let packed_refs = git_dir.join("packed-refs");
    if packed_refs.exists() {
        println!("cargo:rerun-if-changed={}", packed_refs.display());
    }
    if let Ok(head_contents) = fs::read_to_string(&head_path)
        && let Some(ref_rel) = head_contents.trim().strip_prefix("ref: ")
    {
        println!("cargo:rerun-if-changed={}", git_dir.join(ref_rel).display());
    }

    let git_hash = Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .current_dir(&workspace_root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=NC_GIT_HASH={git_hash}");

    let profile = env::var("PROFILE").unwrap_or_else(|_| "unknown".to_string());
    println!("cargo:rustc-env=NC_BUILD_PROFILE={profile}");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let embedded_rs = out_dir.join("embedded_ui.rs");

    let code = if index_path.exists() && app_js_path.exists() {
        let idx = index_path.canonicalize().unwrap_or(index_path);
        let js = app_js_path.canonicalize().unwrap_or(app_js_path);
        let idx_str = format!("{:?}", idx.to_string_lossy());
        let js_str = format!("{:?}", js.to_string_lossy());
        let map_opt = if map_path.exists() {
            let m = map_path.canonicalize().unwrap_or(map_path);
            format!(
                "pub const APP_JS_MAP: Option<&[u8]> = Some(include_bytes!({:?}));",
                m.to_string_lossy()
            )
        } else {
            "pub const APP_JS_MAP: Option<&[u8]> = None;".to_string()
        };
        format!(
            "pub const HAS_EMBEDDED_UI: bool = true;\n\
             pub const INDEX_HTML: &[u8] = include_bytes!({idx_str});\n\
             pub const APP_JS: &[u8] = include_bytes!({js_str});\n\
             {map_opt}\n"
        )
    } else {
        "pub const HAS_EMBEDDED_UI: bool = false;\n\
         pub const INDEX_HTML: &[u8] = b\"<!doctype html><html><body style='font-family:sans-serif;background:#0b0f17;color:#f8fafc;padding:24px'><h1>NetChronos UI Not Embedded</h1><p>This binary was built without <code>web/dist</code>. Build the web UI first:</p><pre>cd web &amp;&amp; npm ci &amp;&amp; npm run build</pre><p>Or start with <code>--ui-dir path/to/web/dist</code>. JSON/binary endpoints under <code>/api/v1/*</code> remain active.</p></body></html>\";\n\
         pub const APP_JS: &[u8] = b\"console.warn('web/dist not embedded');\";\n\
         pub const APP_JS_MAP: Option<&[u8]> = None;\n"
            .to_string()
    };

    fs::write(embedded_rs, code).expect("write OUT_DIR/embedded_ui.rs");
}

// Only the shipped desktop application requests elevation. Tests run as the caller.
fn main() {
    if std::env::var("TARGET").as_deref() == Ok("x86_64-pc-windows-msvc") {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("app.manifest");
        println!("cargo:rerun-if-changed=app.manifest");
        for arg in [
            "/MANIFEST:EMBED".to_string(),
            "/MANIFESTUAC:NO".to_string(),
            format!("/MANIFESTINPUT:{}", manifest.display()),
        ] {
            println!("cargo:rustc-link-arg-bin=x2shell-check={arg}");
        }
    }
}

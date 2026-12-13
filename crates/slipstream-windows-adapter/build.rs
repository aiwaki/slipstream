fn main() {
    println!("cargo:rerun-if-changed=src/bin/status/status.manifest");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        // Common Controls v6 is needed only by the diagnostic dialog, never the service.
        let manifest =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/bin/status/status.manifest");
        println!("cargo:rustc-link-arg-bin=slipstream-windows-status=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bin=slipstream-windows-status=/MANIFESTINPUT:{}",
            manifest.display()
        );
    }
}

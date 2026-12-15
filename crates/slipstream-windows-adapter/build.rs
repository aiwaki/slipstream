fn main() {
    if std::env::var_os("CARGO_FEATURE_BROWSER_PREVIEW").is_some() {
        // Embed only the shared, fixed browser proof. Never package or
        // execute the PowerShell trial driver in the browser client.
        let path = "../../scripts/windows-preview/test_adaptive_edge.ps1";
        println!("cargo:rerun-if-changed={path}");
        let script = std::fs::read_to_string(path).expect("missing gallery fixture");
        let (_, body) = script.split_once("<script>").expect("missing Edge proof");
        let (js, rest) = body.split_once("</script>").expect("unfinished Edge proof");
        assert!(!rest.contains("<script>") && !js.contains("<script>"));
        let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
        std::fs::write(out.join("discord-gallery.js"), js).expect("write gallery fixture");
    }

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

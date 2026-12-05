fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS");
    if target_os.as_deref() == Ok("macos") {
        let source = "src/process/macos_sockets.c";
        println!("cargo:rerun-if-changed={source}");
        cc::Build::new().file(source).compile("billow_macos_sockets");
    }
    if target_os.as_deref() == Ok("linux") {
        let source = "src/process/linux_sockets.c";
        println!("cargo:rerun-if-changed={source}");
        cc::Build::new().file(source).compile("billow_linux_sockets");
    }
    if matches!(target_os.as_deref(), Ok("ios" | "macos"))
        && std::env::var_os("CARGO_FEATURE_IOS_VPN").is_some()
    {
        let source = "src/process/apple_memory.c";
        println!("cargo:rerun-if-changed={source}");
        cc::Build::new().file(source).compile("billow_apple_memory");
    }
}

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|environment| environment == "msvc") {
        println!("cargo::rustc-link-arg-bins=/DELAYLOAD:wpcap.dll");
        println!("cargo::rustc-link-arg-bins=delayimp.lib");
    }
}

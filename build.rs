use std::{env, path::PathBuf};
fn main() {
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo manifest dir"));
        let resource = root.join("src/assets/iocdesk-icon.res");
        println!("cargo:rerun-if-changed={}", resource.display());
        println!("cargo:rustc-link-arg-bin=iocdesk={}", resource.display());
        if env::var_os("CARGO_FEATURE_GUI").is_some() {
            println!("cargo:rustc-link-arg-bin=iocdesk-desktop={}", resource.display());
        }
    }
}

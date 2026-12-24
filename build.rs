use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/solusveil.ico");
    println!("cargo:rerun-if-changed=assets/solusveil.rc");
    println!("cargo:rerun-if-changed=assets/icon_64.rgba");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let res_path = out_dir.join("solusveil.res");

    // Compile Windows resource (.rc -> .res) using Windows SDK rc.exe if available
    let status = Command::new("rc.exe")
        .args([
            "/nologo",
            "/fo",
            res_path.to_str().unwrap(),
            "assets/solusveil.rc",
        ])
        .status();

    if let Ok(s) = status {
        if s.success() && res_path.is_file() {
            println!("cargo:rustc-link-arg-bins={}", res_path.display());
        }
    }
}

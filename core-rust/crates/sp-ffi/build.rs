use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let cpp_build_dir = manifest_dir
        .join("..")
        .join("..")
        .join("..")
        .join("core-cpp")
        .join("build");

    let canonical = cpp_build_dir
        .canonicalize()
        .unwrap_or_else(|_| cpp_build_dir.clone());

    println!("cargo:rustc-link-search=native={}", canonical.display());
    println!("cargo:rustc-link-lib=static=silent_pulse_core");

    // Link C++ standard library (GNU MinGW-w64 on Windows & GCC on Linux)
    if cfg!(target_os = "macos") {
        println!("cargo:rustc-link-lib=c++");
    } else if !cfg!(target_env = "msvc") {
        println!("cargo:rustc-link-lib=stdc++");
    }

    println!(
        "cargo:rerun-if-changed={}",
        canonical.join("libsilent_pulse_core.a").display()
    );
}

fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    let mut build = cc::Build::new();
    build.cpp(true).file("shim.cc").include("vendor");
    if target_env == "msvc" {
        build.flag("/std:c++14").flag("/EHsc").flag("/W4");
    } else {
        build
            .flag_if_supported("-std=c++14")
            .flag_if_supported("-Wno-unused-parameter");
    }
    build.compile("cdmshim");

    // dlopen/dlsym live in libdl on Linux; on macOS/BSDs they are in libc.
    if target_os == "linux" {
        println!("cargo:rustc-link-lib=dylib=dl");
    }
    println!("cargo:rerun-if-changed=shim.cc");
    println!("cargo:rerun-if-changed=vendor/content_decryption_module.h");
    println!("cargo:rerun-if-changed=build.rs");
}

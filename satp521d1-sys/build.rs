//! Compiles the vendored libsatp521d1 (see depend/libsatp521d1/REVISION).

fn main() {
    let root = "depend/libsatp521d1";
    let mut build = cc::Build::new();
    build
        .include(format!("{root}/src"))
        .include(format!("{root}/secp256k1/src"))
        .include(format!("{root}/include"))
        .define("ECMULT_WINDOW_SIZE", "15")
        .define("ENABLE_MODULE_ECDH", None)
        .define("ENABLE_MODULE_EXTRAKEYS", None)
        .define("ENABLE_MODULE_SCHNORRSIG", None)
        .define("ENABLE_MODULE_MUSIG", None)
        .flag_if_supported("-Wno-unused-function")
        .flag_if_supported("-Wno-long-long")
        .warnings(false);
    for file in [
        "satp521d1.c",
        "precomputed_ecmult_satp521d1.c",
        "precomputed_ecmult_gen_satp521d1.c",
    ] {
        build.file(format!("{root}/src/{file}"));
    }
    build.compile("satp521d1");
    println!("cargo:rerun-if-changed={root}");
    println!(
        "cargo:include={}/{root}/include",
        std::env::var("CARGO_MANIFEST_DIR").unwrap()
    );
}

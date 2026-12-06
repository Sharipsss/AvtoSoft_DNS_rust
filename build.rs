fn main() {
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=assets/avtosoft.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile_for("app.rc", ["avtosoft-dns"], embed_resource::NONE)
            .manifest_required()
            .expect("compile AvtoSoft Windows icon resource");
        let manifest = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("app.manifest");
        println!("cargo:rustc-link-arg-bin=avtosoft-dns=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bin=avtosoft-dns=/MANIFESTUAC:NO");
        println!(
            "cargo:rustc-link-arg-bin=avtosoft-dns=/MANIFESTINPUT:{}",
            manifest.display()
        );
    }
}

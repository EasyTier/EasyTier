fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    // Windows refuses to start a 32-bit program with "install" in its name from
    // an unprivileged shell, unless its manifest states that this is fine. The
    // installer asks for administrator rights by itself.
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        embed_manifest::embed_manifest(embed_manifest::new_manifest("EasyTier.Installer"))
            .expect("failed to embed the Windows manifest");
    }
}

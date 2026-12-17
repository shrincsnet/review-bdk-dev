//! Guards against `include`/`exclude` lists in the manifest that could hide
//! generated files from Cargo's package file set.

#[test]
fn manifest_has_no_include_or_exclude_lists() {
    let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .expect("read Cargo.toml");
    for line in manifest.lines() {
        let key = line.trim_start().split('=').next().unwrap_or("").trim();
        assert!(
            key != "include" && key != "exclude",
            "unexpected `{key}` list in Cargo.toml; it could hide generated files"
        );
    }
}

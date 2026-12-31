use super::*;

#[test]
fn container_paths_are_rooted_and_explicit_local_paths_can_have_colons() -> anyhow::Result<()> {
    for arg in ["demo:/tmp/example", "demo:tmp/example"] {
        let Operand::Container("demo", path) = operand(Path::new(arg))? else {
            panic!("Expected a container path");
        };
        assert_eq!(path, GuestCopyPathBuf::rooted(OsStr::new("/tmp/example")));
    }
    for arg in ["./name:with:colon", "/tmp/a:b", "dir/a:b"] {
        assert!(matches!(operand(Path::new(arg))?, Operand::Local(_)));
    }
    for arg in ["", "demo:", ":path", "-"] {
        assert!(operand(Path::new(arg)).is_err());
    }
    Ok(())
}

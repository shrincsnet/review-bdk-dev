//! Tests for the atomic writer used by the `p2mr_signet` example for `last-spend.hex`.

#[path = "../examples/p2mr_signet_util/atomic_write.rs"]
mod atomic_write;

use atomic_write::write_atomic;

#[test]
fn writes_new_file_and_leaves_no_temp_file() {
    let dir = tempfile::tempdir().unwrap();
    write_atomic(dir.path(), "last-spend.hex", "abcd").unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.path().join("last-spend.hex")).unwrap(),
        "abcd"
    );
    assert!(!dir.path().join("last-spend.hex.tmp").exists());
}

#[test]
fn replaces_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("last-spend.hex"), "old").unwrap();
    write_atomic(dir.path(), "last-spend.hex", "new").unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.path().join("last-spend.hex")).unwrap(),
        "new"
    );
}

#[test]
fn replaces_stale_temp_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("last-spend.hex.tmp"), "partial").unwrap();
    write_atomic(dir.path(), "last-spend.hex", "full").unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.path().join("last-spend.hex")).unwrap(),
        "full"
    );
    assert!(!dir.path().join("last-spend.hex.tmp").exists());
}

#[test]
fn failed_write_keeps_old_file() {
    let dir = tempfile::tempdir().unwrap();
    // A directory at the destination makes the rename fail.
    std::fs::create_dir(dir.path().join("last-spend.hex")).unwrap();
    let err = write_atomic(dir.path(), "last-spend.hex", "new").unwrap_err();
    assert!(err.to_string().contains("last-spend.hex"));
    assert!(dir.path().join("last-spend.hex").is_dir());
    assert!(!dir.path().join("last-spend.hex.tmp").exists());
}

#[cfg(unix)]
#[test]
fn does_not_follow_symlink_at_destination() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("victim");
    std::fs::write(&target, "precious").unwrap();
    let link = dir.path().join("last-spend.hex");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    write_atomic(dir.path(), "last-spend.hex", "hex").unwrap();

    assert_eq!(std::fs::read_to_string(&target).unwrap(), "precious");
    assert!(!std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    assert_eq!(std::fs::read_to_string(&link).unwrap(), "hex");
}

#[cfg(unix)]
#[test]
fn does_not_follow_symlink_at_temp_path() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("victim");
    std::fs::write(&target, "precious").unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join("last-spend.hex.tmp")).unwrap();

    write_atomic(dir.path(), "last-spend.hex", "hex").unwrap();

    assert_eq!(std::fs::read_to_string(&target).unwrap(), "precious");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("last-spend.hex")).unwrap(),
        "hex"
    );
}

#[cfg(unix)]
#[test]
fn does_not_create_dangling_symlink_target() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("elsewhere");
    std::os::unix::fs::symlink(&target, dir.path().join("last-spend.hex")).unwrap();

    write_atomic(dir.path(), "last-spend.hex", "hex").unwrap();

    assert!(!target.exists());
}

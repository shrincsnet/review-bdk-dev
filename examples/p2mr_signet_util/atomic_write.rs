//! Crash-safe writing of a small file, used for `last-spend.hex`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

/// Opens a brand new file. `create_new` makes the open fail if anything already exists at the
/// path, including a symbolic link (dangling or not), so a link is never followed.
fn create_new(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// Writes `contents` to `<dir>/<name>` through a synced temporary file in the same directory and
/// a rename, then syncs the directory.
///
/// The old file stays untouched until the new one is complete. If `<dir>/<name>` is a symbolic
/// link, the link itself is replaced and its target is left alone. A leftover temporary file from
/// an earlier crash is removed first (a link is removed, not followed).
pub fn write_atomic(dir: &Path, name: &str, contents: &str) -> io::Result<()> {
    let dest = dir.join(name);
    let tmp = dir.join(format!("{name}.tmp"));

    let created = match create_new(&tmp) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            fs::remove_file(&tmp)?;
            create_new(&tmp)
        }
        other => other,
    };
    let mut file = created.map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("cannot create {}: {e}", tmp.display()),
        )
    })?;

    let result = file
        .write_all(contents.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    let result = result.and_then(|()| fs::rename(&tmp, &dest));
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(io::Error::new(
            e.kind(),
            format!("cannot write {}: {e}", dest.display()),
        ));
    }

    // Make the rename itself durable.
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

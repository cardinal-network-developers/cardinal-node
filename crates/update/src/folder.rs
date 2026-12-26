//! The folder the files are shown in, while they are not: the service keeps
//! it read-only then, so that nothing is saved where no other device gets it
//! (`cardinald`'s `fs/bare.rs`). It is made writable again where that
//! service goes, or an older one takes its place, which could not mount
//! there.

use std::io;
use std::path::{Path, PathBuf};

/// The service's note of which folder that is, in the data directory: its
/// path, and nothing else.
pub const NOTE: &str = "closed-folder";

/// The folder noted in `note`.
pub fn noted(note: &Path) -> Option<PathBuf> {
    let path = std::fs::read(note).ok()?;
    #[cfg(unix)]
    let path = <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(path);
    #[cfg(not(unix))]
    let path = String::from_utf8(path).ok()?;
    Some(path.into())
}

/// Makes `folder` writable for its owner, if nothing is mounted there: what
/// is seen there then is not the folder. One that is gone is as good.
#[cfg(unix)]
pub fn make_writable(folder: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let here = match folder.metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        here => here?,
    };
    let above = folder.parent().map(Path::metadata).transpose()?;
    if above.is_some_and(|a| a.dev() != here.dev()) {
        return Err(io::Error::other("something is mounted there"));
    }
    let mode = (here.permissions().mode() & 0o7777) | 0o200;
    std::fs::set_permissions(folder, PermissionsExt::from_mode(mode))
}

/// There is no such folder on other systems.
#[cfg(not(unix))]
pub fn make_writable(_: &Path) -> io::Result<()> {
    Ok(())
}

/// Makes the folder noted in `data_dir` writable, once the service has
/// stopped, and drops the note. Fails with the folder, where it cannot.
pub(crate) fn open_again(data_dir: &Path) -> Result<(), PathBuf> {
    let note = data_dir.join(NOTE);
    let Some(folder) = noted(&note) else {
        return Ok(());
    };
    if make_writable(&folder).is_err() {
        return Err(folder);
    }
    let _ = std::fs::remove_file(note);
    Ok(())
}

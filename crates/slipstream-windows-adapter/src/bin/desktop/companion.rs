//! Fixed private x64 add-on, alongside the per-user app directory. No
//! executable or configuration path crosses the elevation boundary.
use std::{
    io,
    path::{Path, PathBuf},
};

pub(crate) const PORT: u16 = 9954;

pub(crate) fn executable(app_dir: &Path) -> io::Result<PathBuf> {
    let parent = app_dir.parent().ok_or(io::ErrorKind::InvalidInput)?;
    Ok(parent
        .join("Slipstream Geph Private")
        .join("geph5-client.exe"))
}

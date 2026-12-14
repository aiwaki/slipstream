//! Directory pinning shared by Wintun admission and x64 packet staging.
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, Prefix};
use windows_sys::Win32::Storage::FileSystem::{
    GetDriveTypeW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

// Deny rename/delete of every ancestor while the verified DLL handle is
// alive. A fixed local drive and plain directories are required for an
// elevated load. The collector itself retains a read-only DLL handle.
pub(crate) fn pin_directories(path: &Path) -> io::Result<Vec<File>> {
    let bad_path = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Wintun requires an absolute local path with no junctions",
        )
    };
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(bad_path());
    };
    let (Prefix::Disk(drive) | Prefix::VerbatimDisk(drive)) = prefix.kind() else {
        return Err(bad_path());
    };
    if components.next() != Some(Component::RootDir) {
        return Err(bad_path());
    }
    let root = [u16::from(drive), b':' as u16, b'\\' as u16, 0];
    const DRIVE_FIXED: u32 = 3;
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
        return Err(bad_path());
    }
    let mut current = prefix.as_os_str().to_os_string();
    current.push("\\");
    let mut current = std::path::PathBuf::from(current);
    let mut files = Vec::new();
    for component in components {
        let Component::Normal(name) = component else {
            return Err(bad_path());
        };
        current.push(name);
        let file = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&current)?;
        let metadata = file.metadata()?;
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(bad_path());
        }
        files.push(file);
    }
    Ok(files)
}

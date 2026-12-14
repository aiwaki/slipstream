//! Only pinned bytes enter a fresh, administrator-only working directory.
//! The source directory is never a DLL search path for the child.
use crate::wintun::pin_directories;
use slipstream_windows_adapter::packet_adapter::open_lab_dependency;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use windows_sys::Win32::{
    Foundation::LocalFree,
    Globalization::lstrlenW,
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{CreateDirectoryW, GetVolumeInformationW},
    System::{Com::CoTaskMemFree, SystemServices::FILE_PERSISTENT_ACLS},
    UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath},
};

pub(crate) struct Stage {
    files: &'static [(&'static str, u64, &'static str)],
    path: PathBuf,
    parent: Vec<File>,
    locks: Vec<File>,
    created: usize,
}

fn private_dir(path: &Path) -> io::Result<()> {
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    if path.len() > 200 || path.get(1) != Some(&58) || path.contains(&32) {
        return Err(io::Error::other(
            "Lab requires a short local ProgramData path without spaces",
        ));
    }
    let mut flags = 0;
    let root = [path[0], 58, 92, 0];
    if unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            null_mut(),
            0,
        )
    } == 0
        || flags & FILE_PERSISTENT_ACLS == 0
    {
        return Err(io::Error::other("ProgramData requires persistent ACLs"));
    }
    let mut security = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        ..Default::default()
    };
    let acl = windows_sys::core::w!("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    // The DACL and owner apply atomically on creation. Never reuse a directory.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            acl,
            SDDL_REVISION_1,
            &mut security.lpSecurityDescriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let made = unsafe { CreateDirectoryW(path.as_ptr(), &security) };
    let error = io::Error::last_os_error();
    unsafe {
        LocalFree(security.lpSecurityDescriptor);
    }
    if made == 0 {
        return Err(error);
    }
    Ok(())
}

impl Stage {
    pub(crate) fn prepare(
        dir: &Path,
        folder: &str,
        files: &'static [(&'static str, u64, &'static str)],
    ) -> io::Result<Self> {
        let input = dir.join(folder);
        let _source = pin_directories(&input)?;
        let mut raw = null_mut();
        let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, null_mut(), &mut raw) };
        if hr < 0 || raw.is_null() {
            unsafe {
                CoTaskMemFree(raw.cast());
            }
            return Err(io::Error::other("ProgramData unavailable"));
        }
        let parent = unsafe {
            let path = OsString::from_wide(std::slice::from_raw_parts(raw, lstrlenW(raw) as usize));
            CoTaskMemFree(raw.cast());
            PathBuf::from(path)
        };
        let pins = pin_directories(&parent)?;
        let nonce = getrandom::u64().map_err(|_| io::Error::other("Lab randomness unavailable"))?;
        let path = parent.join(format!("SlipstreamCheck-{nonce:016x}"));
        private_dir(&path)?;
        let mut stage = Stage {
            files,
            path,
            parent: pins,
            locks: Vec::new(),
            created: 0,
        };
        stage.locks = pin_directories(&stage.path)?;
        for &(name, len, digest) in files {
            let mut from = open_lab_dependency(&input.join(name), len, digest)?;
            let target = stage.path.join(name);
            let mut to = File::create_new(&target)?;
            stage.created += 1;
            if io::copy(&mut from, &mut to)? != len {
                return Err(io::Error::other("Short lab file"));
            }
            drop(to);
            stage.locks.push(open_lab_dependency(&target, len, digest)?);
        }
        Ok(stage)
    }
    pub(crate) fn dir(&self) -> &Path {
        &self.path
    }
    fn cleanup(&mut self) -> io::Result<()> {
        self.locks.clear();
        while self.created > 0 {
            let file = self.path.join(self.files[self.created - 1].0);
            crate::release_image(|| fs::remove_file(&file))?;
            self.created -= 1;
        }
        if !self.parent.is_empty() {
            fs::remove_dir(&self.path)?;
            self.parent.clear();
        }
        Ok(())
    }
    pub(crate) fn close(mut self) -> io::Result<()> {
        self.cleanup()
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        if let Err(e) = self.cleanup() {
            let _ = writeln!(
                io::stderr(),
                "Lab files remain at {} ({e})",
                self.path.display()
            );
        }
    }
}

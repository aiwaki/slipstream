//! Only pinned bytes enter a fresh, administrator-only working directory.
//! The source directory is never a DLL search path for the child.
use crate::wintun::pin_directories;
use slipstream_windows_adapter::packet_adapter::open_lab_dependency;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io;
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

const FILES: [(&str, u64, &str); 5] = [
    (
        "winws.exe",
        203776,
        "affb4f69d2ea302a7abccd5325d81826e140ddae014f1e070bc4a6c0dd555188",
    ),
    (
        "WinDivert.dll",
        47616,
        "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2",
    ),
    (
        "cygwin1.dll",
        2954293,
        "103104a52e5293ce418944725df19e2bf81ad9269b9a120d71d39028e821499b",
    ),
    (
        "WinDivert64.sys",
        94144,
        "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
    ),
    (
        "tls_clienthello_max_ru.bin",
        664,
        "4ee0870abe0a0128600b0095189987ba1d210dae8bf963bc725aff49cf922624",
    ),
];

pub(super) struct Stage {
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
    pub(super) fn new(dir: &Path) -> io::Result<Self> {
        let input = dir.join("packet-lab");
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
            path,
            parent: pins,
            locks: Vec::new(),
            created: 0,
        };
        stage.locks = pin_directories(&stage.path)?;
        for (name, len, digest) in FILES {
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
    pub(super) fn dir(&self) -> &Path {
        &self.path
    }
    fn cleanup(&mut self) -> io::Result<()> {
        self.locks.clear();
        while self.created > 0 {
            let file = self.path.join(FILES[self.created - 1].0);
            super::release_image(|| fs::remove_file(&file))?;
            self.created -= 1;
        }
        if !self.parent.is_empty() {
            fs::remove_dir(&self.path)?;
            self.parent.clear();
        }
        Ok(())
    }
    pub(super) fn close(mut self) -> io::Result<()> {
        self.cleanup()
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        if let Err(e) = self.cleanup() {
            eprintln!("Lab files remain at {} ({e})", self.path.display());
        }
    }
}

// Only reads pinned fixtures next to this test binary. The driver module
// is not linked in tests, and none of the copied executables are launched.
#[cfg(test)]
#[test]
#[ignore = "requires a disposable Windows guest and the pinned packet-lab folder"]
fn stage_and_release_verified_files_without_activation() -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().unwrap();
    for explicit_close in [true, false] {
        let stage = Stage::new(dir)?;
        let path = stage.dir().to_owned();
        assert_eq!(fs::read_dir(&path)?.count(), FILES.len());
        if explicit_close {
            stage.close()?;
        } else {
            drop(stage);
        }
        assert!(!path.try_exists()?);
    }

    // Exercise rollback after the first four files were staged. Modify
    // only a disposable copy of the last file and preserve its length.
    let scratch = dir.join(format!("test-input-{:016x}", getrandom::u64().unwrap()));
    fs::create_dir(&scratch)?;
    let rejected = (|| -> io::Result<bool> {
        let input = scratch.join("packet-lab");
        fs::create_dir(&input)?;
        for (name, _, _) in FILES {
            fs::copy(dir.join("packet-lab").join(name), input.join(name))?;
        }
        let (last, length, _) = FILES.last().unwrap();
        fs::write(input.join(last), vec![0; *length as usize])?;
        Ok(matches!(Stage::new(&scratch), Err(e)
            if e.to_string() == "Unexpected lab dependency hash or length"))
    })();
    fs::remove_dir_all(&scratch)?;
    assert!(rejected?);
    Ok(())
}

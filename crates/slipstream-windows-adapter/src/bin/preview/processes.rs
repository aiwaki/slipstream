//! A bounded snapshot shared by the tray and the two foreground helpers.
use std::{
    collections::HashMap,
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

#[cfg(any(
    feature = "desktop",
    all(feature = "media-engine", target_arch = "x86_64")
))]
pub(crate) fn named(entry: &PROCESSENTRY32W, expected: &str) -> bool {
    let name = &entry.szExeFile;
    name.get(expected.len()) == Some(&0)
        && name
            .iter()
            .zip(expected.bytes())
            .all(|(&wide, byte)| u8::try_from(wide).is_ok_and(|c| c.eq_ignore_ascii_case(&byte)))
}

pub(crate) fn parents(mut visit: impl FnMut(&PROCESSENTRY32W)) -> Option<HashMap<u32, u32>> {
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return None;
    }
    // Own and close the snapshot even on an incomplete enumeration.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) } == 0 {
        return None;
    }
    let mut map = HashMap::new();
    loop {
        visit(&entry);
        if map.len() >= 16_384
            || map
                .insert(entry.th32ProcessID, entry.th32ParentProcessID)
                .is_some()
        {
            return None;
        }
        if unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) } == 0 {
            return (unsafe { GetLastError() } == ERROR_NO_MORE_FILES).then_some(map);
        }
    }
}

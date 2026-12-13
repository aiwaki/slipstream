//! Windows ABI from the pinned 0.14.1 api/wintun.h. No static import:
//! verification must complete before mapping executable code.
use slipstream_windows_adapter::packet_adapter::{
    collect_windows_packet_adapter_artifact, WindowsCollectedPacketAdapterAdmission,
    WindowsPacketAdapterArchitecture,
};
use std::ffi::{c_void, CStr};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, Prefix};
use std::ptr;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Storage::FileSystem::{
    GetDriveTypeW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

pub(super) type Handle = *mut c_void;

pub(super) struct Api {
    pub create: unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> Handle,
    pub close: unsafe extern "system" fn(Handle),
    pub luid: unsafe extern "system" fn(Handle, *mut NET_LUID_LH),
    pub start: unsafe extern "system" fn(Handle, u32) -> Handle,
    pub end: unsafe extern "system" fn(Handle),
    pub receive: unsafe extern "system" fn(Handle, *mut u32) -> *mut u8,
    pub release: unsafe extern "system" fn(Handle, *const u8),
    pub allocate: unsafe extern "system" fn(Handle, u32) -> *mut u8,
    pub send: unsafe extern "system" fn(Handle, *const u8),
    _module: Module,
    _pinned: Pinned,
}

struct Module(HMODULE);

impl Drop for Module {
    fn drop(&mut self) {
        // SAFETY: owns one reference from LoadLibraryExW, all users gone.
        unsafe { FreeLibrary(self.0) };
    }
}

impl Module {
    // SAFETY: caller must supply the exact signature from the Wintun header.
    unsafe fn symbol<T: Copy>(&self, name: &CStr) -> io::Result<T> {
        let address = unsafe { GetProcAddress(self.0, name.as_ptr().cast()) }
            .ok_or_else(io::Error::last_os_error)?;
        Ok(unsafe { std::mem::transmute_copy(&address) })
    }
}

pub(super) struct Pinned {
    admission: WindowsCollectedPacketAdapterAdmission,
    _directories: Vec<File>,
}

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

pub(super) fn admit(path: &Path) -> io::Result<Pinned> {
    use windows_sys::Win32::System::SystemInformation::IMAGE_FILE_MACHINE_UNKNOWN;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, IsWow64Process2};
    let mut machine = IMAGE_FILE_MACHINE_UNKNOWN;
    if unsafe { IsWow64Process2(GetCurrentProcess(), &mut machine, ptr::null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if machine != IMAGE_FILE_MACHINE_UNKNOWN {
        return Err(io::Error::other(
            "Use a native build matching the Windows architecture",
        ));
    }
    #[cfg(target_arch = "aarch64")]
    let arch = WindowsPacketAdapterArchitecture::Arm64;
    #[cfg(target_arch = "x86_64")]
    let arch = WindowsPacketAdapterArchitecture::Amd64;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    compile_error!("Wintun preview requires native AMD64 or ARM64 Windows");

    let directories = pin_directories(path)?;
    let artifact = collect_windows_packet_adapter_artifact(
        arch,
        &path.join("wintun-0.14.1.zip"),
        &path.join("LICENSE.txt"),
        &path.join("wintun.dll"),
    )
    .map_err(|e| io::Error::other(format!("collect Wintun: {e:?}")))?;
    let admission = artifact
        .admit()
        .map_err(|e| io::Error::other(format!("admit Wintun: {e:?}")))?;
    Ok(Pinned {
        admission,
        _directories: directories,
    })
}

impl Api {
    pub(super) fn load(pinned: Pinned) -> io::Result<Self> {
        let base: Vec<u16> = "wintun.dll\0".encode_utf16().collect();
        if !unsafe { GetModuleHandleW(base.as_ptr()) }.is_null() {
            return Err(io::Error::other("Wintun already loaded in this process"));
        }
        let path: Vec<u16> = pinned
            .admission
            .dll_path()
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        // SAFETY: the absolute file and all ancestor directories remain pinned.
        // Resolve its dependencies from System32, not the working directory.
        let module =
            unsafe { LoadLibraryExW(path.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        let module = Module(module);
        // SAFETY: signatures above match the tagged Wintun 0.14.1 header.
        unsafe {
            Ok(Self {
                create: module.symbol(c"WintunCreateAdapter")?,
                close: module.symbol(c"WintunCloseAdapter")?,
                luid: module.symbol(c"WintunGetAdapterLUID")?,
                start: module.symbol(c"WintunStartSession")?,
                end: module.symbol(c"WintunEndSession")?,
                receive: module.symbol(c"WintunReceivePacket")?,
                release: module.symbol(c"WintunReleaseReceivePacket")?,
                allocate: module.symbol(c"WintunAllocateSendPacket")?,
                send: module.symbol(c"WintunSendPacket")?,
                _module: module,
                _pinned: pinned,
            })
        }
    }
}

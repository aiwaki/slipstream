//! Read-only IP Helper primitives shared by the tray and the elevated owner.
//! An exact alias can veto a launch. It never grants ownership of a device.
use std::io;

pub(crate) const ADAPTER_PREFIX: &str = "Slipstream-";

#[cfg(any(
    test,
    feature = "desktop",
    all(feature = "media-engine", target_arch = "x86_64")
))]
pub(crate) fn preview_link(
    row: &windows_sys::Win32::NetworkManagement::IpHelper::MIB_IF_ROW2,
) -> bool {
    let prefix = ADAPTER_PREFIX;
    let end = prefix.len() + 16;
    row.Alias[end] == 0
        && row.Alias[..prefix.len()]
            .iter()
            .copied()
            .eq(prefix.encode_utf16())
        && row.Alias[prefix.len()..end].iter().all(|&unit| {
            u8::try_from(unit).is_ok_and(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
}

pub(crate) fn status(action: &str, code: u32) -> io::Result<()> {
    if code == 0 {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "{action}: {}",
        io::Error::from_raw_os_error(code as i32)
    )))
}

// IP Helper tables are variable-length native allocations with one statically
// declared element. Derive a raw pointer to the tail, never index that array.
macro_rules! table_any {
    ($get:ident ($($arg:expr),*), $predicate:expr) => {{
        use std::ptr;
        use windows_sys::Win32::NetworkManagement::IpHelper::FreeMibTable;
        let mut table = ptr::null_mut();
        status(stringify!($get), unsafe { $get($($arg,)* &mut table) })?;
        if table.is_null() {
            return Err(io::Error::other(concat!(
                stringify!($get),
                " returned no IP Helper table"
            )));
        }
        // SAFETY: the successful call owns NumEntries initialized rows until
        // FreeMibTable. This block returns a boolean only, never a borrowed row.
        let entries = unsafe {
            std::slice::from_raw_parts(
                ptr::addr_of!((*table).Table).cast::<_>(),
                (*table).NumEntries as usize,
            )
        };
        let found = entries.iter().any($predicate);
        unsafe { FreeMibTable(table.cast()) };
        found
    }};
}

pub(crate) use table_any;

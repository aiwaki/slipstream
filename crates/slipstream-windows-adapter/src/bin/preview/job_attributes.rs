use std::io;
use std::mem::{size_of, size_of_val};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE},
    System::Threading::{
        DeleteProcThreadAttributeList, InitializeProcThreadAttributeList,
        UpdateProcThreadAttribute, LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        PROC_THREAD_ATTRIBUTE_JOB_LIST,
    },
};

// Keep the attribute buffers and both borrowed lists alive through CreateProcessW.
pub(crate) struct Attributes<'a> {
    storage: Vec<usize>,
    _lists: [&'a [HANDLE]; 2],
}

impl<'a> Attributes<'a> {
    pub(crate) fn new(jobs: &'a [HANDLE], handles: &'a [HANDLE]) -> io::Result<Self> {
        let mut size = 0;
        // The size query is documented to fail with ERROR_INSUFFICIENT_BUFFER.
        if unsafe { InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut size) } != 0
            || io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
            || size == 0
        {
            return Err(io::Error::other("Cannot size process attributes"));
        }
        let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
        let list = storage.as_mut_ptr().cast();
        if unsafe { InitializeProcThreadAttributeList(list, 2, 0, &mut size) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let attrs = Self {
            storage,
            _lists: [jobs, handles],
        };
        for (key, values) in [
            (PROC_THREAD_ATTRIBUTE_JOB_LIST, jobs),
            (PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles),
        ] {
            if unsafe {
                UpdateProcThreadAttribute(
                    list,
                    0,
                    key as usize,
                    values.as_ptr().cast(),
                    size_of_val(values),
                    null_mut(),
                    null(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(attrs)
    }

    pub(crate) fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.storage.as_mut_ptr().cast()
    }
}

impl Drop for Attributes<'_> {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.as_ptr()) }
    }
}

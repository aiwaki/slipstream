//! Bounded storage for Windows IP Helper snapshots. Callers choose a word
//! aligned for their row type and validate the table within the returned size.
use std::io;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};

pub(crate) fn read<Word: Clone + Default>(
    initial: u32,
    mut snapshot: impl FnMut(&mut [Word], &mut u32) -> u32,
) -> io::Result<(Vec<Word>, usize)> {
    const LIMIT: u32 = 4 * 1024 * 1024;
    const SPARE: u32 = 16 * 1024;
    let mut bytes = initial;
    if bytes == 0 || bytes > LIMIT {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for _ in 0..3 {
        let mut buffer = vec![Word::default(); (bytes as usize).div_ceil(size_of::<Word>())];
        let mut size = bytes;
        match snapshot(&mut buffer, &mut size) {
            ERROR_SUCCESS if size <= bytes => return Ok((buffer, size as usize)),
            // Unrelated sockets can open between the sizing call and the
            // read. Allow for growth within the existing memory and call caps.
            ERROR_INSUFFICIENT_BUFFER if size > bytes && size <= LIMIT => {
                bytes = (size + SPARE).min(LIMIT);
            }
            ERROR_INSUFFICIENT_BUFFER | ERROR_SUCCESS => {
                return Err(io::ErrorKind::InvalidData.into());
            }
            code => return Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
    Err(io::ErrorKind::WouldBlock.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_rejects_excess_bytes_even_in_word_padding() {
        let result = read::<u64>(9, |buffer, size| {
            assert_eq!(size_of_val(buffer), 16);
            *size = 10;
            ERROR_SUCCESS
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn snapshot_discards_partial_data_and_preserves_system_errors() {
        let mut reads = 0;
        let result = read::<u64>(64 * 1024, |buffer, size| {
            reads += 1;
            if reads == 1 {
                buffer[0] = 2;
                *size += 1;
                return ERROR_INSUFFICIENT_BUFFER;
            }
            assert_eq!(buffer[0], 0);
            5
        });
        assert_eq!(result.unwrap_err().raw_os_error(), Some(5));
        assert_eq!(reads, 2);
    }
}

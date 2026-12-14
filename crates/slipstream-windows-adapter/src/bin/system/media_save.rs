// Standalone recovery owns its HTTPS requests. No Discord sessions or app data.
use super::media_check::HOST;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Write};
use tokio::time::{timeout, Duration};
mod chunk;
#[cfg(test)]
mod tests;

const SIZE: usize = 8192;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Image {
    path: String,
    mime: &'static str,
    output: String,
}
impl Image {
    pub(super) fn parse(url: &str) -> Option<Self> {
        let path = url.strip_prefix("https://cdn.discordapp.com/")?;
        if let Some(id @ ("0" | "1" | "2" | "3" | "4" | "5")) = path
            .strip_prefix("embed/avatars/")
            .and_then(|s| s.strip_suffix(".png"))
        {
            return Some(Self {
                path: format!("/{path}"),
                mime: "image/png",
                output: format!("discord-avatar-{id}.png"),
            });
        }
        let (kind, file) = path.split_once('/')?;
        let (file, suffix) = match file.split_once('?') {
            None => (file, String::new()),
            Some((file, query)) => {
                let size = query.strip_prefix("size=")?;
                if size.len() > 4
                    || !size.bytes().all(|b| b.is_ascii_digit())
                    || !(16..=4096).contains(&size.parse::<u16>().ok()?)
                {
                    return None;
                }
                (file, format!("-{size}"))
            }
        };
        let (id, ext) = file.split_once('.')?;
        if !matches!(kind, "stickers" | "emojis")
            || !(1..=20).contains(&id.len())
            || !id.bytes().all(|c| c.is_ascii_digit())
            || id.starts_with('0')
            || id.parse::<u64>().is_err()
        {
            return None;
        }
        let mime = match ext {
            "png" => "image/png",
            "webp" => "image/webp",
            "gif" if kind == "emojis" => "image/gif",
            _ => return None,
        };
        Some(Self {
            path: format!("/{path}"),
            mime,
            output: format!("discord-{kind}-{id}{suffix}.{ext}"),
        })
    }
    #[cfg(all(windows, not(test)))]
    pub(super) async fn read_part(
        &self,
        stream: impl tokio::io::AsyncRead + Unpin,
        start: usize,
        end: usize,
    ) -> io::Result<chunk::Chunk> {
        chunk::read(stream, start, end, self.mime).await
    }

    pub(super) fn save(&self, bytes: &[u8]) -> io::Result<()> {
        let valid = match self.mime {
            "image/png" => {
                bytes.starts_with(b"\x89PNG\r\n\x1a\n") && bytes.ends_with(b"IEND\xaeB\x60\x82")
            }
            "image/webp" => {
                bytes.starts_with(b"RIFF")
                    && bytes.get(8..12) == Some(b"WEBP")
                    && u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize
                        == bytes.len() - 8
            }
            "image/gif" => {
                (bytes.starts_with(b"GIF89a") || bytes.starts_with(b"GIF87a"))
                    && bytes.ends_with(b";")
            }
            _ => false,
        };
        if !valid {
            return Err(io::Error::other("Image format mismatch"));
        }
        save_new(&self.output, |f| {
            f.write_all(bytes)?;
            f.sync_all()
        })?;
        println!(
            "Saved {} ({} bytes), SHA-256 {:x}",
            self.output,
            bytes.len(),
            Sha256::digest(bytes)
        );
        Ok(())
    }
}

// Never expose a partial image or unlink a file that blocked creation.
fn save_new(
    output: &str,
    write_and_sync: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<()> {
    for slot in 0..32 {
        let temp = format!("{output}.{}.{slot}.tmp", std::process::id());
        let mut file = match fs::File::create_new(&temp) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        let ready = write_and_sync(&mut file);
        drop(file);
        let result = ready.and_then(|_| publish_new(&temp, output));
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        return result;
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

#[cfg(windows)]
fn publish_new(temp: &str, output: &str) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<_>>();
    let (from, to) = (wide(temp), wide(output));
    // SAFETY: Both NUL-terminated buffers live through the synchronous call.
    // Same directory, no replacement and no cross-volume copy fallback.
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
fn publish_new(temp: &str, output: &str) -> io::Result<()> {
    // Host tests need the same no-replace semantics as the Windows CLI.
    fs::hard_link(temp, output)?;
    fs::remove_file(temp)
}

async fn part(
    fetch: &impl AsyncFn(String, usize, usize) -> io::Result<chunk::Chunk>,
    image: &Image,
    start: usize,
    base: Option<&chunk::Chunk>,
) -> io::Result<chunk::Chunk> {
    let end = base.map_or(SIZE - 1, |b| (start + SIZE).min(b.total) - 1);
    let validator = base.map_or_else(String::new, |b| format!("If-Range: {}\r\n", b.etag));
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {HOST}\r\nAccept-Encoding: identity\r\n\
         Range: bytes={start}-{end}\r\n{validator}Connection: close\r\n\r\n",
        image.path
    );
    let once = async || timeout(Duration::from_secs(5), fetch(req.clone(), start, end)).await?;
    let chunk = match once().await {
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ) =>
        {
            once().await?
        }
        result => result?,
    };
    if base.is_some_and(|b| b.etag != chunk.etag || b.total != chunk.total) {
        return Err(io::Error::other("Image changed during download"));
    }
    Ok(chunk)
}

// Only this explicit download owns the HTTP requests. Limit concurrency
// and append in byte order even when a later part finishes first.
pub(super) async fn download(
    img: &Image,
    fetch: impl AsyncFn(String, usize, usize) -> io::Result<chunk::Chunk>,
) -> io::Result<Vec<u8>> {
    let first = part(&fetch, img, 0, None).await?;
    let mut result = Vec::with_capacity(first.total);
    result.extend_from_slice(&first.body);
    let next = async |offset| -> io::Result<Vec<u8>> {
        if offset >= first.total {
            return Ok(Vec::new());
        }
        Ok(part(&fetch, img, offset, Some(&first)).await?.body)
    };
    for pos in (SIZE..first.total).step_by(SIZE * 3) {
        let (a, b, c) = tokio::try_join!(next(pos), next(pos + SIZE), next(pos + 2 * SIZE))?;
        result.extend(a);
        result.extend(b);
        result.extend(c);
    }
    if result.len() != first.total {
        return Err(io::Error::other("Incomplete image"));
    }
    Ok(result)
}

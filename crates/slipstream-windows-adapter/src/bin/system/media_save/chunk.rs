use std::io::{self, ErrorKind};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};

#[derive(Debug)]
pub(crate) struct Chunk {
    pub(super) total: usize,
    pub(super) etag: String,
    pub(super) body: Vec<u8>,
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, reason)
}

pub(super) async fn read(
    mut reader: impl AsyncRead + Unpin,
    start: usize,
    end: usize,
    mime: &str,
) -> io::Result<Chunk> {
    // Keep buffered body bytes when removing the header limit.
    let mut input = BufReader::new(&mut reader).take(16 * 1024);
    let mut head = Vec::new();
    loop {
        if input.limit() == 0 {
            return Err(invalid("oversized headers"));
        }
        let n = input.read_until(b'\n', &mut head).await?;
        if n == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        if head.ends_with(b"\n") && !head.ends_with(b"\r\n") {
            return Err(invalid("expected CRLF"));
        }
        if &head[head.len() - n..] == b"\r\n" {
            break;
        }
    }

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    if response.parse(&head) != Ok(httparse::Status::Complete(head.len()))
        || response.version != Some(1)
        || !matches!(response.code, Some(206 | 200))
    {
        return Err(invalid("expected HTTP/1.1 image response"));
    }
    let get = |name: &str| {
        let mut matches = response
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name));
        let value = matches.next();
        if matches.next().is_some() {
            return Err(invalid("duplicate response header"));
        }
        value
            .map(|h| std::str::from_utf8(h.value).map_err(|_| invalid("invalid header value")))
            .transpose()
    };
    if get("Content-Type")? != Some(mime)
        || get("Transfer-Encoding")?.is_some()
        || get("Location")?.is_some()
        || get("Content-Encoding")?.is_some_and(|s| !s.eq_ignore_ascii_case("identity"))
    {
        return Err(invalid("unexpected range response headers"));
    }

    // A small avatar may ignore Range. Only accept that on the first
    // request if the entire image fits within this one bounded read.
    let (total, last) = if response.code == Some(200) {
        if start != 0 || get("Content-Range")?.is_some() {
            return Err(invalid("unexpected full response"));
        }
        let total = get("Content-Length")?
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| n > 0 && n <= end + 1 && n <= super::SIZE)
            .ok_or_else(|| invalid("invalid single image size"))?;
        (total, total - 1)
    } else {
        let range = get("Content-Range")?.ok_or_else(|| invalid("missing Content-Range"))?;
        let total = range
            .rsplit_once('/')
            .and_then(|(_, n)| n.parse::<usize>().ok())
            .filter(|&n| n > start && n <= 2 * 1024 * 1024)
            .ok_or_else(|| invalid("invalid range total"))?;
        let last = end.min(total - 1);
        if last < start || range != format!("bytes {start}-{last}/{total}") {
            return Err(invalid("wrong Content-Range"));
        }
        (total, last)
    };
    let length = last - start + 1;
    if get("Content-Length")? != Some(length.to_string().as_str()) {
        return Err(invalid("wrong Content-Length"));
    }
    // Transformed WebPs can omit ETag. Require a strong validator
    // whenever bytes from more than one response would be combined.
    let etag = get("ETag")?.unwrap_or_default();
    if length != total
        && !etag
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .is_some_and(|s| {
                !s.is_empty()
                    && s.len() <= 256
                    && s.bytes().all(|b| b.is_ascii_graphic() && b != b'"')
            })
    {
        return Err(invalid("expected a strong ASCII ETag"));
    }

    let mut body = vec![0; length];
    input.into_inner().read_exact(&mut body).await?;
    Ok(Chunk {
        total,
        etag: etag.to_owned(),
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESPONSE: &str = "HTTP/1.1 206 Partial Content\r\nContent-Type: image/png\r\n\
        Content-Range: bytes 3-5/6\r\nContent-Length: 3\r\nETag: \"abc\"\r\n\r\nxyz";

    #[tokio::test]
    async fn accepts_split_final_range_without_waiting_for_close() {
        let (prefix, rest) = RESPONSE.split_at(17);
        let (_writer, open) = tokio::io::duplex(16);
        let input = prefix.as_bytes().chain(rest.as_bytes()).chain(open);
        let chunk = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            read(input, 3, 10, "image/png"),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(chunk.total, 6);
        assert_eq!(chunk.etag, "\"abc\"");
        assert_eq!(chunk.body, b"xyz");
        let first = RESPONSE
            .replace("3-5/6", "0-2/6")
            .replace("ETag", "Content-Encoding: identity\r\nETag");
        let (a, b) = first.split_at(first.len() - 2);
        let chunk = read(a.as_bytes().chain(b.as_bytes()), 0, 2, "image/png")
            .await
            .unwrap();
        assert_eq!(chunk.body, b"xyz");
    }

    #[tokio::test]
    async fn small_single_images_need_no_validator_but_cannot_replace_a_part() {
        let single = RESPONSE
            .replace("ETag: \"abc\"\r\n", "")
            .replace("3-5/6", "0-2/3");
        let full = single
            .replace("206", "200")
            .replace("Content-Range: bytes 0-2/3\r\n", "");
        for r in [single, full] {
            assert_eq!(
                read(r.as_bytes(), 0, 7, "image/png").await.unwrap().body,
                b"xyz"
            );
            assert!(read(r.as_bytes(), 1, 7, "image/png").await.is_err());
            assert!(read(r.as_bytes(), 0, 1, "image/png").await.is_err());
        }
    }

    #[tokio::test]
    async fn rejects_invalid_ranges_validators_and_framing() {
        for (from, to) in [
            ("206", "200"),
            ("206", "302"),
            ("1.1", "1.0"),
            ("3-5/6", "2-4/6"),
            ("3-5/6", "3-5/7"),
            ("/6", "/0"),
            ("/6", "/2097153"),
            ("image/png", "image/jpeg"),
            ("\"abc\"", "W/\"abc\""),
            ("\"abc\"", "\"a\"b\""),
            ("ETag", "Other"),
            ("ETag", "etag: \"abc\"\r\nETag"),
            ("ETag", "Content-Encoding: gzip\r\nETag"),
            ("ETag", "Transfer-Encoding: chunked\r\nETag"),
            ("Length: 3", "Length: 4"),
            ("ETag", "Content-Length: 3\r\nETag"),
            ("ETag", "Content-Range: bytes 3-5/6\r\nETag"),
        ] {
            let wire = RESPONSE.replace(from, to);
            let error = read(wire.as_bytes(), 3, 10, "image/png").await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData, "{to}");
        }
    }

    #[tokio::test]
    async fn distinguishes_short_reads_from_oversized_headers() {
        for n in [12, RESPONSE.len() - 1] {
            let error = read(&RESPONSE.as_bytes()[..n], 3, 10, "image/png")
                .await
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
        }
        let error = read(&vec![b'a'; 16 * 1024][..], 3, 10, "image/png")
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }
}

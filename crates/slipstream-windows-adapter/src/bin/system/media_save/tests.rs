use super::*;
use std::cell::Cell;
use tokio::io::AsyncReadExt;

const STICKER: &str = "https://cdn.discordapp.com/stickers/123.png";
const EMOJI: &str = "https://cdn.discordapp.com/emojis/456.gif";

#[test]
fn accepts_only_public_numeric_stickers_and_emojis() {
    let sticker = Image::parse(STICKER).unwrap();
    assert_eq!(sticker.path, "/stickers/123.png");
    assert_eq!(sticker.output, "discord-stickers-123.png");
    let thumb = Image::parse("https://cdn.discordapp.com/stickers/123.webp?size=160").unwrap();
    assert_eq!(thumb.output, "discord-stickers-123-160.webp");
    assert_eq!(thumb.path, "/stickers/123.webp?size=160");
    assert!(Image::parse("https://cdn.discordapp.com/embed/avatars/0.png").is_some());
    assert_eq!(Image::parse(EMOJI).unwrap().mime, "image/gif");
    assert_eq!(
        Image::parse("https://cdn.discordapp.com/emojis/7.webp")
            .unwrap()
            .mime,
        "image/webp"
    );
    for url in [
        "http://cdn.discordapp.com/stickers/123.png",
        "https://cdn.discordapp.com.example/stickers/123.png",
        "https://cdn.discordapp.com/attachments/123/456/a.png",
        "https://cdn.discordapp.com/stickers/123.png?size=128&extra=1",
        "https://cdn.discordapp.com/stickers/123.png?size=9999",
        "https://cdn.discordapp.com/stickers/123.png?size=4\r\n",
        "https://cdn.discordapp.com/embed/avatars/../0.png",
        "https://cdn.discordapp.com/emojis/123.png#fragment",
        "https://cdn.discordapp.com/stickers/../123.png",
        "https://cdn.discordapp.com/stickers/123.gif",
        "https://cdn.discordapp.com/emojis/12a.png",
        "https://cdn.discordapp.com/emojis/0.png",
        "https://cdn.discordapp.com/emojis/18446744073709551616.png",
    ] {
        assert!(Image::parse(url).is_none(), "{url}");
    }
}

#[tokio::test]
async fn retries_only_the_short_range_and_assembles_in_byte_order() {
    let image = Image::parse(STICKER).unwrap();
    let data: Vec<_> = (0..3 * SIZE + 13).map(|i| (i / SIZE) as u8).collect();
    let calls = Cell::new([0; 4]);
    let result = download(&image, async |req: String, start: usize, end: usize| {
        let i = start / SIZE;
        let mut counts = calls.get();
        counts[i] += 1;
        calls.set(counts);
        assert_eq!(start, i * SIZE);
        assert_eq!(end, (start + SIZE).min(data.len()) - 1);
        assert!(req.contains(&format!("\r\nRange: bytes={start}-{end}\r\n")));
        let mut validators = req.lines().filter(|s| s.starts_with("If-Range:"));
        assert_eq!(
            validators.next(),
            (start != 0).then_some("If-Range: \"v1\"")
        );
        assert_eq!(validators.next(), None);

        let head = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Type: image/png\r\n\
             ETag: \"v1\"\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\n\r\n",
            data.len(),
            end - start + 1
        );
        let body = if i == 1 && counts[i] == 1 {
            tokio::task::yield_now().await;
            &data[start..end]
        } else {
            &data[start..=end]
        };
        chunk::read(head.as_bytes().chain(body), start, end, image.mime).await
    })
    .await
    .unwrap();
    assert_eq!(calls.get(), [1, 2, 1, 1]);
    assert_eq!(result, data);
}

#[tokio::test]
async fn rejects_changed_etag_or_total_even_with_a_complete_body() {
    let image = Image::parse(STICKER).unwrap();
    for (tag, total) in [("\"v2\"", SIZE + 1), ("\"v1\"", SIZE + 2)] {
        let result = download(&image, async |_, start: usize, end: usize| {
            let (etag, total) = if start == 0 {
                ("\"v1\"", SIZE + 1)
            } else {
                (tag, total)
            };
            Ok(chunk::Chunk {
                etag: etag.to_owned(),
                total,
                body: vec![0; end - start + 1],
            })
        })
        .await;
        assert!(result.is_err(), "{tag} {total}");
    }
}

#[test]
fn rejects_truncated_gif_before_creation_and_never_replaces_a_file() {
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };
    let mut image = Image::parse(EMOJI).unwrap();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("slipstream-{}-{nonce}.gif", std::process::id()));
    image.output = path.to_str().unwrap().to_owned();
    let gif = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff\
                ,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;";
    assert!(image.save(&gif[..gif.len() - 1]).is_err());
    assert!(!path.exists());
    image.save(gif).unwrap();
    let mut replacement = *gif;
    replacement[4] = b'7';
    let second = image.save(&replacement);
    let bytes = fs::read(&path);
    fs::remove_file(&path).unwrap();
    assert_eq!(second.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(bytes.unwrap(), gif);
}

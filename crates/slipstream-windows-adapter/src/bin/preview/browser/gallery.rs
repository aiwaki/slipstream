//! Public, account-free gallery for the Windows Browser Preview.
//! Both the direct Edge check and this one use the same animation proof.
use std::fmt::Write;
use std::io::{self, Read};

const SITES: [(&str, &str, usize); 2] = [
    ("CDN", "cdn.discordapp.com", 3),
    ("Mirror", "media.discordapp.net", 0),
];

// A truncated DOM must never pass, even with a valid-looking prefix.
const MAX_DOM: u64 = 1024 * 1024;

pub(crate) fn read_proof(input: impl Read) -> io::Result<bool> {
    let mut html = String::new();
    input.take(MAX_DOM + 1).read_to_string(&mut html)?;
    if html.len() as u64 > MAX_DOM {
        return Ok(false);
    }
    let ok = verified(&html);
    if !ok {
        let _ = std::io::Write::write_all(
            &mut std::io::stderr().lock(),
            failure_summary(&html).as_bytes(),
        );
    }
    Ok(ok)
}

// Summarize the fixed local fixture only. A failure must never export
// browser text, URLs or dynamic attributes and cannot become a proof.
fn failure_summary(html: &str) -> String {
    let sections = html.split_once("<script>").map_or(html, |(head, _)| head);
    let state = |name: &str, avatars: usize| {
        let marker = format!(r#"<section id="{name}" "#);
        let Some((_, tail)) = sections.split_once(&marker) else {
            return (0, "unknown");
        };
        let images = tail.split("</section>").next().unwrap_or_default();
        let mut loaded = 0usize;
        let mut pack = "unknown";
        for (i, part) in images.split("<img ").skip(1).take(avatars + 13).enumerate() {
            let Some((tag, _)) = part.split_once('>') else {
                break;
            };
            let expected = if i < avatars {
                r#"alt="256x256""#
            } else if i < avatars + 12 {
                r#"alt="160x160""#
            } else {
                pack = ["load", "error", "timeout", "abort"]
                    .into_iter()
                    .find(|v| tag.contains(&format!(r#"data-transfer="{v}""#)))
                    .unwrap_or("pending");
                r#"alt="320x320""#
            };
            loaded += usize::from(tag.contains(expected));
        }
        (loaded, pack)
    };
    let (cdn, a) = state("CDN", 3);
    let (mirror, b) = state("Mirror", 0);
    format!("gallery_state cdn={cdn}/16 pack={a} mirror={mirror}/13 pack={b}\n")
}

pub(super) fn page() -> String {
    const JS: &str = include_str!(concat!(env!("OUT_DIR"), "/discord-gallery.js"));
    let thumbnails = super::sticker_page();
    let thumbnails = thumbnails.strip_prefix("data:text/html,<body>").unwrap();
    let mut html = "<!doctype html><body>".to_owned();
    for (name, host, avatars) in SITES {
        write!(html, "<section id='{name}' data-proof='pending'>").unwrap();
        for n in 0..avatars {
            write!(html, "<img src='https://{host}/embed/avatars/{n}.png' onload='this.alt=this.naturalWidth+&quot;x&quot;+this.naturalHeight'>").unwrap();
        }
        html.push_str(&thumbnails.replace("cdn.discordapp.com", host));
        write!(html, "<img data-src='https://{host}/stickers/781291131828699156.png' onload='this.alt=this.naturalWidth+&quot;x&quot;+this.naturalHeight'></section>").unwrap();
    }
    write!(html, "<script>{JS}</script></body>").unwrap();
    html
}

pub(crate) fn verified(html: &str) -> bool {
    let count = |s: &str, part: &str| s.matches(part).count();
    let Some((_, body)) = html.split_once("<body>") else {
        return false;
    };
    let Some((sections, script)) = body.split_once("<script>") else {
        return false;
    };
    if !script
        .split_once("</script>")
        .is_some_and(|(_, tail)| tail.contains("</body>"))
    {
        return false;
    }
    if count(sections, "<section ") != 2 || count(sections, "<img ") != 29 {
        return false;
    }
    let mut previous_blob = None;
    for (name, host, avatars) in SITES {
        let marker = format!(r#"<section id="{name}" "#);
        let Some((head, tail)) = sections
            .split_once(&marker)
            .and_then(|(_, s)| s.split_once('>'))
        else {
            return false;
        };
        let Some((images, _)) = tail.split_once("</section>") else {
            return false;
        };
        if !head.contains(r#"data-proof="verified""#)
            || !head.contains(r#"data-frames="verified-25""#)
            || count(images, "<img ") != avatars + 13
        {
            return false;
        }
        // This page is generated above in a fixed order. data-src alone
        // is just the URL to fetch, not an image available to the browser.
        for (i, fragment) in images.split("<img").skip(1).enumerate() {
            let Some((tag, _)) = fragment.split_once('>') else {
                return false;
            };
            let Some((src, _)) = tag
                .split_once(" src=\"")
                .and_then(|(_, s)| s.split_once('"'))
            else {
                return false;
            };
            let expected = if i < avatars {
                if src != format!("https://{host}/embed/avatars/{i}.png") {
                    return false;
                }
                r#" alt="256x256""#
            } else if let Some(id) = super::THUMBNAILS.get(i - avatars) {
                if src != format!("https://{host}/stickers/{id}.webp?size=160") {
                    return false;
                }
                r#" alt="160x160""#
            } else {
                // Both servers serve the same bytes. Require independent
                // transfers even when the two frame proofs match.
                if !src
                    .strip_prefix("blob:")
                    .is_some_and(|id| !id.trim().is_empty())
                    || previous_blob == Some(src)
                    || !tag.contains(&format!(
                        r#" data-src="https://{host}/stickers/781291131828699156.png""#
                    ))
                    || !tag.contains(r#" data-transfer="load""#)
                {
                    return false;
                }
                previous_blob = Some(src);
                r#" alt="320x320""#
            };
            if !tag.contains(expected) {
                return false;
            }
        }
    }
    true
}

#[test]
fn failure_counts_cannot_leak_arbitrary_browser_text() {
    let input = r#"<section id="CDN" data-proof="partial">"#.to_owned()
        + &r#"<img src="private" alt="256x256">"#.repeat(3)
        + &r#"<img src="private" alt="160x160">"#.repeat(12)
        + r#"<img data-src="private" data-transfer="timeout"></section>"#
        + r#"<section id="Mirror" data-proof="private">"#
        + &r#"<img src="private" alt="160x160">"#.repeat(12)
        + r#"<img data-transfer="private"></section><script>private</script>"#;
    assert_eq!(
        failure_summary(&input),
        "gallery_state cdn=15/16 pack=timeout mirror=12/13 pack=pending\n"
    );
    assert_eq!(
        failure_summary("private"),
        "gallery_state cdn=0/16 pack=unknown mirror=0/13 pack=unknown\n"
    );
    assert!(!verified(&input));
}

#[test]
fn paired_gallery_needs_two_complete_independent_proofs() {
    let doc = page();
    assert_eq!(doc.matches("https://cdn.discordapp.com/").count(), 16);
    assert_eq!(doc.matches("https://media.discordapp.net/").count(), 13);
    assert_eq!(doc.matches("new ImageDecoder(").count(), 1);
    assert!(!verified(&doc));
    let mut dom = "<body>".to_owned();
    for (name, host, avatars) in SITES {
        write!(
            dom,
            r#"<section id="{name}" data-proof="verified" data-frames="verified-25">"#
        )
        .unwrap();
        for i in 0..avatars {
            write!(
                dom,
                r#"<img src="https://{host}/embed/avatars/{i}.png" alt="256x256">"#
            )
            .unwrap();
        }
        for id in super::THUMBNAILS {
            write!(
                dom,
                r#"<img src="https://{host}/stickers/{id}.webp?size=160" alt="160x160">"#
            )
            .unwrap();
        }
        write!(dom, r#"<img data-src="https://{host}/stickers/781291131828699156.png" data-transfer="load" src="blob:{name}" alt="320x320"></section>"#).unwrap();
    }
    dom.push_str("<script></script></body>");
    assert!(read_proof(dom.as_bytes()).unwrap());
    for end in ["</script>", "</body>"] {
        assert!(!read_proof(dom.split_once(end).unwrap().0.as_bytes()).unwrap());
    }
    let mut oversized = dom.as_bytes().to_vec();
    oversized.resize(MAX_DOM as usize + 1, b' ');
    assert!(!read_proof(&oversized[..]).unwrap());
    assert!(read_proof(&[0xff][..]).is_err());
    // The totals are correct even though one thumbnail and the APNG
    // have traded dimensions. Each must match its own fixture.
    let swapped = dom
        .replacen("160x160", "swap", 1)
        .replacen("320x320", "160x160", 1)
        .replacen("swap", "320x320", 1);
    assert!(!verified(&swapped));
    assert!(!verified(&dom.replacen(" src=", " data-src=", 1)));
    // Same sizes and frame hashes, but one origin or item is missing.
    for (original, changed) in [
        ("blob:CDN", ""),
        ("blob:CDN", "blob:"),
        ("blob:Mirror", "blob:CDN"),
        ("media.discordapp.net", "cdn.discordapp.com"),
        (
            "media.discordapp.net/stickers/781291131828699156.png",
            "cdn.discordapp.com/stickers/781291131828699156.png",
        ),
        (" data-src=", " data-other="),
        ("avatars/1.png", "avatars/0.png"),
        (super::THUMBNAILS[1], super::THUMBNAILS[0]),
    ] {
        assert!(dom.contains(original));
        assert!(!verified(&dom.replacen(original, changed, 1)), "{original}");
    }
    assert!(!verified(&dom.replacen("load", "timeout", 1)));
    for proof in [
        "verified-25",
        "verified",
        "160x160",
        "320x320",
        "256x256",
        "Mirror",
    ] {
        assert!(!verified(&dom.replacen(proof, "pending", 1)));
    }
}

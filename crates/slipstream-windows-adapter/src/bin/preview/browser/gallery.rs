//! Public, account-free gallery for the optional Windows preview test.
//! Both the direct Edge check and this one use the same animation proof.
use std::fmt::Write;

pub(super) fn page() -> String {
    const TRIAL: &str =
        include_str!("../../../../../../scripts/windows-preview/test_adaptive_edge.ps1");
    let (_, js) = TRIAL.split_once("<script>").expect("missing Edge proof");
    let (js, _) = js.split_once("</script>").expect("unfinished Edge proof");
    let thumbnails = super::sticker_page();
    let thumbnails = thumbnails.strip_prefix("data:text/html,<body>").unwrap();
    let mut html = "<!doctype html><body>".to_owned();
    for (name, host, avatars) in [
        ("CDN", "cdn.discordapp.com", 3),
        ("Mirror", "media.discordapp.net", 0),
    ] {
        write!(html, "<section id='{name}' data-proof='pending'>").unwrap();
        for n in 0..avatars {
            write!(html, "<img src='https://{host}/embed/avatars/{n}.png' onload='this.alt=this.naturalWidth+&quot;x&quot;+this.naturalHeight'>").unwrap();
        }
        html.push_str(&thumbnails.replace("cdn.discordapp.com", host));
        write!(html, "<img data-src='https://{host}/stickers/781291131828699156.png' onload='this.alt=this.naturalWidth+&quot;x&quot;+this.naturalHeight'></section>").unwrap();
    }
    write!(html, "<script>{js}</script></body>").unwrap();
    html
}

pub(crate) fn verified(html: &str) -> bool {
    let count = |s: &str, part: &str| s.matches(part).count();
    let Some((_, body)) = html.split_once("<body>") else {
        return false;
    };
    let Some((sections, _)) = body.split_once("<script>") else {
        return false;
    };
    if count(sections, "<section ") != 2 || count(sections, "<img ") != 29 {
        return false;
    }
    for (name, avatars) in [("CDN", 3), ("Mirror", 0)] {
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
                r#" alt="256x256""#
            } else if i < avatars + 12 {
                r#" alt="160x160""#
            } else {
                if !src.starts_with("blob:") || !tag.contains(r#" data-transfer="load""#) {
                    return false;
                }
                r#" alt="320x320""#
            };
            if src.is_empty() || !tag.contains(expected) {
                return false;
            }
        }
    }
    true
}

#[test]
fn paired_gallery_needs_two_complete_independent_proofs() {
    let doc = page();
    assert_eq!(doc.matches("https://cdn.discordapp.com/").count(), 16);
    assert_eq!(doc.matches("https://media.discordapp.net/").count(), 13);
    assert_eq!(doc.matches("new ImageDecoder(").count(), 1);
    assert!(!verified(&doc));
    let mut dom = "<body>".to_owned();
    for (name, avatars) in [("CDN", 3), ("Mirror", 0)] {
        write!(
            dom,
            r#"<section id="{name}" data-proof="verified" data-frames="verified-25">"#
        )
        .unwrap();
        dom.push_str(&r#"<img src="avatar" alt="256x256">"#.repeat(avatars));
        dom.push_str(&r#"<img src="thumbnail" alt="160x160">"#.repeat(12));
        dom.push_str(r#"<img data-transfer="load" src="blob:pack" alt="320x320"></section>"#);
    }
    dom.push_str("<script></script></body>");
    assert!(verified(&dom));
    // The totals are correct even though one thumbnail and the APNG
    // have traded dimensions. Each must match its own fixture.
    let swapped = dom
        .replacen("160x160", "swap", 1)
        .replacen("320x320", "160x160", 1)
        .replacen("swap", "320x320", 1);
    assert!(!verified(&swapped));
    assert!(!verified(&dom.replacen(" src=", " data-src=", 1)));
    assert!(!verified(&dom.replacen("blob:pack", "", 1)));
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

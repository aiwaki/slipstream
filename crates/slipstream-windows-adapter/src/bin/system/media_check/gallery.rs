//! Public fixtures from scripts/windows-preview/system-smoke.ps1, in smoke order.
//! Pin the identity response for each image, including the requested WebP size.
use super::Asset;

#[cfg(all(windows, not(test)))]
use super::{io, AsyncRead, AsyncWrite, CheckProgress};

macro_rules! asset {
    ($path:literal, $size:literal, $sha:literal) => {
        Asset {
            name: $path,
            request: concat!(
                "GET /", $path, " HTTP/1.1\r\n",
                "Host: cdn.discordapp.com\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
            size: $size,
            sha: $sha,
        }
    };
}

pub(crate) const COUNT: usize = 15;

const ASSETS: [Asset<'static>; COUNT] = [
    Asset {
        name: "embed/avatars/0.png",
        ..super::AVATAR
    },
    asset!(
        "embed/avatars/1.png",
        1_324,
        "ca0dad323eee0d24eb0d75846e3d57fbf76750d8d0f4485a9f68e0fc4498e7d6"
    ),
    asset!(
        "embed/avatars/2.png",
        1_325,
        "9a013cd568e05ca7eabd6169ca0fbbfaec75ce60e434a9e0e6e5060e54061ec1"
    ),
    asset!(
        "stickers/781291131828699156.webp?size=160",
        6_114,
        "6fbd12b31be4e4493abc3461c8c0ffc3b673f8b3a9453ac1dbb1c85a36565a99"
    ),
    asset!(
        "stickers/781291442961383434.webp?size=160",
        4_730,
        "b6ba14fab37c9b0b299fb9848ceab47c320fd646c13c0d8dcec84feefe98f877"
    ),
    asset!(
        "stickers/781291606493495306.webp?size=160",
        4_864,
        "42a869dfcd74230e9c39a5133f57bacce498289e83e39bbcb5a27f482e134ceb"
    ),
    asset!(
        "stickers/781321379546398740.webp?size=160",
        7_146,
        "2df9a86784826e48d46dd46a19c73fa7901944e249c2d74591b932203886f61e"
    ),
    asset!(
        "stickers/781321702805340200.webp?size=160",
        4_480,
        "afd65e0656e624f2ed93e4357e9f72a37a3fa0dd9a01a9764b22041f66e1e46c"
    ),
    asset!(
        "stickers/781321874650562560.webp?size=160",
        3_256,
        "8bd2c3bd419d5f106a8cc90cfdd95032bc2605ef1a6a014faa54742f1c76574a"
    ),
    asset!(
        "stickers/781321970301796372.webp?size=160",
        6_922,
        "6d1efdb20870f0700b797c9c15f2d0f3ffd336255c207e15b96b20cb0d11d0c8"
    ),
    asset!(
        "stickers/781322427820277791.webp?size=160",
        8_040,
        "5d94a4db2cb1cb30e2c8581f1644dc5f4ad615e0141b4d0a962ddb8210460584"
    ),
    asset!(
        "stickers/781322566060343296.webp?size=160",
        4_498,
        "8491a38ec6329959d2a41df7cf9080408adefff6a292d4c7db5b7b426a9ae2b7"
    ),
    asset!(
        "stickers/781322673527193620.webp?size=160",
        8_488,
        "fa7cb1dfcc093fe984b69dadea08959b05afecb7786e494c7b61d88601dfcb11"
    ),
    asset!(
        "stickers/781322765641973770.webp?size=160",
        7_336,
        "7a5167b2f0f8c1c7197063ac9845f52a5a03c0cc1e73a4d4aca21667b878f07b"
    ),
    asset!(
        "stickers/781322967127818240.webp?size=160",
        7_116,
        "14000d4491c9e865aa7105dfc4e5769484fa7f9af8993e2246fb6dfd0f84c552"
    ),
];

pub(crate) fn label(index: usize) -> (&'static str, usize) {
    let asset = ASSETS[index];
    (asset.name, asset.size)
}

#[cfg(all(windows, not(test)))]
pub(crate) async fn fetch(
    index: usize,
    client: impl AsyncRead + AsyncWrite + Unpin,
    progress: &mut CheckProgress,
) -> io::Result<()> {
    super::fetch_asset(client, progress, ASSETS[index]).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn public_requests_match_the_smoke_gallery_in_order() {
        let smoke = include_str!("../../../../../../scripts/windows-preview/system-smoke.ps1");
        let (_, list) = smoke.split_once("$stickers = @(").unwrap();
        let (ids, _) = list.split_once(')').unwrap();
        let avatars = (0..3).map(|id| format!("embed/avatars/{id}.png"));
        let thumbnails = ids
            .split('\'')
            .skip(1)
            .step_by(2)
            .map(|id| format!("stickers/{id}.webp?size=160"));
        let paths: Vec<_> = avatars.chain(thumbnails).collect();
        assert_eq!(paths.len(), COUNT);
        assert_eq!(paths.iter().collect::<HashSet<_>>().len(), COUNT);
        for (index, path) in paths.iter().enumerate() {
            assert_eq!(label(index).0, path);
            let request = format!(
                "GET /{path} HTTP/1.1\r\nHost: cdn.discordapp.com\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
            );
            assert_eq!(ASSETS[index].request, request.as_bytes());
        }
    }

    #[test]
    fn every_image_has_its_own_body_pin() {
        let mut digests = HashSet::new();
        for asset in ASSETS {
            assert!(asset.size > 0);
            assert_eq!(asset.sha.len(), 64);
            assert!(asset
                .sha
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
            assert!(digests.insert(asset.sha));
        }
        assert_eq!(
            (0..COUNT).map(|index| label(index).1).sum::<usize>(),
            76_907
        );
    }
}

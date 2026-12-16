//! Private Discord first-flight check. Adapted from the TLS first-flight
//! decision in bol-van/zapret v72.9 nfq/desync.c, MIT, see zapret-LICENSE.txt.
//! Only the owned relay socket. No external profiles or caller-supplied host.
use super::Flow;
use std::io;
use tokio_rustls::rustls::{crypto::ring, ClientConfig, ClientConnection, RootCertStore};

const SIZE: usize = 664;
// Literal from the public 1.9.6 compatibility sample. Never resolved or
// contacted. The sole destination is the validated Discord sticker peer.
const NAME: &str = "www.onetrust.com";
pub(super) const NOTICE: &str = include_str!("zapret-LICENSE.txt");

fn invalid() -> io::Error {
    io::Error::other("Unsupported first flight for the public Discord check")
}

// Generate an independent, single-use fixture in memory. No user data,
// sessions, external binary blobs or network lookup. A fresh rustls client
// with empty roots is used only to serialize this first record.
fn fixture() -> io::Result<Vec<u8>> {
    let mut config = ClientConfig::builder_with_provider(ring::default_provider().into())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut tls = ClientConnection::new(config.into(), NAME.try_into().map_err(|_| invalid())?)
        .map_err(io::Error::other)?;
    let mut data = Vec::new();
    tls.write_tls(&mut data)?;
    if data.len() > SIZE - 4
        || data.len() < 45
        || crate::tls::hello(&data[5..]).as_deref() != Some(NAME)
    {
        return Err(invalid());
    }
    // Locate the extension vector after the three variable-length fields.
    let mut pos = 43;
    for width in [1, 2, 1] {
        let v = data.get(pos..pos + width).ok_or_else(invalid)?;
        pos += width + v.iter().fold(0usize, |n, b| (n << 8) | usize::from(*b));
    }
    let padding = SIZE - data.len() - 4;
    data.extend_from_slice(&21u16.to_be_bytes());
    data.extend_from_slice(&(padding as u16).to_be_bytes());
    data.resize(SIZE, 0);
    for start in [3, 7, pos] {
        data.get_mut(start..start + 2)
            .ok_or_else(invalid)?
            .copy_from_slice(&((SIZE - start - 2) as u16).to_be_bytes());
    }
    if crate::tls::hello(&data[5..]).as_deref() != Some(NAME) {
        return Err(invalid());
    }
    Ok(data)
}

// Verify the entire single record before producing any slices. Browsers
// can send a larger hello than the sticker probe. Pass the untouched
// remainder through ordinary TCP after closing the observer.
pub(super) fn split(
    record: &[u8],
    mss: usize,
    origin: impl Into<super::HelloOrigin>,
) -> io::Result<(&[u8], &[u8], &[u8])> {
    super::first_write(record, mss, origin)?;
    let limit = mss.min(1460);
    if limit < SIZE + 1 {
        return Err(invalid());
    }
    let (first, body) = record.split_at(1);
    let (next, rest) = body.split_at(body.len().min(limit));
    Ok((first, next, rest))
}

// The only accepted input is the first byte emitted on our reserved
// connection after validating the *entire* ClientHello and both writes.
// Require the standard negotiated timestamp layout. The test stops on
// other layouts, in particular on connections without timestamps.
pub(super) struct Flight {
    pub(super) preface: Vec<u8>,
    pub(super) first: Vec<u8>,
}
impl Flight {
    pub(super) fn prepare(flow: &Flow, interface: u32, original: &[u8]) -> io::Result<Self> {
        let (tcp, body) = flow.tcp(interface, original, false).ok_or_else(invalid)?;
        if original[0] != 0x45 || body != [22] || tcp[13] & 0x37 != 0x10 {
            return Err(invalid());
        }
        if tcp.len() != 32 || tcp[20..24] != [1, 1, 8, 10] {
            return Err(io::Error::other(
                "Public media test requires negotiated TCP timestamps",
            ));
        }
        let pad = fixture()?;
        let mut preface = original[..52].to_vec();
        preface.extend_from_slice(&pad);
        preface[2..4].copy_from_slice(&((52 + SIZE) as u16).to_be_bytes());
        let mut first = preface.clone();
        let ts = u32::from_be_bytes(tcp[24..28].try_into().unwrap());
        preface[44..48].copy_from_slice(&ts.wrapping_sub(600_000).to_be_bytes());
        let seq = u32::from_be_bytes(tcp[4..8].try_into().unwrap());
        first[24..28].copy_from_slice(&seq.wrapping_sub(SIZE as u32).to_be_bytes());
        first.push(22);
        first[2..4].copy_from_slice(&((53 + SIZE) as u16).to_be_bytes());
        Ok(Self { preface, first })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};
    fn sample() -> (Flow, Vec<u8>) {
        let src = Ipv4Addr::new(192, 168, 0, 9);
        let flow = Flow::new(
            9,
            src,
            SocketAddrV4::new(src, 52102),
            SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443),
        )
        .unwrap();
        let mut p = vec![0; 53];
        p[0] = 0x45;
        p[3] = 53;
        p[9] = 6;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&flow.peer.ip().octets());
        p[20..22].copy_from_slice(&flow.local.port().to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[27] = 9;
        p[32] = 0x80;
        p[33] = 0x18;
        p[40..44].copy_from_slice(&[1, 1, 8, 10]);
        p[47] = 1;
        p[52] = 22;
        (flow, p)
    }
    #[test]
    fn fixed_fixture_and_original_stream_start() {
        let (flow, p) = sample();
        let built = Flight::prepare(&flow, 9, &p).unwrap();
        let (a, t) = flow.tcp(9, &built.preface, false).unwrap();
        let (b, u) = flow.tcp(9, &built.first, false).unwrap();
        assert_eq!(t.len(), SIZE);
        assert_eq!(crate::tls::hello(&t[5..]).as_deref(), Some(NAME));
        assert_eq!(t, &u[..SIZE]);
        assert_eq!(&u[SIZE..], &p[52..]);
        assert_eq!(a[4..8], p[24..28]);
        assert_eq!(
            u32::from_be_bytes(b[4..8].try_into().unwrap()).wrapping_add(SIZE as u32),
            9
        );
        assert_eq!(&b[24..32], &p[44..52]);
        assert_eq!(a[24..28], 1u32.wrapping_sub(600_000).to_be_bytes());
        assert_ne!(fixture().unwrap(), t);
        assert!(split(t, 1460, crate::media_check::Site::Cdn).is_err());
        assert!(NOTICE.contains("2016-2024 bol-van"));
    }
    #[test]
    fn reject_other_socket_data_or_options() {
        let (flow, p) = sample();
        assert!(Flight::prepare(&flow, 8, &p).is_err());
        for at in [0, 3, 7, 9, 13, 16, 20, 23, 32, 33, 40, 41, 42, 43, 52] {
            let mut bad = p.clone();
            bad[at] ^= if at == 32 { 16 } else { 1 };
            assert!(Flight::prepare(&flow, 9, &bad).is_err(), "{at}");
        }
        for len in 0..p.len() {
            assert!(Flight::prepare(&flow, 9, &p[..len]).is_err());
        }
    }
}

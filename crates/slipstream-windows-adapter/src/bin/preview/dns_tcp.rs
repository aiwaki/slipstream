//! One synchronous TCP lookup on the caller's bounded resolver worker.
//! The system chooses the DNS server. No resolver settings are changed.
use slipstream_windows_adapter::{
    packet_adapter::is_canonical_policy_host, packet_egress::is_safe_public_destination,
};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::ptr::null_mut;
use windows_sys::Win32::NetworkManagement::Dns::{
    DnsFree, DnsFreeRecordList, DnsQuery_W, DNSREC_ANSWER, DNSREC_SECTION, DNS_MAX_NAME_LENGTH,
    DNS_QUERY_BYPASS_CACHE, DNS_QUERY_NO_MULTICAST, DNS_QUERY_NO_NETBT, DNS_QUERY_TREAT_AS_FQDN,
    DNS_QUERY_USE_TCP_ONLY, DNS_RECORDA, DNS_RECORDW, DNS_TYPE_A, DNS_TYPE_CNAME,
};

struct Records(*mut DNS_RECORDA);

impl Drop for Records {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this is the original head returned by DnsQuery_W. Nothing
            // in the result borrows from the list when this guard is dropped.
            unsafe { DnsFree(self.0.cast(), DnsFreeRecordList) };
        }
    }
}

pub(super) fn resolve(fqdn: &str) -> Result<Vec<SocketAddr>, &'static str> {
    let host = fqdn.strip_suffix('.').ok_or("target")?;
    if !is_canonical_policy_host(host) {
        return Err("target");
    }
    let name: Vec<_> = fqdn.encode_utf16().chain([0]).collect();
    let options = DNS_QUERY_USE_TCP_ONLY
        | DNS_QUERY_BYPASS_CACHE
        | DNS_QUERY_TREAT_AS_FQDN
        | DNS_QUERY_NO_MULTICAST
        | DNS_QUERY_NO_NETBT;
    let mut list = Records(null_mut());
    // SAFETY: name is a live NUL-terminated UTF-16 FQDN. Both optional
    // arguments are null and the output slot outlives the synchronous call.
    let status = unsafe {
        DnsQuery_W(
            name.as_ptr(),
            DNS_TYPE_A,
            options,
            null_mut(),
            &mut list.0,
            null_mut(),
        )
    };
    if status != 0 {
        return Err("dns");
    }
    // SAFETY: windows-sys 0.61 declares the generic PDNS_RECORD output as
    // DNS_RECORDA even for DnsQuery_W. The W entry point returns wide names.
    unsafe { addresses(host, list.0.cast()) }
}

// SAFETY: ptr must be a live, NUL-terminated DNS name from a wide record.
unsafe fn record_name(ptr: *const u16) -> Result<String, &'static str> {
    if ptr.is_null() {
        return Err("dns");
    }
    let mut name = String::new();
    for index in 0..DNS_MAX_NAME_LENGTH as usize {
        let unit = unsafe { *ptr.add(index) };
        if unit == 0 {
            if name.ends_with('.') {
                name.pop();
            }
            return is_canonical_policy_host(&name).then_some(name).ok_or("dns");
        }
        let byte = u8::try_from(unit).map_err(|_| "dns")?;
        name.push(char::from(byte.to_ascii_lowercase()));
    }
    Err("dns")
}

// SAFETY: the caller keeps the wide list and its names alive throughout.
// DNS records have variable-sized payloads. Read only the fields for wType.
unsafe fn addresses(
    host: &str,
    mut record: *const DNS_RECORDW,
) -> Result<Vec<SocketAddr>, &'static str> {
    let mut aliases = HashMap::new();
    let mut answers = Vec::new();
    while !record.is_null() {
        unsafe {
            if (*record).Flags.DW & DNSREC_SECTION == DNSREC_ANSWER {
                match (*record).wType {
                    DNS_TYPE_CNAME => {
                        let owner = record_name((*record).pName)?;
                        let target = record_name((*record).Data.CNAME.pNameHost)?;
                        if aliases.insert(owner, target).is_some() {
                            return Err("dns");
                        }
                    }
                    DNS_TYPE_A => {
                        if (*record).wDataLength != 4 {
                            return Err("dns");
                        }
                        // IP4_ADDRESS is already in network byte order in memory.
                        let ip = Ipv4Addr::from((*record).Data.A.IpAddress.to_ne_bytes());
                        let endpoint = SocketAddr::from((ip, 443));
                        if !is_safe_public_destination(endpoint.ip()) {
                            return Err("target");
                        }
                        answers.push((record_name((*record).pName)?, endpoint));
                    }
                    _ => {}
                }
            }
            record = (*record).pNext;
        }
    }
    // Every alias must be on the queried name's chain, in any record order.
    // A missing edge is a disconnected chain, a remaining edge is a cycle.
    let mut owner = host;
    for _ in 0..aliases.len() {
        owner = aliases.get(owner).ok_or("dns")?;
    }
    if aliases.contains_key(owner)
        || answers.is_empty()
        || answers.iter().any(|(name, _)| name != owner)
    {
        return Err("dns");
    }
    Ok(answers.into_iter().map(|(_, endpoint)| endpoint).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::NetworkManagement::Dns::{
        DNSREC_ADDITIONAL, DNS_A_DATA, DNS_PTR_DATAW, DNS_RECORDW_0, DNS_RECORDW_1,
    };

    #[test]
    fn wide_records_follow_only_the_exact_chain_and_check_all_answers() {
        let wide = |name: &str| name.encode_utf16().chain([0]).collect::<Vec<_>>();
        let mut host = wide("WWW.YouTube.com.");
        let mut canonical = wide("video.example");
        let mut alias = DNS_RECORDW {
            pName: host.as_mut_ptr(),
            wType: DNS_TYPE_CNAME,
            Flags: DNS_RECORDW_0 { DW: DNSREC_ANSWER },
            Data: DNS_RECORDW_1 {
                CNAME: DNS_PTR_DATAW {
                    pNameHost: canonical.as_mut_ptr(),
                },
            },
            ..Default::default()
        };
        let a = |octets| DNS_RECORDW_1 {
            A: DNS_A_DATA {
                IpAddress: u32::from_ne_bytes(octets),
            },
        };
        let mut first = DNS_RECORDW {
            pNext: &raw mut alias,
            pName: canonical.as_mut_ptr(),
            wType: DNS_TYPE_A,
            wDataLength: 4,
            Flags: DNS_RECORDW_0 { DW: DNSREC_ANSWER },
            Data: a([142, 250, 1, 23]),
            ..Default::default()
        };
        let mut other = DNS_RECORDW {
            pNext: &raw mut first,
            Flags: DNS_RECORDW_0 {
                DW: DNSREC_ADDITIONAL,
            },
            Data: a([127, 0, 0, 1]),
            ..first
        };
        // SAFETY: all records and name buffers remain live in this scope.
        unsafe {
            assert_eq!(
                addresses("www.youtube.com", &other).unwrap(),
                [SocketAddr::from(([142, 250, 1, 23], 443))]
            );
            assert_eq!(addresses("discord.com", &other), Err("dns"));
            other.Flags.DW = DNSREC_ANSWER;
            assert_eq!(addresses("www.youtube.com", &other), Err("target"));
        }
        let mut back = DNS_RECORDW {
            pNext: &raw mut alias,
            pName: canonical.as_mut_ptr(),
            Data: DNS_RECORDW_1 {
                CNAME: DNS_PTR_DATAW {
                    pNameHost: host.as_mut_ptr(),
                },
            },
            ..alias
        };
        let cyclic = DNS_RECORDW {
            pNext: &raw mut back,
            pName: host.as_mut_ptr(),
            ..first
        };
        // A -> B -> A cannot authorize even a public A record for A.
        // SAFETY: all three records and both DNS names remain live.
        unsafe {
            assert_eq!(addresses("www.youtube.com", &cyclic), Err("dns"));
        }
    }

    #[test]
    #[ignore = "queries the configured Windows DNS server over TCP for www.youtube.com."]
    fn native_windows_tcp_dns_youtube() {
        let addresses = resolve("www.youtube.com.").unwrap();
        assert!(!addresses.is_empty());
        assert!(addresses.iter().all(|addr| addr.is_ipv4()
            && addr.port() == 443
            && is_safe_public_destination(addr.ip())));
    }
}

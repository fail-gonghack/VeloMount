// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Standard RFC 6762 Multicast DNS (`mDNS`, `224.0.0.251:5353`) and RFC 6763 DNS-Based
//! Service Discovery (`DNS-SD`) client for finding local storage servers on the LAN.
//!
//! Security & Network Citizen Guarantees:
//! - **Zero Unicast IP Scanning / Zero Port Knocking:** Never scans `/24` IP ranges or probes
//!   arbitrary TCP ports, so corporate IDS/EDR/firewall port-scan alarms are never triggered.
//! - **Standard Multicast Queries Only:** Emits standard DNS-SD `PTR` / `SRV` / `TXT` / `A`
//!   queries to `224.0.0.251:5353` for registered storage service types (`_sftp-ssh._tcp`,
//!   `_ssh._tcp`, `_smb._tcp`, `_webdavs._tcp`, `_webdav._tcp`, `_ftps._tcp`, `_ftp._tcp`,
//!   `_nfs._tcp`) over an ephemeral UDP socket (`QU` unicast-response bit set so responses
//!   arrive cleanly even when Windows `dnscache` or Bonjour already holds port `5353`).
//! - **Memory-Safe Packet Parser (`#![forbid(unsafe_code)]`):** Bounds-checked DNS name
//!   decompression with strict pointer-jump caps (`<= 16`) preventing infinite loops on
//!   malformed or malicious LAN packets.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const MDNS_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_PORT: u16 = 5353;

const QTYPE_A: u16 = 1;
const QTYPE_PTR: u16 = 12;
const QTYPE_TXT: u16 = 16;
const QTYPE_AAAA: u16 = 28;
const QTYPE_SRV: u16 = 33;
const QTYPE_ANY: u16 = 255;

const QCLASS_IN: u16 = 1;
const QCLASS_IN_UNICAST_RESPONSE: u16 = 0x8000 | QCLASS_IN;

/// Storage protocol advertised by a standard mDNS / DNS-SD service record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MdnsStorageProtocol {
    Sftp,
    Smb,
    WebDav,
    WebDavs,
    Ftp,
    Ftps,
    Nfs,
}

impl MdnsStorageProtocol {
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Sftp => 22,
            Self::Smb => 445,
            Self::WebDav => 80,
            Self::WebDavs => 443,
            Self::Ftp => 21,
            Self::Ftps => 990,
            Self::Nfs => 2049,
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Sftp => "SFTP",
            Self::Smb => "SMB",
            Self::WebDav => "WebDAV",
            Self::WebDavs => "WebDAVS",
            Self::Ftp => "FTP",
            Self::Ftps => "FTPS",
            Self::Nfs => "NFS",
        }
    }
}

/// Discovered LAN storage server resolved via RFC 6762 / RFC 6763 mDNS DNS-SD.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredLanService {
    pub protocol: MdnsStorageProtocol,
    /// Human-readable DNS-SD instance name (e.g. `"DiskStation"`, `"vaio-testbed"`).
    pub instance_name: String,
    /// Resolved target `.local` hostname from `SRV` (e.g. `"diskstation.local"`).
    pub hostname: String,
    /// Resolved IPv4 (preferred) or IPv6 address of the server.
    pub ip: IpAddr,
    /// Service TCP port from `SRV` (or protocol default).
    pub port: u16,
    /// Optional advertised path from RFC 6763 `TXT` `path=...` (e.g. `"/dav"`, `"/srv/nfs"`).
    pub path: Option<String>,
    /// True when discovered specifically via `_sftp-ssh._tcp` rather than generic `_ssh._tcp`.
    pub explicit_sftp: bool,
}

const QUERIED_SERVICE_TYPES: &[(&str, MdnsStorageProtocol, bool)] = &[
    ("_sftp-ssh._tcp.local", MdnsStorageProtocol::Sftp, true),
    ("_ssh._tcp.local", MdnsStorageProtocol::Sftp, false),
    ("_smb._tcp.local", MdnsStorageProtocol::Smb, false),
    ("_webdavs._tcp.local", MdnsStorageProtocol::WebDavs, false),
    ("_webdav._tcp.local", MdnsStorageProtocol::WebDav, false),
    ("_ftps._tcp.local", MdnsStorageProtocol::Ftps, false),
    ("_ftp._tcp.local", MdnsStorageProtocol::Ftp, false),
    ("_nfs._tcp.local", MdnsStorageProtocol::Nfs, false),
];

/// Performs an on-demand RFC 6762 / RFC 6763 mDNS multicast DNS-SD query for `timeout`
/// (clamped between `200 ms` and `3000 ms`) and returns deduplicated local storage servers.
pub fn discover_lan_storage_services(timeout: Duration) -> Vec<DiscoveredLanService> {
    let budget = timeout.clamp(Duration::from_millis(200), Duration::from_millis(3000));
    let deadline = Instant::now() + budget;

    let lan_ip = detect_primary_lan_ipv4().unwrap_or(Ipv4Addr::UNSPECIFIED);
    let sock = match UdpSocket::bind(SocketAddr::from((lan_ip, 0)))
        .or_else(|_| UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))))
    {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };

    let _ = sock.join_multicast_v4(&MDNS_MULTICAST_V4, &lan_ip);
    let _ = sock.set_multicast_loop_v4(true);
    let _ = sock.set_multicast_ttl_v4(255);

    // Optional secondary socket bound to `0.0.0.0:5353` when free to also catch pure-multicast
    // replies from legacy responders that ignore the RFC 6762 `QU` unicast-response bit.
    let mcast_listener = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, MDNS_PORT)))
        .ok()
        .inspect(|ms| {
            let _ = ms.join_multicast_v4(&MDNS_MULTICAST_V4, &lan_ip);
            let _ = ms.set_nonblocking(true);
        });

    let dest = SocketAddr::from((MDNS_MULTICAST_V4, MDNS_PORT));
    let service_names: Vec<&str> = QUERIED_SERVICE_TYPES.iter().map(|(s, _, _)| *s).collect();

    // Wave 1: Unicast-response (`QU`) DNS-SD `PTR` query across all storage service types
    let q_qu = build_mdns_query_packet(&service_names, QTYPE_PTR, QCLASS_IN_UNICAST_RESPONSE);
    let _ = sock.send_to(&q_qu, dest);

    let mut acc = MdnsAccumulator::default();
    let mut asked_instances: HashSet<String> = HashSet::new();
    let mut sent_second_wave = false;
    let second_wave_at = Instant::now() + (budget / 3).max(Duration::from_millis(180));

    let mut rx_buf = [0u8; 4096];
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }

        if !sent_second_wave && now >= second_wave_at {
            sent_second_wave = true;
            // Re-send `QM` + `QU` in case a Wi-Fi multicast frame was dropped
            let q_qm = build_mdns_query_packet(&service_names, QTYPE_PTR, QCLASS_IN);
            let _ = sock.send_to(&q_qm, dest);
            let _ = sock.send_to(&q_qu, dest);
        }

        // Drain any multicast replies on `:5353` if we hold it
        if let Some(ref ms) = mcast_listener {
            while let Ok((n, src)) = ms.recv_from(&mut rx_buf) {
                acc.ingest_packet(&rx_buf[..n], Some(src.ip()));
            }
        }

        // Issue targeted follow-up `SRV`/`TXT`/`A` queries for any `PTR` instances still missing SRV/IP
        let missing = acc.instances_needing_resolution(&asked_instances);
        if !missing.is_empty() {
            let refs: Vec<&str> = missing.iter().map(String::as_str).collect();
            let q_any = build_mdns_query_packet(&refs, QTYPE_ANY, QCLASS_IN_UNICAST_RESPONSE);
            let _ = sock.send_to(&q_any, dest);
            for m in missing {
                asked_instances.insert(m);
            }
        }

        let wait = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(90));
        if wait.is_zero() {
            break;
        }
        let _ = sock.set_read_timeout(Some(wait));
        match sock.recv_from(&mut rx_buf) {
            Ok((n, src)) => {
                acc.ingest_packet(&rx_buf[..n], Some(src.ip()));
            }
            Err(_) => continue,
        }
    }

    if let Some(ref ms) = mcast_listener {
        while let Ok((n, src)) = ms.recv_from(&mut rx_buf) {
            acc.ingest_packet(&rx_buf[..n], Some(src.ip()));
        }
    }

    acc.finalize()
}

/// Determines the primary outbound LAN IPv4 interface without sending a single packet on the wire.
fn detect_primary_lan_ipv4() -> Option<Ipv4Addr> {
    let probe = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).ok()?;
    probe
        .connect(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 80)))
        .ok()?;
    match probe.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
        _ => None,
    }
}

// ─── DNS Wire Packet Builder & Bounds-Checked Parser ─────────────────────────

pub(crate) fn build_mdns_query_packet(names: &[&str], qtype: u16, qclass: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(12 + names.len() * 36);
    // DNS Header: ID=0, Flags=0 (standard query), QDCOUNT=names.len(), AN=0, NS=0, AR=0
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&(names.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    for name in names {
        encode_dns_name(&mut pkt, name);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&qclass.to_be_bytes());
    }
    pkt
}

fn encode_dns_name(out: &mut Vec<u8>, fqdn: &str) {
    for label in fqdn.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            continue;
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
}

#[derive(Clone, Debug)]
struct PtrInstance {
    full_instance: String,
    instance_label: String,
    protocol: MdnsStorageProtocol,
    explicit_sftp: bool,
    sender_ip: Option<IpAddr>,
}

#[derive(Clone, Debug)]
struct SrvTarget {
    port: u16,
    target_host: String,
    sender_ip: Option<IpAddr>,
}

#[derive(Default)]
pub(crate) struct MdnsAccumulator {
    ptrs: HashMap<String, PtrInstance>,
    srvs: HashMap<String, SrvTarget>,
    txts: HashMap<String, HashMap<String, String>>,
    host_v4: HashMap<String, Ipv4Addr>,
    host_v6: HashMap<String, Ipv6Addr>,
}

impl MdnsAccumulator {
    fn instances_needing_resolution(&self, already_asked: &HashSet<String>) -> Vec<String> {
        let mut out = Vec::new();
        for inst_key in self.ptrs.keys() {
            if already_asked.contains(inst_key) {
                continue;
            }
            let has_complete = match self.srvs.get(inst_key) {
                Some(srv) => {
                    let hk = srv.target_host.to_ascii_lowercase();
                    self.host_v4.contains_key(&hk) || self.host_v6.contains_key(&hk)
                }
                None => false,
            };
            if !has_complete {
                out.push(inst_key.clone());
            }
        }
        out
    }

    pub(crate) fn ingest_packet(&mut self, pkt: &[u8], sender_ip: Option<IpAddr>) {
        if pkt.len() < 12 {
            return;
        }
        let qd_count = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        let an_count = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
        let ns_count = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
        let ar_count = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;

        let total_rr = an_count.saturating_add(ns_count).saturating_add(ar_count);
        if qd_count > 128 || total_rr == 0 || total_rr > 256 {
            return;
        }

        let mut offset = 12usize;
        // Skip Question section
        for _ in 0..qd_count {
            let Some((_, next_off)) = read_dns_name(pkt, offset) else {
                return;
            };
            if next_off + 4 > pkt.len() {
                return;
            }
            offset = next_off + 4;
        }

        // Parse Answer + Authority + Additional Resource Records
        for _ in 0..total_rr {
            let Some((rr_name, next_off)) = read_dns_name(pkt, offset) else {
                return;
            };
            if next_off + 10 > pkt.len() {
                return;
            }
            let rtype = u16::from_be_bytes([pkt[next_off], pkt[next_off + 1]]);
            let ttl = u32::from_be_bytes([
                pkt[next_off + 4],
                pkt[next_off + 5],
                pkt[next_off + 6],
                pkt[next_off + 7],
            ]);
            let rd_len = u16::from_be_bytes([pkt[next_off + 8], pkt[next_off + 9]]) as usize;
            let rdata_start = next_off + 10;
            let Some(rdata_end) = rdata_start.checked_add(rd_len) else {
                return;
            };
            if rdata_end > pkt.len() {
                return;
            }
            offset = rdata_end;

            // Goodbye packet (`TTL == 0`) means the service is shutting down; ignore it
            if ttl == 0 {
                continue;
            }

            let name_key = rr_name.trim_end_matches('.').to_ascii_lowercase();
            match rtype {
                QTYPE_PTR => {
                    let Some((target, _)) = read_dns_name(pkt, rdata_start) else {
                        continue;
                    };
                    let target_clean = target.trim_end_matches('.');
                    if let Some((proto, explicit_sftp, inst_label)) =
                        classify_service_instance(&name_key, target_clean)
                    {
                        self.ptrs.insert(
                            target_clean.to_ascii_lowercase(),
                            PtrInstance {
                                full_instance: target_clean.to_string(),
                                instance_label: inst_label,
                                protocol: proto,
                                explicit_sftp,
                                sender_ip,
                            },
                        );
                    }
                }
                QTYPE_SRV => {
                    if rd_len < 7 {
                        continue;
                    }
                    let port = u16::from_be_bytes([pkt[rdata_start + 4], pkt[rdata_start + 5]]);
                    let Some((target_host, _)) = read_dns_name(pkt, rdata_start + 6) else {
                        continue;
                    };
                    let clean_host = target_host.trim_end_matches('.').to_string();
                    // Also auto-register direct SRV advertisements even if PTR frame was missed
                    if !self.ptrs.contains_key(&name_key) {
                        if let Some((proto, explicit_sftp, inst_label)) =
                            classify_direct_instance_fqdn(rr_name.trim_end_matches('.'))
                        {
                            self.ptrs.insert(
                                name_key.clone(),
                                PtrInstance {
                                    full_instance: rr_name.trim_end_matches('.').to_string(),
                                    instance_label: inst_label,
                                    protocol: proto,
                                    explicit_sftp,
                                    sender_ip,
                                },
                            );
                        }
                    }
                    self.srvs.insert(
                        name_key,
                        SrvTarget {
                            port,
                            target_host: clean_host,
                            sender_ip,
                        },
                    );
                }
                QTYPE_TXT => {
                    let kv = parse_txt_rdata(&pkt[rdata_start..rdata_end]);
                    if !kv.is_empty() {
                        self.txts.insert(name_key, kv);
                    }
                }
                QTYPE_A if rd_len == 4 => {
                    let ip = Ipv4Addr::new(
                        pkt[rdata_start],
                        pkt[rdata_start + 1],
                        pkt[rdata_start + 2],
                        pkt[rdata_start + 3],
                    );
                    if !ip.is_unspecified() && !ip.is_loopback() {
                        self.host_v4.insert(name_key, ip);
                    }
                }
                QTYPE_AAAA if rd_len == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&pkt[rdata_start..rdata_end]);
                    let ip6 = Ipv6Addr::from(octets);
                    if !ip6.is_unspecified() && !ip6.is_loopback() {
                        self.host_v6.insert(name_key, ip6);
                    }
                }
                _ => {}
            }
        }
    }

    pub(crate) fn finalize(self) -> Vec<DiscoveredLanService> {
        // Deduplicate by `(protocol, ip, port)` — preferring `_sftp-ssh._tcp` over `_ssh._tcp`
        let mut dedup: BTreeMap<(MdnsStorageProtocol, String, u16), DiscoveredLanService> =
            BTreeMap::new();

        for (inst_key, ptr) in self.ptrs {
            let (port, hostname, fallback_ip) = match self.srvs.get(&inst_key) {
                Some(srv) => (
                    if srv.port == 0 {
                        ptr.protocol.default_port()
                    } else {
                        srv.port
                    },
                    srv.target_host.clone(),
                    srv.sender_ip.or(ptr.sender_ip),
                ),
                None => continue,
            };

            let host_key = hostname.trim_end_matches('.').to_ascii_lowercase();
            let resolved_ip = if let Some(&v4) = self.host_v4.get(&host_key) {
                IpAddr::V4(v4)
            } else if let Some(IpAddr::V4(v4)) = fallback_ip.filter(|ip| !ip.is_loopback()) {
                IpAddr::V4(v4)
            } else if let Some(&v6) = self.host_v6.get(&host_key) {
                IpAddr::V6(v6)
            } else if let Some(ip) = fallback_ip.filter(|ip| !ip.is_loopback()) {
                ip
            } else {
                continue;
            };

            let path = self
                .txts
                .get(&inst_key)
                .and_then(|kv| kv.get("path"))
                .map(|p| {
                    let trimmed = p.trim();
                    if trimmed.starts_with('/') {
                        trimmed.to_string()
                    } else {
                        format!("/{trimmed}")
                    }
                })
                .filter(|p| !p.is_empty());

            let candidate = DiscoveredLanService {
                protocol: ptr.protocol,
                instance_name: if ptr.instance_label.trim().is_empty() {
                    ptr.full_instance
                } else {
                    ptr.instance_label
                },
                hostname,
                ip: resolved_ip,
                port,
                path,
                explicit_sftp: ptr.explicit_sftp,
            };

            let key = (candidate.protocol, candidate.ip.to_string(), candidate.port);
            match dedup.get(&key) {
                Some(existing) if existing.explicit_sftp && !candidate.explicit_sftp => {}
                _ => {
                    dedup.insert(key, candidate);
                }
            }
        }

        let mut list: Vec<DiscoveredLanService> = dedup.into_values().collect();
        list.sort_by(|a, b| {
            a.instance_name
                .to_lowercase()
                .cmp(&b.instance_name.to_lowercase())
                .then_with(|| a.protocol.cmp(&b.protocol))
                .then_with(|| a.port.cmp(&b.port))
        });
        list
    }
}

fn classify_service_instance(
    ptr_service_lower: &str,
    target_fqdn: &str,
) -> Option<(MdnsStorageProtocol, bool, String)> {
    for &(svc, proto, explicit_sftp) in QUERIED_SERVICE_TYPES {
        if ptr_service_lower == svc {
            let suffix_len = svc.len();
            let label = if target_fqdn.len() > suffix_len + 1
                && target_fqdn
                    .to_ascii_lowercase()
                    .ends_with(&format!(".{svc}"))
            {
                &target_fqdn[..target_fqdn.len() - suffix_len - 1]
            } else {
                target_fqdn
            };
            return Some((proto, explicit_sftp, unescape_dns_sd_label(label)));
        }
    }
    None
}

fn classify_direct_instance_fqdn(fqdn: &str) -> Option<(MdnsStorageProtocol, bool, String)> {
    let lower = fqdn.to_ascii_lowercase();
    for &(svc, proto, explicit_sftp) in QUERIED_SERVICE_TYPES {
        let dot_svc = format!(".{svc}");
        if lower.ends_with(&dot_svc) && fqdn.len() > dot_svc.len() {
            let label = &fqdn[..fqdn.len() - dot_svc.len()];
            return Some((proto, explicit_sftp, unescape_dns_sd_label(label)));
        }
    }
    None
}

/// Decodes RFC 1035 / RFC 6763 `\DDD` decimal escapes and `\.` escaped characters in instance labels.
fn unescape_dns_sd_label(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            if i + 3 < bytes.len()
                && bytes[i + 1].is_ascii_digit()
                && bytes[i + 2].is_ascii_digit()
                && bytes[i + 3].is_ascii_digit()
            {
                let val = (bytes[i + 1] - b'0') as u16 * 100
                    + (bytes[i + 2] - b'0') as u16 * 10
                    + (bytes[i + 3] - b'0') as u16;
                if val <= 255 {
                    out.push(val as u8);
                    i += 4;
                    continue;
                }
            }
            out.push(bytes[i + 1]);
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).trim().to_string()
}

fn parse_txt_rdata(rdata: &[u8]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut pos = 0usize;
    while pos < rdata.len() {
        let slen = rdata[pos] as usize;
        pos += 1;
        if slen == 0 || pos + slen > rdata.len() {
            if pos + slen > rdata.len() {
                break;
            }
            continue;
        }
        if let Ok(entry) = core::str::from_utf8(&rdata[pos..pos + slen]) {
            if let Some((k, v)) = entry.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                if !key.is_empty() {
                    map.insert(key, v.trim().to_string());
                }
            }
        }
        pos += slen;
    }
    map
}

/// Reads a DNS domain name starting at `start_offset` with RFC 1035 `0xC0` pointer compression
/// support and strict loop/bounds protection (`MAX_JUMPS = 16`, `MAX_LEN = 255`).
fn read_dns_name(pkt: &[u8], start_offset: usize) -> Option<(String, usize)> {
    if start_offset >= pkt.len() {
        return None;
    }
    let mut labels: Vec<String> = Vec::new();
    let mut cur = start_offset;
    let mut end_after_first = None;
    let mut jumps = 0usize;
    let mut total_chars = 0usize;

    loop {
        if cur >= pkt.len() {
            return None;
        }
        let len_byte = pkt[cur];
        if len_byte == 0 {
            let next = end_after_first.unwrap_or(cur + 1);
            return Some((labels.join("."), next));
        }
        // RFC 1035 pointer compression (`11xxxxxx xxxxxxxx`)
        if (len_byte & 0xC0) == 0xC0 {
            if cur + 1 >= pkt.len() {
                return None;
            }
            if end_after_first.is_none() {
                end_after_first = Some(cur + 2);
            }
            jumps += 1;
            if jumps > 16 {
                return None; // Reject malicious compression pointer loops
            }
            let ptr = (((len_byte & 0x3F) as usize) << 8) | (pkt[cur + 1] as usize);
            if ptr >= pkt.len() || ptr == cur {
                return None;
            }
            cur = ptr;
            continue;
        }
        if (len_byte & 0xC0) != 0 {
            return None; // Reserved extended label bits
        }

        let label_len = len_byte as usize;
        cur += 1;
        if cur + label_len > pkt.len() {
            return None;
        }
        total_chars += label_len + 1;
        if total_chars > 256 {
            return None;
        }

        // Escape internal dots inside a single label so `Instance.Name._smb._tcp.local` preserves its prefix
        let raw_label = String::from_utf8_lossy(&pkt[cur..cur + label_len]);
        labels.push(raw_label.replace('.', "\\."));
        cur += label_len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_rr(
        pkt: &mut Vec<u8>,
        name: &str,
        rtype: u16,
        ttl: u32,
        rdata: &[u8],
    ) {
        encode_dns_name(pkt, name);
        pkt.extend_from_slice(&rtype.to_be_bytes());
        pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&ttl.to_be_bytes());
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(rdata);
    }

    #[test]
    fn parses_dns_sd_ptr_srv_txt_and_a_records_and_deduplicates_ssh_sftp() {
        let mut pkt = Vec::new();
        // Header: Response (0x8400), QD=0, AN=7, NS=0, AR=0
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0x8400u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&7u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());

        // 1. Both `_ssh._tcp` and `_sftp-ssh._tcp` advertised by `Home\032NAS` on 192.168.1.10:2222
        let mut ptr_sftp = Vec::new();
        encode_dns_name(&mut ptr_sftp, "Home\\032NAS._sftp-ssh._tcp.local");
        push_rr(&mut pkt, "_sftp-ssh._tcp.local", QTYPE_PTR, 120, &ptr_sftp);

        let mut ptr_ssh = Vec::new();
        encode_dns_name(&mut ptr_ssh, "Home\\032NAS._ssh._tcp.local");
        push_rr(&mut pkt, "_ssh._tcp.local", QTYPE_PTR, 120, &ptr_ssh);

        let mut srv_sftp = Vec::new();
        srv_sftp.extend_from_slice(&0u16.to_be_bytes()); // priority
        srv_sftp.extend_from_slice(&0u16.to_be_bytes()); // weight
        srv_sftp.extend_from_slice(&2222u16.to_be_bytes()); // port
        encode_dns_name(&mut srv_sftp, "homenas.local");
        push_rr(
            &mut pkt,
            "Home\\032NAS._sftp-ssh._tcp.local",
            QTYPE_SRV,
            120,
            &srv_sftp,
        );
        push_rr(
            &mut pkt,
            "Home\\032NAS._ssh._tcp.local",
            QTYPE_SRV,
            120,
            &srv_sftp,
        );

        // 2. WebDAVS with RFC 6763 TXT `path=/dav`
        let mut ptr_dav = Vec::new();
        encode_dns_name(&mut ptr_dav, "Nextcloud._webdavs._tcp.local");
        push_rr(&mut pkt, "_webdavs._tcp.local", QTYPE_PTR, 120, &ptr_dav);

        let mut srv_dav = Vec::new();
        srv_dav.extend_from_slice(&0u16.to_be_bytes());
        srv_dav.extend_from_slice(&0u16.to_be_bytes());
        srv_dav.extend_from_slice(&5006u16.to_be_bytes());
        encode_dns_name(&mut srv_dav, "homenas.local");
        push_rr(
            &mut pkt,
            "Nextcloud._webdavs._tcp.local",
            QTYPE_SRV,
            120,
            &srv_dav,
        );

        let txt_entry = b"path=/dav";
        let mut txt_rdata = vec![txt_entry.len() as u8];
        txt_rdata.extend_from_slice(txt_entry);
        push_rr(
            &mut pkt,
            "Nextcloud._webdavs._tcp.local",
            QTYPE_TXT,
            120,
            &txt_rdata,
        );

        // 3. `A` record for `homenas.local` -> `192.168.1.10`
        let mut acc = MdnsAccumulator::default();
        acc.ingest_packet(&pkt, None);

        let mut a_pkt = Vec::new();
        a_pkt.extend_from_slice(&0u16.to_be_bytes());
        a_pkt.extend_from_slice(&0x8400u16.to_be_bytes());
        a_pkt.extend_from_slice(&0u16.to_be_bytes());
        a_pkt.extend_from_slice(&1u16.to_be_bytes());
        a_pkt.extend_from_slice(&0u16.to_be_bytes());
        a_pkt.extend_from_slice(&0u16.to_be_bytes());
        push_rr(&mut a_pkt, "homenas.local", QTYPE_A, 120, &[192, 168, 1, 10]);
        acc.ingest_packet(&a_pkt, None);

        let found = acc.finalize();
        assert_eq!(found.len(), 2, "must deduplicate _ssh and _sftp-ssh on same IP:port");
        assert_eq!(found[0].instance_name, "Home NAS");
        assert_eq!(found[0].protocol, MdnsStorageProtocol::Sftp);
        assert_eq!(found[0].ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)));
        assert_eq!(found[0].port, 2222);
        assert!(found[0].explicit_sftp);

        assert_eq!(found[1].instance_name, "Nextcloud");
        assert_eq!(found[1].protocol, MdnsStorageProtocol::WebDavs);
        assert_eq!(found[1].port, 5006);
        assert_eq!(found[1].path.as_deref(), Some("/dav"));
    }

    #[test]
    fn rejects_malicious_dns_compression_pointer_cycle_without_hanging() {
        // Malicious DNS packet where offset 12 has a compression pointer `0xC0 0x0C` pointing to itself
        let malicious = [
            0x00, 0x00, 0x84, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
            0x00, 0x0C, 0x00, 0x01,
        ];
        assert!(read_dns_name(&malicious, 12).is_none());

        // Mutual 2-node pointer cycle: offset 12 -> 14, offset 14 -> 12
        let cycle2 = [
            0x00, 0x00, 0x84, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0E,
            0xC0, 0x0C, 0x00, 0x0C, 0x00, 0x01,
        ];
        assert!(read_dns_name(&cycle2, 12).is_none());
    }
}

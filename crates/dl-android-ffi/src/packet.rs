use std::collections::BTreeSet;

/// Checks if `query_domain` (lowercase) matches any blocked domain exactly or as a subdomain.
pub fn domain_matches_blocklist(query_domain: &str, blocked_domains: &BTreeSet<String>) -> bool {
    let clean = query_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let clean = clean.strip_prefix("www.").unwrap_or(&clean);
    if clean.is_empty() {
        return false;
    }
    if blocked_domains.contains(clean) {
        return true;
    }
    let mut rest = clean;
    while let Some(idx) = rest.find('.') {
        rest = &rest[idx + 1..];
        if blocked_domains.contains(rest) {
            return true;
        }
    }
    false
}

/// Parses the first QNAME from a standard RFC-1035 DNS query UDP payload.
/// Returns `None` for responses (`QR=1`), malformed/truncated packets, or pointer loops.
pub fn parse_dns_query_domain(udp_payload: &[u8]) -> Option<String> {
    // DNS header is 12 bytes
    if udp_payload.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([udp_payload[2], udp_payload[3]]);
    // QR bit (0x8000) must be 0 (query)
    if (flags & 0x8000) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([udp_payload[4], udp_payload[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut pos = 12usize;
    let mut labels = Vec::new();
    let mut total_len = 0usize;

    loop {
        if pos >= udp_payload.len() {
            return None;
        }
        let len = udp_payload[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        // Reject compression pointers in question name (RFC-1035 queries start uncompressed)
        if (len & 0xC0) != 0 || len > 63 {
            return None;
        }
        pos += 1;
        if pos + len > udp_payload.len() {
            return None;
        }
        let label_bytes = &udp_payload[pos..pos + len];
        let label = std::str::from_utf8(label_bytes).ok()?;
        total_len += len + 1;
        if total_len > 255 {
            return None;
        }
        labels.push(label.to_ascii_lowercase());
        pos += len;
    }

    // Must have QTYPE (2) + QCLASS (2) following QNAME
    if pos + 4 > udp_payload.len() || labels.is_empty() {
        return None;
    }

    Some(labels.join("."))
}

/// Synthesizes a valid RFC-1035 DNS NXDOMAIN response for a blocked DNS query packet.
/// Copies TxID and the first Question section verbatim and sets QR=1, AA=1, RA=1, RCODE=3.
pub fn build_dns_nxdomain_response(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    if (flags & 0x8000) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount == 0 {
        return None;
    }

    // Find end of first question section (QNAME + QTYPE + QCLASS)
    let mut pos = 12usize;
    loop {
        if pos >= query.len() {
            return None;
        }
        let len = query[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if (len & 0xC0) != 0 || len > 63 {
            return None;
        }
        pos += 1 + len;
    }
    let question_end = pos + 4;
    if question_end > query.len() {
        return None;
    }

    let mut resp = Vec::with_capacity(question_end);
    // Transaction ID
    resp.extend_from_slice(&query[0..2]);
    // Flags: QR=1 (0x8000) | preserve RD (0x0100) | AA=1 (0x0400) | RA=1 (0x0080) | RCODE=3 (NXDOMAIN)
    let rd = flags & 0x0100;
    let resp_flags: u16 = 0x8483 | rd;
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    // Echo Question verbatim
    resp.extend_from_slice(&query[12..question_end]);
    Some(resp)
}

/// Extracts the TLS Server Name Indication (SNI) hostname from a TLS ClientHello TCP payload.
/// Pure Rust, zero panics on malformed or truncated payloads.
pub fn extract_tls_sni(tcp_payload: &[u8]) -> Option<String> {
    // TLS Record header: 5 bytes (type=0x16 Handshake, version 2B, length 2B)
    if tcp_payload.len() < 5 || tcp_payload[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([tcp_payload[3], tcp_payload[4]]) as usize;
    let record_end = (5 + record_len).min(tcp_payload.len());
    let mut pos = 5usize;

    // Handshake header: 4 bytes (type=0x01 ClientHello, length 3B)
    if pos + 4 > record_end || tcp_payload[pos] != 0x01 {
        return None;
    }
    pos += 4;

    // ClientHello: legacy_version (2) + random (32) = 34 bytes
    if pos + 34 > record_end {
        return None;
    }
    pos += 34;

    // Session ID: 1-byte length + bytes
    if pos >= record_end {
        return None;
    }
    let session_id_len = tcp_payload[pos] as usize;
    pos += 1 + session_id_len;
    if pos + 2 > record_end {
        return None;
    }

    // Cipher suites: 2-byte length + bytes
    let cipher_len = u16::from_be_bytes([tcp_payload[pos], tcp_payload[pos + 1]]) as usize;
    pos += 2 + cipher_len;
    if pos >= record_end {
        return None;
    }

    // Compression methods: 1-byte length + bytes
    let comp_len = tcp_payload[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > record_end {
        return None;
    }

    // Extensions total length: 2 bytes
    let ext_total_len = u16::from_be_bytes([tcp_payload[pos], tcp_payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(record_end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([tcp_payload[pos], tcp_payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([tcp_payload[pos + 2], tcp_payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            return None;
        }
        // SNI extension type = 0x0000
        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len = u16::from_be_bytes([tcp_payload[pos], tcp_payload[pos + 1]]) as usize;
            let list_end = (pos + 2 + list_len).min(pos + ext_len);
            let mut sni_pos = pos + 2;
            while sni_pos + 3 <= list_end {
                let name_type = tcp_payload[sni_pos];
                let name_len =
                    u16::from_be_bytes([tcp_payload[sni_pos + 1], tcp_payload[sni_pos + 2]])
                        as usize;
                sni_pos += 3;
                if sni_pos + name_len > list_end {
                    return None;
                }
                if name_type == 0x00 && name_len > 0 && name_len <= 253 {
                    let host = std::str::from_utf8(&tcp_payload[sni_pos..sni_pos + name_len]).ok()?;
                    return Some(host.to_ascii_lowercase());
                }
                sni_pos += name_len;
            }
        }
        pos += ext_len;
    }

    None
}

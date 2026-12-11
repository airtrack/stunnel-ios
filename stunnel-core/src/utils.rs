use smoltcp::wire::{Ipv4Address, Ipv6Address};

pub fn is_private_v4(addr: Ipv4Address) -> bool {
    let octets = addr.octets();
    // 10.0.0.0/8
    if octets[0] == 10 {
        return true;
    }
    // 172.16.0.0/12
    if octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31 {
        return true;
    }
    // 192.168.0.0/16
    if octets[0] == 192 && octets[1] == 168 {
        return true;
    }
    // 127.0.0.0/8
    if octets[0] == 127 {
        return true;
    }
    // 169.254.0.0/16
    if octets[0] == 169 && octets[1] == 254 {
        return true;
    }
    false
}

pub fn is_private_v6(addr: Ipv6Address) -> bool {
    if addr.is_loopback() || addr.is_unspecified() {
        return true;
    }
    if let Some(v4) = addr.to_ipv4_mapped() {
        return is_private_v4(v4);
    }
    let first = addr.segments()[0];
    // Unique local addresses (fc00::/7) and link-local addresses (fe80::/10)
    (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
}

#[cfg(test)]
mod tests {
    use smoltcp::wire::Ipv6Address;

    use super::is_private_v6;

    #[test]
    fn is_private_v6_classifies_loopback_ula_link_local_and_public() {
        assert!(is_private_v6(Ipv6Address::LOCALHOST));
        assert!(is_private_v6(Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)));
        assert!(is_private_v6(Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)));
        assert!(!is_private_v6(Ipv6Address::new(
            0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111
        )));
    }
}

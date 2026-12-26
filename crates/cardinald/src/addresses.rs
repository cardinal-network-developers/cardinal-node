//! This device's addresses, and which of them another device can use
//! (D316, `contact.md#when-the-inviter-is-offline`).
//!
//! Every interface address is read (`getifaddrs` on Linux, Android and
//! other Unix systems; `GetAdaptersAddresses` on Windows) and judged:
//!
//! - **loopback** (the loopback interface, 127/8, ::1) and **link-local**
//!   (169.254/16, fe80::/10): never offered;
//! - **mobile carrier**: an interface a phone's modem gives (Android names
//!   them `rmnet*`, `rmnet_data*`, `ccmni*`, `seth_*`, and the 464XLAT
//!   interface `v4-*` or `clat*`; Linux `wwan*` and `wwp*`; Windows says so
//!   by its interface type, WWAN), or, on an interface that is no tunnel, a
//!   shared address (100.64/10, RFC 6598) or a 464XLAT one (192.0.0.0/29):
//!   never offered;
//! - **VPN**: a point-to-point interface (WireGuard's, `tun*`, `ppp*`, and
//!   Android's VPN, a tun interface), one named `wg*`, `tun*`, `tap*`,
//!   `utun*`, `ppp*`, `tailscale*` or `zt*`, or, on Windows, a tunnel, PPP
//!   or virtual interface type (WireGuard's and Wintun's adapters);
//! - **local network**: anything else (Wi-Fi, Ethernet, a bridge).
//!
//! Where the app that embeds the service names an interface as a mobile
//! carrier's or a VPN's ([`APP_SAYS`]), its word is taken over the name
//! and flag rules, as Windows' interface type is; loopback and link-local
//! are still judged so. On Android the app knows it from the system
//! (`ConnectivityManager`), where the service sees only names.
//!
//! A local network's address is offered before a VPN's. Only IPv4
//! addresses are offered: the service listens on 0.0.0.0 unless told
//! otherwise, and an IPv6 address on a local network is no help to a
//! device that dials IPv4.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// What an address of this device is good for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Loopback,
    LinkLocal,
    /// Wi-Fi, Ethernet, a bridge.
    LocalNetwork,
    /// A tunnel: WireGuard, a tun or PPP interface, Android's VPN.
    Vpn,
    /// What a mobile carrier gives a phone.
    Carrier,
}

impl Kind {
    /// Whether another device can reach this one at it: a local network's
    /// address or a VPN's (D316).
    pub fn offered(self) -> bool {
        matches!(self, Kind::LocalNetwork | Kind::Vpn)
    }
}

/// One address of this device, judged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Own {
    /// The interface's name, as the system gives it.
    pub interface: String,
    pub ip: Ipv4Addr,
    /// The subnet's prefix length.
    pub prefix: u8,
    pub kind: Kind,
}

impl Own {
    /// Whether `ip` is in this address's subnet.
    pub fn holds(&self, ip: IpAddr) -> bool {
        let IpAddr::V4(v4) = ip.to_canonical() else {
            return false;
        };
        let mask = u32::MAX
            .checked_shl(32 - u32::from(self.prefix.min(32)))
            .unwrap_or(0);
        u32::from(v4) & mask == u32::from(self.ip) & mask
    }
}

/// What the system says of one interface, as [`classify`] reads it.
#[derive(Clone, Debug, Default)]
pub struct Seen {
    pub name: String,
    pub loopback: bool,
    pub point_to_point: bool,
    /// What the platform itself says the interface is, where it says
    /// (Windows' interface type); `None` leaves it to the name and flags.
    pub said: Option<Kind>,
}

/// Interface names a mobile carrier's modem gives, by prefix.
const CARRIER_NAMES: &[&str] = &[
    "rmnet",
    "ccmni",
    "seth_",
    "v4-",
    "clat",
    "wwan",
    "wwp",
    "pdp",
    "cdma_rmnet",
];

/// Interface names of tunnels, by prefix.
const VPN_NAMES: &[&str] = &[
    "wg",
    "tun",
    "tap",
    "utun",
    "ppp",
    "tailscale",
    "zt",
    "ipsec",
];

/// The shared address space carriers use behind their NAT (RFC 6598).
fn shared(v4: Ipv4Addr) -> bool {
    let [a, b, ..] = v4.octets();
    a == 100 && (64..128).contains(&b)
}

/// The 464XLAT range a carrier gives a phone's IPv4 on an IPv6-only
/// network (RFC 7335).
fn xlat(v4: Ipv4Addr) -> bool {
    let [a, b, c, d] = v4.octets();
    (a, b, c) == (192, 0, 0) && d < 8
}

/// Judges one address of an interface.
pub fn classify(seen: &Seen, ip: IpAddr) -> Kind {
    let ip = ip.to_canonical();
    if seen.loopback || ip.is_loopback() || seen.said == Some(Kind::Loopback) {
        return Kind::Loopback;
    }
    let link_local = match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    };
    if link_local {
        return Kind::LinkLocal;
    }
    if let Some(said) = seen.said {
        return said;
    }
    let name = seen.name.to_ascii_lowercase();
    if CARRIER_NAMES.iter().any(|p| name.starts_with(p)) {
        return Kind::Carrier;
    }
    if seen.point_to_point || VPN_NAMES.iter().any(|p| name.starts_with(p)) {
        return Kind::Vpn;
    }
    match ip {
        IpAddr::V4(v4) if shared(v4) || xlat(v4) => Kind::Carrier,
        _ => Kind::LocalNetwork,
    }
}

/// Judges an address of another device's, as a host's grant gives it:
/// by its range alone, since nothing else of that device is known here.
/// Loopback, link-local and a carrier's shared or 464XLAT ranges are
/// judged so; every other address could be a local network's.
pub fn judge_range(ip: IpAddr) -> Kind {
    classify(&Seen::default(), ip)
}

/// This device's IPv4 addresses, each judged, in the order the system
/// lists its interfaces, with the embedding app's word on its interfaces
/// ([`app_says`]) taken over the name rules.
pub fn all() -> Vec<Own> {
    let found = match std::env::var("CARDINAL2_TEST_INTERFACES") {
        Ok(named) if cfg!(debug_assertions) => test_interfaces(&named),
        _ => system::interfaces(),
    };
    judge_all(found, &app_says())
}

/// Each IPv4 address found, judged: where the app named its interface,
/// as the app said.
fn judge_all(found: Vec<(Seen, IpAddr, u8)>, app: &[(String, Kind)]) -> Vec<Own> {
    found
        .into_iter()
        .filter_map(|(mut seen, ip, prefix)| {
            let IpAddr::V4(v4) = ip.to_canonical() else {
                return None;
            };
            if let Some((_, kind)) = app.iter().find(|(name, _)| *name == seen.name) {
                seen.said = Some(*kind);
            }
            Some(Own {
                kind: classify(&seen, ip),
                interface: seen.name,
                ip: v4,
                prefix,
            })
        })
        .collect()
}

/// What a test names as this device's interfaces: `CARDINAL2_TEST_INTERFACES`,
/// entries split by `;`, each `name [loopback] [p2p] address/prefix`.
fn test_interfaces(named: &str) -> Vec<(Seen, IpAddr, u8)> {
    named
        .split(';')
        .filter_map(|e| {
            let words: Vec<&str> = e.split_whitespace().collect();
            let (name, rest) = words.split_first()?;
            let (at, flags) = rest.split_last()?;
            let (ip, prefix) = at.split_once('/')?;
            let ip: Ipv4Addr = ip.parse().ok()?;
            let seen = Seen {
                name: (*name).to_owned(),
                loopback: flags.contains(&"loopback"),
                point_to_point: flags.contains(&"p2p"),
                said: None,
            };
            Some((seen, ip.into(), prefix.parse().ok()?))
        })
        .collect()
}

/// Where the app that embeds the service says what kind its interfaces
/// are: the path of a file it writes, and writes again as its networks
/// change. On Android the app knows from the system which networks are a
/// mobile carrier's and which a VPN's, and their interfaces' names, where
/// the service sees names alone; an emulator's carrier interface is
/// `eth0`.
pub const APP_SAYS: &str = "CARDINAL2_INTERFACE_KINDS";

/// The most bytes [`APP_SAYS`]'s file may have.
const APP_SAYS_MOST: u64 = 16 * 1024;

/// What the app says of its interfaces, from the file [`APP_SAYS`] names
/// ([`parse_app_says`]), read each time addresses are judged so that the
/// app's last word counts. Nothing where no file is named or it is not
/// there yet. A file that cannot be read or is malformed is said in the
/// log and taken as nothing: the name rules judge every interface.
pub fn app_says() -> Vec<(String, Kind)> {
    match std::env::var_os(APP_SAYS).filter(|p| !p.is_empty()) {
        Some(path) => app_says_at(std::path::Path::new(&path)),
        None => Vec::new(),
    }
}

/// [`app_says`], from the file at `path`.
fn app_says_at(path: &std::path::Path) -> Vec<(String, Kind)> {
    let read = std::fs::File::open(path).and_then(|f| {
        let mut text = String::new();
        std::io::Read::read_to_string(&mut std::io::Read::take(f, APP_SAYS_MOST + 1), &mut text)?;
        Ok(text)
    });
    let text = match read {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            tracing::warn!(
                "what the app says of its interfaces is not used: {}: {e}",
                path.display()
            );
            return Vec::new();
        }
    };
    match parse_app_says(&text) {
        Ok(said) => said,
        Err(e) => {
            tracing::warn!(
                "what the app says of its interfaces is not used: {}: {e}",
                path.display()
            );
            Vec::new()
        }
    }
}

/// Reads what the app says of its interfaces: UTF-8, one line for each
/// interface it names, `cellular NAME` (a mobile carrier's) or `vpn NAME`,
/// with one space between, each line ended by a line feed (the last may
/// not be); nothing else. A name is the interface's as the system gives
/// it, 1 to 15 bytes (Linux's limit), with no space or control character,
/// and is named once. An empty file names none. Anything else is
/// malformed, and the whole file is refused.
pub fn parse_app_says(text: &str) -> Result<Vec<(String, Kind)>, String> {
    if text.len() as u64 > APP_SAYS_MOST {
        return Err(format!("more than {APP_SAYS_MOST} bytes"));
    }
    let text = text.strip_suffix('\n').unwrap_or(text);
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let mut said: Vec<(String, Kind)> = Vec::new();
    for (i, line) in text.split('\n').enumerate() {
        let n = i + 1;
        let (word, name) = line
            .split_once(' ')
            .ok_or_else(|| format!("line {n} is not a kind and a name"))?;
        let kind = match word {
            "cellular" => Kind::Carrier,
            "vpn" => Kind::Vpn,
            _ => return Err(format!("line {n}: \"{word}\" is no kind (cellular or vpn)")),
        };
        if name.is_empty()
            || name.len() > 15
            || name.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(format!("line {n}: not an interface's name"));
        }
        if said.iter().any(|(had, _)| had == name) {
            return Err(format!("line {n}: {name} is named twice"));
        }
        said.push((name.to_owned(), kind));
    }
    Ok(said)
}

/// The addresses another device can reach this one at, in the order to
/// offer them (D316): local networks' first, then VPNs'; never loopback,
/// link-local or a carrier's. Among local networks, one on whose subnet
/// a device this one has a session with is seen comes first, then the one
/// the default route leaves from (`route_source`), then the system's
/// order.
pub fn offered(all: &[Own], peers: &[IpAddr], route_source: Option<IpAddr>) -> Vec<Ipv4Addr> {
    let mut usable: Vec<&Own> = all.iter().filter(|o| o.kind.offered()).collect();
    let rank = |o: &Own| {
        let vpn = o.kind == Kind::Vpn;
        let no_peer = !peers.iter().any(|p| o.holds(*p));
        let not_route = route_source != Some(IpAddr::V4(o.ip));
        (vpn, no_peer, not_route)
    };
    // stable: the system's order breaks ties
    usable.sort_by_key(|o| rank(o));
    let mut out: Vec<Ipv4Addr> = Vec::new();
    for o in usable {
        if !out.contains(&o.ip) {
            out.push(o.ip);
        }
    }
    out
}

/// [`offered`] for this device now, each with `port`.
pub fn offered_now(d: &crate::daemon::Daemon, port: u16) -> Vec<SocketAddr> {
    let route = crate::daemon::local_ips().into_iter().next();
    offered(&all(), &d.direct_peer_ips(), route)
        .into_iter()
        .map(|ip| SocketAddr::new(ip.into(), port))
        .collect()
}

/// The address an invitation names this device at, where it names no
/// host (D316): where the service listens on one address, that one, as
/// its person chose it; else the first [`offered_now`]. `None` where
/// there is none.
pub fn for_invitation(d: &crate::daemon::Daemon, bound: Option<SocketAddr>) -> Option<SocketAddr> {
    let bound = bound?;
    if !bound.ip().is_unspecified() {
        return Some(bound);
    }
    offered_now(d, bound.port()).into_iter().next()
}

/// The refusal where an invitation has no address to name.
pub const NONE_TO_OFFER: &str = "this device is on no local network or VPN another device \
     can reach it on, and without a host an invitation is only for someone on the same local \
     network or VPN as the device it names. Invite from a device that is on one, make one of \
     your devices a host, or give the address this device is reached at.";

/// The refusal where a recovery invitation has no address to name: as
/// [`NONE_TO_OFFER`], but for the address to give, which a recovery
/// invitation does not take from the person. A guardian's is the
/// persona's service's, at a port of its own, which they cannot know
/// (night build 2026-12-18.1, gtk2-18).
pub const NONE_TO_OFFER_RECOVERY: &str = "this device is on no local network or VPN another \
     device can reach it on, and without a host an invitation is only for someone on the same \
     local network or VPN as the device it names. Invite from a device that is on one, or make \
     one of your devices a host.";

/// The refusal where an invitation has no address to name, a recovery
/// invitation's where it is one.
pub fn none_to_offer(recovery: bool) -> &'static str {
    match recovery {
        true => NONE_TO_OFFER_RECOVERY,
        false => NONE_TO_OFFER,
    }
}

#[cfg(unix)]
mod system {
    //! `getifaddrs`, on Linux, Android (bionic has it from API 24; on
    //! Android 11 and later it reads the names and flags without
    //! `RTM_GETLINK`, which apps may not send) and other Unix systems.

    use std::ffi::CStr;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::Seen;

    fn ip_of(sa: *const libc::sockaddr) -> Option<IpAddr> {
        if sa.is_null() {
            return None;
        }
        // SAFETY: a non-null address from getifaddrs is a sockaddr of the
        // family it names, read only as that family's struct.
        unsafe {
            match i32::from((*sa).sa_family) {
                libc::AF_INET => {
                    let a = &*(sa as *const libc::sockaddr_in);
                    Some(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)).into())
                }
                libc::AF_INET6 => {
                    let a = &*(sa as *const libc::sockaddr_in6);
                    Some(Ipv6Addr::from(a.sin6_addr.s6_addr).into())
                }
                _ => None,
            }
        }
    }

    fn prefix_of(mask: Option<IpAddr>) -> u8 {
        match mask {
            Some(IpAddr::V4(m)) => u32::from(m).count_ones() as u8,
            Some(IpAddr::V6(m)) => u128::from(m).count_ones() as u8,
            None => 32,
        }
    }

    /// An interface as its flags say, or `None` for one that is down. No
    /// flags at all is taken as flags not read, not as down: bionic reads
    /// them with an ioctl where an app may not ask for the links, and the
    /// name and address still say what the interface is.
    pub(super) fn seen(name: String, flags: libc::c_uint) -> Option<Seen> {
        let flags = flags as i32;
        if flags != 0 && flags & libc::IFF_UP == 0 {
            return None;
        }
        Some(Seen {
            name,
            loopback: flags & libc::IFF_LOOPBACK != 0,
            point_to_point: flags & libc::IFF_POINTOPOINT != 0,
            said: None,
        })
    }

    pub fn interfaces() -> Vec<(Seen, IpAddr, u8)> {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: the list is made by getifaddrs, walked while it lives,
        // each name copied out, and freed once.
        unsafe {
            if libc::getifaddrs(&mut head) != 0 {
                tracing::debug!(
                    "cannot read this device's addresses: {}",
                    std::io::Error::last_os_error()
                );
                return Vec::new();
            }
            let mut out = Vec::new();
            let mut at = head;
            while !at.is_null() {
                let i = &*at;
                at = i.ifa_next;
                let Some(ip) = ip_of(i.ifa_addr) else {
                    continue;
                };
                let name = match i.ifa_name.is_null() {
                    true => String::new(),
                    false => CStr::from_ptr(i.ifa_name).to_string_lossy().into_owned(),
                };
                let Some(seen) = seen(name, i.ifa_flags) else {
                    continue;
                };
                out.push((seen, ip, prefix_of(ip_of(i.ifa_netmask))));
            }
            libc::freeifaddrs(head);
            out
        }
    }
}

#[cfg(windows)]
mod system {
    //! `GetAdaptersAddresses`: each adapter's interface type says what it
    //! is, so names are not needed.

    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    };

    use super::{Kind, Seen};

    // Interface types (ipifcons.h).
    const ETHERNET: u32 = 6;
    const PPP: u32 = 23;
    const LOOPBACK: u32 = 24;
    const PROP_VIRTUAL: u32 = 53;
    const WIFI: u32 = 71;
    const TUNNEL: u32 = 131;
    const WWANPP: u32 = 243;
    const WWANPP2: u32 = 244;

    /// What an interface type says: WireGuard's and Wintun's adapters are
    /// virtual (53); a dial-up or built-in VPN connection is PPP (23).
    /// Ethernet and Wi-Fi say nothing more, and are left to the address.
    fn said(if_type: u32) -> Option<Kind> {
        match if_type {
            LOOPBACK => Some(Kind::Loopback),
            WWANPP | WWANPP2 => Some(Kind::Carrier),
            PPP | PROP_VIRTUAL | TUNNEL => Some(Kind::Vpn),
            ETHERNET | WIFI => None,
            _ => None,
        }
    }

    fn ip_of(sa: *const SOCKADDR) -> Option<IpAddr> {
        if sa.is_null() {
            return None;
        }
        // SAFETY: as getifaddrs': a sockaddr of the family it names.
        unsafe {
            match (*sa).sa_family {
                AF_INET => {
                    let a = &*(sa as *const SOCKADDR_IN);
                    Some(Ipv4Addr::from(a.sin_addr.S_un.S_addr.to_ne_bytes()).into())
                }
                AF_INET6 => {
                    let a = &*(sa as *const SOCKADDR_IN6);
                    Some(Ipv6Addr::from(a.sin6_addr.u.Byte).into())
                }
                _ => None,
            }
        }
    }

    pub fn interfaces() -> Vec<(Seen, IpAddr, u8)> {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 16 * 1024;
        let mut buf: Vec<u64> = Vec::new();
        // SAFETY: the buffer is as large as the call last asked for, 8-byte
        // aligned, and read only while it lives, within what the call wrote.
        unsafe {
            for _ in 0..3 {
                buf = vec![0u64; (size as usize).div_ceil(8)];
                let r = GetAdaptersAddresses(
                    u32::from(AF_UNSPEC),
                    flags,
                    std::ptr::null(),
                    buf.as_mut_ptr().cast(),
                    &mut size,
                );
                match r {
                    NO_ERROR => break,
                    ERROR_BUFFER_OVERFLOW => continue,
                    _ => return Vec::new(),
                }
            }
            let mut out = Vec::new();
            let mut a = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !a.is_null() {
                let ad = &*a;
                a = ad.Next;
                if ad.OperStatus != IfOperStatusUp {
                    continue;
                }
                let name = match ad.FriendlyName.is_null() {
                    true => String::new(),
                    false => {
                        let mut n = 0;
                        while *ad.FriendlyName.add(n) != 0 {
                            n += 1;
                        }
                        String::from_utf16_lossy(std::slice::from_raw_parts(ad.FriendlyName, n))
                    }
                };
                let mut u = ad.FirstUnicastAddress;
                while !u.is_null() {
                    let ua = &*u;
                    u = ua.Next;
                    let Some(ip) = ip_of(ua.Address.lpSockaddr) else {
                        continue;
                    };
                    let seen = Seen {
                        name: name.clone(),
                        loopback: ad.IfType == LOOPBACK,
                        point_to_point: false,
                        said: said(ad.IfType),
                    };
                    out.push((seen, ip, ua.OnLinkPrefixLength));
                }
            }
            out
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod system {
    use std::net::IpAddr;

    use super::Seen;

    /// Elsewhere, the address the default route leaves from, judged by its
    /// range alone.
    pub fn interfaces() -> Vec<(Seen, IpAddr, u8)> {
        crate::daemon::local_ips()
            .into_iter()
            .map(|ip| (Seen::default(), ip, 32))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    /// A recovery invitation's refusal names no address to give: a
    /// guardian's would be the persona's service's, which they cannot know
    /// (gtk2-18). Any other invitation's still does.
    #[test]
    fn a_recovery_invitation_s_refusal_names_no_address_to_give() {
        let recovery = super::none_to_offer(true);
        assert!(
            !recovery.contains("address this device is reached at"),
            "{recovery}"
        );
        assert!(
            recovery.contains("make one of your devices a host"),
            "{recovery}"
        );
        assert!(recovery.starts_with("this device is on no local network or VPN"));
        let other = super::none_to_offer(false);
        assert!(
            other.contains("give the address this device is reached at"),
            "{other}"
        );
    }

    use super::*;

    fn seen(name: &str, point_to_point: bool) -> Seen {
        Seen {
            name: name.into(),
            point_to_point,
            ..Seen::default()
        }
    }

    fn own(interface: &str, ip: &str, prefix: u8, kind: Kind) -> Own {
        Own {
            interface: interface.into(),
            ip: ip.parse().unwrap(),
            prefix,
            kind,
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// Each interface is judged by its flags and name, then its range.
    #[test]
    fn interfaces_are_told_apart() {
        let lo = Seen {
            name: "lo".into(),
            loopback: true,
            ..Seen::default()
        };
        assert_eq!(classify(&lo, ip("127.0.0.1")), Kind::Loopback);
        assert_eq!(
            classify(&seen("eth0", false), ip("127.0.0.2")),
            Kind::Loopback
        );
        assert_eq!(
            classify(&seen("eth0", false), ip("169.254.3.4")),
            Kind::LinkLocal
        );
        assert_eq!(
            classify(&seen("wlan0", false), ip("fe80::1")),
            Kind::LinkLocal
        );
        for local in [
            "eth0", "wlan0", "enp3s0", "br0", "lxdbr0", "docker0", "Wi-Fi",
        ] {
            assert_eq!(
                classify(&seen(local, false), ip("192.168.1.20")),
                Kind::LocalNetwork,
                "{local}"
            );
        }
        // a public address on Ethernet is a local network's too
        assert_eq!(
            classify(&seen("eth0", false), ip("203.0.113.9")),
            Kind::LocalNetwork
        );
        for vpn in [
            "wg0",
            "tun0",
            "tap1",
            "utun3",
            "ppp0",
            "tailscale0",
            "zt7nnig26",
        ] {
            assert_eq!(
                classify(&seen(vpn, false), ip("10.8.0.2")),
                Kind::Vpn,
                "{vpn}"
            );
        }
        // a point-to-point interface is a tunnel, whatever its name
        assert_eq!(classify(&seen("home", true), ip("172.20.4.20")), Kind::Vpn);
        for carrier in [
            "rmnet_data0",
            "rmnet0",
            "ccmni1",
            "seth_lte0",
            "v4-rmnet_data0",
            "wwan0",
        ] {
            assert_eq!(
                classify(&seen(carrier, false), ip("10.232.202.250")),
                Kind::Carrier,
                "{carrier}"
            );
        }
        // a carrier's interface even where it is point-to-point
        assert_eq!(
            classify(&seen("rmnet_data1", true), ip("10.1.2.3")),
            Kind::Carrier
        );
        // a shared (CGNAT) or 464XLAT address on what is no tunnel
        assert_eq!(
            classify(&seen("eth0", false), ip("100.72.1.2")),
            Kind::Carrier
        );
        assert_eq!(
            classify(&seen("eth0", false), ip("192.0.0.4")),
            Kind::Carrier
        );
        // but on a tunnel, a VPN's (Tailscale gives 100.64/10)
        assert_eq!(
            classify(&seen("tailscale0", false), ip("100.72.1.2")),
            Kind::Vpn
        );
        assert_eq!(classify(&seen("x", true), ip("100.100.1.1")), Kind::Vpn);
        // what the platform says comes before the name
        let wwan = Seen {
            name: "Cellular".into(),
            said: Some(Kind::Carrier),
            ..Seen::default()
        };
        assert_eq!(classify(&wwan, ip("10.1.2.3")), Kind::Carrier);
        let wg = Seen {
            name: "home".into(),
            said: Some(Kind::Vpn),
            ..Seen::default()
        };
        assert_eq!(classify(&wg, ip("192.168.7.2")), Kind::Vpn);
        assert_eq!(
            classify(&seen("eth0", false), ip("::ffff:127.0.0.1")),
            Kind::Loopback
        );
    }

    /// Another device's address is judged by its range alone.
    #[test]
    fn a_grant_address_is_judged_by_its_range() {
        assert_eq!(judge_range(ip("127.0.0.1")), Kind::Loopback);
        assert_eq!(judge_range(ip("::1")), Kind::Loopback);
        assert_eq!(judge_range(ip("169.254.1.1")), Kind::LinkLocal);
        assert_eq!(judge_range(ip("100.64.0.1")), Kind::Carrier);
        assert_eq!(judge_range(ip("100.127.255.254")), Kind::Carrier);
        assert_eq!(judge_range(ip("100.128.0.1")), Kind::LocalNetwork);
        assert_eq!(judge_range(ip("10.232.202.250")), Kind::LocalNetwork);
        assert_eq!(judge_range(ip("203.0.113.9")), Kind::LocalNetwork);
    }

    /// Local networks first, then VPNs; never loopback, link-local or a
    /// carrier's.
    #[test]
    fn what_is_offered_and_in_which_order() {
        let phone = [
            own("lo", "127.0.0.1", 8, Kind::Loopback),
            own("rmnet_data0", "10.232.202.250", 24, Kind::Carrier),
            own("tun0", "172.20.4.20", 24, Kind::Vpn),
        ];
        let route = Some(ip("10.232.202.250"));
        assert_eq!(offered(&phone, &[], route), [Ipv4Addr::new(172, 20, 4, 20)]);
        let home = [
            own("lo", "127.0.0.1", 8, Kind::Loopback),
            own("wg0", "10.232.202.250", 24, Kind::Vpn),
            own("eth0", "172.20.0.20", 24, Kind::LocalNetwork),
            own("eth0", "169.254.9.9", 16, Kind::LinkLocal),
        ];
        assert_eq!(
            offered(&home, &[], route),
            [
                Ipv4Addr::new(172, 20, 0, 20),
                Ipv4Addr::new(10, 232, 202, 250)
            ]
        );
        let none = [
            own("lo", "127.0.0.1", 8, Kind::Loopback),
            own("rmnet0", "10.1.2.3", 24, Kind::Carrier),
        ];
        assert!(offered(&none, &[], None).is_empty());
        assert!(offered(&[], &[], None).is_empty());
    }

    /// With two local networks, the one a device in session is on comes
    /// first, then the one the default route leaves from.
    #[test]
    fn two_local_networks_are_ordered_by_who_is_on_them() {
        let two = [
            own("eth0", "10.7.7.20", 24, Kind::LocalNetwork),
            own("eth1", "172.20.0.20", 24, Kind::LocalNetwork),
        ];
        let (nat, lan) = (Ipv4Addr::new(10, 7, 7, 20), Ipv4Addr::new(172, 20, 0, 20));
        assert_eq!(offered(&two, &[], None), [nat, lan]);
        assert_eq!(offered(&two, &[], Some(lan.into())), [lan, nat]);
        let peer = [ip("172.20.0.28")];
        assert_eq!(offered(&two, &peer, Some(nat.into())), [lan, nat]);
        // a peer elsewhere says nothing
        assert_eq!(
            offered(&two, &[ip("198.51.100.4")], Some(nat.into())),
            [nat, lan]
        );
    }

    #[test]
    fn a_subnet_holds_its_addresses() {
        let o = own("eth0", "172.20.1.20", 23, Kind::LocalNetwork);
        assert!(o.holds(ip("172.20.0.251")));
        assert!(!o.holds(ip("172.20.2.1")));
        assert!(o.holds(ip("::ffff:172.20.1.1")));
        let all = own("x", "10.0.0.1", 0, Kind::LocalNetwork);
        assert!(all.holds(ip("8.8.8.8")));
    }

    #[test]
    fn a_test_names_interfaces() {
        let named = judge_all(
            test_interfaces("lo loopback 127.0.0.1/8; home p2p 172.20.4.20/24; rmnet0 10.1.2.3/24"),
            &[],
        );
        assert_eq!(
            named,
            [
                own("lo", "127.0.0.1", 8, Kind::Loopback),
                own("home", "172.20.4.20", 24, Kind::Vpn),
                own("rmnet0", "10.1.2.3", 24, Kind::Carrier),
            ]
        );
        assert!(test_interfaces("").is_empty());
    }

    /// What the app says of its interfaces is read strictly: a line for
    /// each, `cellular NAME` or `vpn NAME`; anything else refuses the
    /// whole file.
    #[test]
    fn what_the_app_says_is_read_strictly() {
        let said = parse_app_says("cellular eth0\nvpn tun0\n").unwrap();
        assert_eq!(
            said,
            [("eth0".into(), Kind::Carrier), ("tun0".into(), Kind::Vpn)]
        );
        // the last line's line feed may be left out
        assert_eq!(parse_app_says("cellular eth0").unwrap().len(), 1);
        assert!(parse_app_says("").unwrap().is_empty());
        assert!(parse_app_says("\n").unwrap().is_empty());
        for bad in [
            "wifi wlan0",
            "Cellular eth0",
            "cellular",
            "cellular ",
            "cellular  eth0",
            "cellular eth0 ",
            "cellular eth0\r\n",
            "cellular eth0\n\nvpn tun0",
            "cellular eth0\n\n",
            "cellular eth0\nvpn eth0",
            "cellular abcdefghijklmnop",
            "cellular eth\u{7}0",
            " cellular eth0",
        ] {
            assert!(parse_app_says(bad).is_err(), "{bad:?}");
        }
        let long = "cellular eth0\n".repeat(2000);
        assert!(parse_app_says(&long).is_err());
    }

    /// The file is read where it is; none there yet is nothing said, and
    /// one malformed is taken as nothing, so the name rules judge.
    #[test]
    fn what_the_app_says_is_read_from_its_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("interface-kinds");
        assert!(app_says_at(&path).is_empty());
        std::fs::write(&path, "cellular eth0\n").unwrap();
        assert_eq!(app_says_at(&path), [("eth0".into(), Kind::Carrier)]);
        std::fs::write(&path, "vpn wlan1\n").unwrap();
        assert_eq!(app_says_at(&path), [("wlan1".into(), Kind::Vpn)]);
        std::fs::write(&path, "radio eth0\n").unwrap();
        assert!(app_says_at(&path).is_empty());
        assert!(app_says_at(dir.path()).is_empty(), "a folder is no file");
    }

    /// The app's word is taken over the name rules for the interfaces it
    /// names: the emulator's carrier `eth0` is no longer offered. Those it
    /// does not name keep the rules', and loopback and link-local stay so
    /// whatever it says.
    #[test]
    fn the_apps_word_is_taken_over_the_names() {
        let emulator = || {
            test_interfaces(
                "lo loopback 127.0.0.1/8; wlan0 10.0.2.16/24; eth0 10.0.2.15/24; \
                 eth0 169.254.3.3/16; rmnet_data0 10.9.9.9/24; tun0 p2p 10.111.0.2/24; \
                 radio0 192.168.200.2/24",
            )
        };
        let kinds = |all: &[Own]| -> Vec<(String, Kind)> {
            all.iter().map(|o| (o.interface.clone(), o.kind)).collect()
        };
        let by_names = judge_all(emulator(), &[]);
        assert_eq!(by_names[2].kind, Kind::LocalNetwork, "eth0 by its name");
        let said =
            parse_app_says("cellular eth0\ncellular lo\nvpn radio0\ncellular tun0\nvpn missing0\n")
                .unwrap();
        let judged = judge_all(emulator(), &said);
        assert_eq!(
            kinds(&judged),
            [
                ("lo".into(), Kind::Loopback),
                ("wlan0".into(), Kind::LocalNetwork),
                ("eth0".into(), Kind::Carrier),
                ("eth0".into(), Kind::LinkLocal),
                ("rmnet_data0".into(), Kind::Carrier),
                ("tun0".into(), Kind::Carrier),
                ("radio0".into(), Kind::Vpn),
            ]
        );
        let ip4 = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert_eq!(
            offered(&by_names, &[], None),
            [
                ip4("10.0.2.16"),
                ip4("10.0.2.15"),
                ip4("192.168.200.2"),
                ip4("10.111.0.2")
            ]
        );
        assert_eq!(
            offered(&judged, &[], None),
            [ip4("10.0.2.16"), ip4("192.168.200.2")]
        );
        // the name is the system's, exactly
        let said = parse_app_says("cellular ETH0\n").unwrap();
        assert_eq!(judge_all(emulator(), &said)[2].kind, Kind::LocalNetwork);
    }

    /// A down interface is left out; one whose flags were not read is
    /// judged by its name and address.
    #[cfg(unix)]
    #[test]
    fn flags_not_read_are_not_down() {
        let up = (libc::IFF_UP | libc::IFF_POINTOPOINT) as libc::c_uint;
        assert!(system::seen("wg0".into(), up).unwrap().point_to_point);
        let down = libc::IFF_BROADCAST as libc::c_uint;
        assert!(system::seen("eth0".into(), down).is_none());
        let unread = system::seen("tun0".into(), 0).unwrap();
        assert!(!unread.point_to_point && !unread.loopback);
        assert_eq!(classify(&unread, ip("172.20.4.20")), Kind::Vpn);
        let lo = system::seen("lo".into(), 0).unwrap();
        assert_eq!(classify(&lo, ip("127.0.0.1")), Kind::Loopback);
    }

    /// This machine's own interfaces read: loopback among them, judged so.
    #[cfg(unix)]
    #[test]
    fn this_machine_is_read() {
        let found = system::interfaces();
        assert!(
            found
                .iter()
                .any(|(s, ip, _)| s.loopback && ip.is_loopback()),
            "{found:?}"
        );
    }
}

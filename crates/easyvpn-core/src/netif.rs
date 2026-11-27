//! Network interface enumeration and default active interface detection.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub name: String,
    pub description: String,
    pub is_up: bool,
    pub is_virtual: bool,
    pub is_loopback: bool,
    pub has_gateway: bool,
    pub ips: Vec<IpAddr>,
}

/// Identifies virtual, tunnel, or VPN network interfaces that shouldn't be
/// mistaken for physical default gateways.
pub fn is_virtual_interface(name: &str, description: &str) -> bool {
    let combined = format!("{name} {description}").to_lowercase();
    const VIRTUAL_KEYWORDS: &[&str] = &[
        "tun", "tap", "wintun", "sing-tun", "karing", "kerio", "tailscale",
        "zerotier", "wireguard", "vmware", "virtualbox", "vbox", "hyper-v",
        "vethernet", "wsl", "docker", "nordvpn", "expressvpn", "clash",
        "neko", "teredo", "isatap", "loopback", "npcap", "pseudo",
        "bluetooth", "wan miniport", "vpn",
    ];
    VIRTUAL_KEYWORDS.iter().any(|&kw| combined.contains(kw))
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GetBestInterface, GAA_FLAG_INCLUDE_GATEWAYS,
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    struct AdapterEntry {
        iface: NetworkInterface,
        if_index: u32,
        ipv6_if_index: u32,
    }

    fn read_adapters() -> Vec<AdapterEntry> {
        let flags = GAA_FLAG_INCLUDE_GATEWAYS
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER;
        let mut buf_len = 16384u32;
        let mut buf = vec![0u8; buf_len as usize];

        let mut ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            )
        };

        if ret == ERROR_BUFFER_OVERFLOW {
            buf.resize(buf_len as usize, 0);
            ret = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    flags,
                    null_mut(),
                    buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                    &mut buf_len,
                )
            };
        }

        if ret != NO_ERROR {
            return Vec::new();
        }

        let mut entries = Vec::new();
        let mut curr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;

        while !curr.is_null() {
            let adapter = unsafe { &*curr };

            let name = if !adapter.FriendlyName.is_null() {
                unsafe {
                    let mut len = 0;
                    while *adapter.FriendlyName.add(len) != 0 {
                        len += 1;
                    }
                    let slice = std::slice::from_raw_parts(adapter.FriendlyName, len);
                    String::from_utf16_lossy(slice)
                }
            } else {
                String::new()
            };

            let description = if !adapter.Description.is_null() {
                unsafe {
                    let mut len = 0;
                    while *adapter.Description.add(len) != 0 {
                        len += 1;
                    }
                    let slice = std::slice::from_raw_parts(adapter.Description, len);
                    String::from_utf16_lossy(slice)
                }
            } else {
                String::new()
            };

            let is_up = adapter.OperStatus == 1; // IfOperStatusUp
            let is_loopback = adapter.IfType == 24; // IF_TYPE_SOFTWARE_LOOPBACK
            let has_gateway = !adapter.FirstGatewayAddress.is_null();
            let is_virtual = is_virtual_interface(&name, &description) || adapter.IfType == 53;

            let mut ips = Vec::new();
            let mut uni = adapter.FirstUnicastAddress;
            while !uni.is_null() {
                let u = unsafe { &*uni };
                let sa = u.Address.lpSockaddr;
                if !sa.is_null() {
                    let family = unsafe { (*sa).sa_family };
                    if family == AF_INET as u16 {
                        let sin = unsafe { &*(sa as *const SOCKADDR_IN) };
                        let bytes = unsafe { sin.sin_addr.S_un.S_addr.to_ne_bytes() };
                        ips.push(IpAddr::from(bytes));
                    } else if family == AF_INET6 as u16 {
                        let sin6 = unsafe { &*(sa as *const SOCKADDR_IN6) };
                        let bytes = unsafe { sin6.sin6_addr.u.Byte };
                        ips.push(IpAddr::from(bytes));
                    }
                }
                uni = unsafe { (*uni).Next };
            }

            entries.push(AdapterEntry {
                iface: NetworkInterface {
                    name,
                    description,
                    is_up,
                    is_virtual,
                    is_loopback,
                    has_gateway,
                    ips,
                },
                if_index: unsafe { adapter.Anonymous1.Anonymous.IfIndex },
                ipv6_if_index: adapter.Ipv6IfIndex,
            });

            curr = adapter.Next;
        }

        entries
    }

    pub fn list_interfaces() -> Vec<NetworkInterface> {
        read_adapters().into_iter().map(|e| e.iface).collect()
    }

    pub fn active_interface() -> Option<String> {
        let entries = read_adapters();
        if entries.is_empty() {
            return None;
        }

        // 1. Try kernel best-route lookup to 8.8.8.8
        let dest_ip = 0x08080808u32;
        let mut best_index = 0u32;
        let status = unsafe { GetBestInterface(dest_ip, &mut best_index) };
        if status == NO_ERROR {
            if let Some(entry) = entries.iter().find(|e| {
                (e.if_index == best_index || e.ipv6_if_index == best_index)
                    && e.iface.is_up
                    && !e.iface.is_virtual
                    && !e.iface.is_loopback
            }) {
                return Some(entry.iface.name.clone());
            }
        }

        // 2. Best physical adapter: UP, not virtual, not loopback, has gateway
        if let Some(entry) = entries.iter().find(|e| {
            e.iface.is_up && !e.iface.is_virtual && !e.iface.is_loopback && e.iface.has_gateway
        }) {
            return Some(entry.iface.name.clone());
        }

        // 3. Fallback: UP, not virtual, not loopback, has valid non-loopback IPv4
        if let Some(entry) = entries.iter().find(|e| {
            e.iface.is_up
                && !e.iface.is_virtual
                && !e.iface.is_loopback
                && e.iface.ips.iter().any(|ip| ip.is_ipv4() && !ip.is_loopback())
        }) {
            return Some(entry.iface.name.clone());
        }

        // 4. Last resort: Any UP interface with gateway
        if let Some(entry) = entries
            .iter()
            .find(|e| e.iface.is_up && !e.iface.is_loopback && e.iface.has_gateway)
        {
            return Some(entry.iface.name.clone());
        }

        None
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn list_interfaces() -> Vec<NetworkInterface> {
        #[cfg(target_os = "linux")]
        {
            let mut list = Vec::new();
            if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let is_loopback = name == "lo";
                    let is_virtual = is_virtual_interface(&name, "");
                    let operstate = std::fs::read_to_string(entry.path().join("operstate")).unwrap_or_default();
                    let is_up = operstate.trim() == "up";
                    list.push(NetworkInterface {
                        name: name.clone(),
                        description: name,
                        is_up,
                        is_virtual,
                        is_loopback,
                        has_gateway: false,
                        ips: Vec::new(),
                    });
                }
            }
            list
        }
        #[cfg(not(target_os = "linux"))]
        {
            Vec::new()
        }
    }

    pub fn active_interface() -> Option<String> {
        #[cfg(target_os = "linux")]
        {
            if let Ok(content) = std::fs::read_to_string("/proc/net/route") {
                for line in content.lines().skip(1) {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 4 && parts[1] == "00000000" && parts[2] != "00000000" {
                        let name = parts[0];
                        if !is_virtual_interface(name, "") {
                            return Some(name.to_owned());
                        }
                    }
                }
            }
        }
        None
    }
}

pub use imp::{active_interface, list_interfaces};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_list_and_active_interfaces() {
        let list = list_interfaces();
        let active = active_interface();
        assert!(!list.is_empty(), "Should detect at least one network interface");
        if let Some(ref name) = active {
            let found = list.iter().find(|i| &i.name == name);
            assert!(found.is_some(), "Active interface should be in list");
            let found = found.unwrap();
            assert!(found.is_up, "Active interface must be UP");
            assert!(!found.is_virtual, "Active interface must not be virtual");
        }
    }
}

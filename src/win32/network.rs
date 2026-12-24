use crate::models::NetworkConnection;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

pub fn get_connections_by_pid() -> HashMap<u32, Vec<NetworkConnection>> {
    let mut map: HashMap<u32, Vec<NetworkConnection>> = HashMap::new();
    collect_tcp_v4(&mut map);
    collect_tcp_v6(&mut map);
    collect_udp_v4(&mut map);
    collect_udp_v6(&mut map);
    map
}

fn tcp_state_label(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn classify_port(port: u16, is_external: bool) -> Option<String> {
    if !is_external || port == 0 {
        return None;
    }
    match port {
        25 | 465 | 587 | 2525 => Some("SMTP Mail Exfiltration Port".to_string()),
        21 => Some("FTP Exfiltration Port".to_string()),
        6660..=6669 | 6697 => Some("IRC C2 Port".to_string()),
        4444 | 1337 | 31337 | 9001 | 9050 => Some("Common RAT/C2 Port".to_string()),
        _ => None,
    }
}

pub fn is_private_or_lan_v4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    ip.is_private()
        || ip.is_link_local()
        // RFC 6598 Shared Address Space / Tailscale / CGNAT (100.64.0.0/10)
        || (oct[0] == 100 && (64..=127).contains(&oct[1]))
}

pub fn is_external_v4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !is_private_or_lan_v4(ip)
}

pub fn is_private_or_lan_v6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    // Unique Local (fc00::/7) or Link-Local (fe80::/10)
    (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
}

pub fn is_external_v6(ip: Ipv6Addr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !is_private_or_lan_v6(ip)
}

fn ntohs_u32(val: u32) -> u16 {
    u16::from_be((val & 0xFFFF) as u16)
}

fn collect_tcp_v4(map: &mut HashMap<u32, Vec<NetworkConnection>>) {
    unsafe {
        let mut size = 0u32;
        let ret = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if ret != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        let mut buf_size = buf.len() as u32;
        if GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut _,
            &mut buf_size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        ) != NO_ERROR
        {
            return;
        }

        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);

        for row in rows {
            let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            let local_port = ntohs_u32(row.dwLocalPort);
            let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
            let remote_port = ntohs_u32(row.dwRemotePort);
            let state = tcp_state_label(row.dwState);
            let is_lan = state != "LISTEN" && is_private_or_lan_v4(remote_ip) && remote_port != 0;
            let is_external = state != "LISTEN" && is_external_v4(remote_ip) && remote_port != 0;

            map.entry(row.dwOwningPid).or_default().push(NetworkConnection {
                pid: row.dwOwningPid,
                protocol: "TCP".to_string(),
                local_addr: format!("{}:{}", local_ip, local_port),
                remote_addr: format!("{}:{}", remote_ip, remote_port),
                remote_port,
                state: state.to_string(),
                is_external,
                is_lan,
                suspicious_port_label: classify_port(remote_port, is_external),
            });
        }
    }
}

fn collect_tcp_v6(map: &mut HashMap<u32, Vec<NetworkConnection>>) {
    unsafe {
        let mut size = 0u32;
        let ret = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if ret != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        let mut buf_size = buf.len() as u32;
        if GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut _,
            &mut buf_size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        ) != NO_ERROR
        {
            return;
        }

        let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);

        for row in rows {
            let local_ip = Ipv6Addr::from(row.ucLocalAddr);
            let local_port = ntohs_u32(row.dwLocalPort);
            let remote_ip = Ipv6Addr::from(row.ucRemoteAddr);
            let remote_port = ntohs_u32(row.dwRemotePort);
            let state = tcp_state_label(row.dwState);
            let is_lan = state != "LISTEN" && is_private_or_lan_v6(remote_ip) && remote_port != 0;
            let is_external = state != "LISTEN" && is_external_v6(remote_ip) && remote_port != 0;

            map.entry(row.dwOwningPid).or_default().push(NetworkConnection {
                pid: row.dwOwningPid,
                protocol: "TCP6".to_string(),
                local_addr: format!("[{}]:{}", local_ip, local_port),
                remote_addr: format!("[{}]:{}", remote_ip, remote_port),
                remote_port,
                state: state.to_string(),
                is_external,
                is_lan,
                suspicious_port_label: classify_port(remote_port, is_external),
            });
        }
    }
}

fn collect_udp_v4(map: &mut HashMap<u32, Vec<NetworkConnection>>) {
    unsafe {
        let mut size = 0u32;
        let ret = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if ret != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        let mut buf_size = buf.len() as u32;
        if GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut _,
            &mut buf_size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        ) != NO_ERROR
        {
            return;
        }

        let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);

        for row in rows {
            let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            let local_port = ntohs_u32(row.dwLocalPort);
            map.entry(row.dwOwningPid).or_default().push(NetworkConnection {
                pid: row.dwOwningPid,
                protocol: "UDP".to_string(),
                local_addr: format!("{}:{}", local_ip, local_port),
                remote_addr: "*:*".to_string(),
                remote_port: 0,
                state: "BOUND".to_string(),
                is_external: false,
                is_lan: false,
                suspicious_port_label: None,
            });
        }
    }
}

fn collect_udp_v6(map: &mut HashMap<u32, Vec<NetworkConnection>>) {
    unsafe {
        let mut size = 0u32;
        let ret = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if ret != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        let mut buf_size = buf.len() as u32;
        if GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut _,
            &mut buf_size,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        ) != NO_ERROR
        {
            return;
        }

        let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);

        for row in rows {
            let local_ip = Ipv6Addr::from(row.ucLocalAddr);
            let local_port = ntohs_u32(row.dwLocalPort);
            map.entry(row.dwOwningPid).or_default().push(NetworkConnection {
                pid: row.dwOwningPid,
                protocol: "UDP6".to_string(),
                local_addr: format!("[{}]:{}", local_ip, local_port),
                remote_addr: "*:*".to_string(),
                remote_port: 0,
                state: "BOUND".to_string(),
                is_external: false,
                is_lan: false,
                suspicious_port_label: None,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_and_tailscale_ips_are_not_flagged_as_external_internet() {
        let lan1 = Ipv4Addr::new(192, 168, 1, 50);
        let lan2 = Ipv4Addr::new(10, 0, 0, 12);
        let tailscale = Ipv4Addr::new(100, 82, 14, 9);
        let public = Ipv4Addr::new(1, 1, 1, 1);

        assert!(is_private_or_lan_v4(lan1));
        assert!(!is_external_v4(lan1));
        assert!(!is_external_v4(lan2));
        assert!(is_private_or_lan_v4(tailscale));
        assert!(!is_external_v4(tailscale));
        assert!(is_external_v4(public));
        assert!(classify_port(4444, false).is_none());
        assert!(classify_port(4444, true).is_some());
    }
}

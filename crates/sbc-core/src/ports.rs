//! One-shot allocation for the loopback proxy and its separate Clash controller.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, TcpListener};

/// The child binds its own socket, so this is a selection, not a reservation.
pub fn pick_loopback_port(exclude: &[u16]) -> Result<u16, String> {
    for _ in 0..8 {
        let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|listener| listener.local_addr())
            .map_err(|err| format!("allocate loopback port: {err}"))?;
        if addr.port() >= 1024 && !exclude.contains(&addr.port()) {
            return Ok(addr.port());
        }
    }
    Err("could not allocate a distinct loopback port".to_string())
}

/// Only address-in-use is a conflict. Never hide permission or network errors by changing ports.
pub fn proxy_port_busy(port: u16) -> Result<bool, String> {
    let probe = || match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
        Ok(_) => Ok(false),
        Err(err) if err.kind() == ErrorKind::AddrInUse => Ok(true),
        Err(err) => Err(format!("check proxy port 127.0.0.1:{port}: {err}")),
    };
    if !probe()? {
        return Ok(false);
    }
    // A concurrent fork can briefly keep even our own just-closed listener
    // alive until exec. Confirm on the same port before reporting a conflict.
    std::thread::sleep(std::time::Duration::from_millis(10));
    probe()
}

/// Call only after the old managed proxy has stopped.
pub fn install_port(saved: Option<u16>, api: u16) -> Result<u16, String> {
    if let Some(port) = saved
        && port != api
        && !proxy_port_busy(port)?
    {
        return Ok(port);
    }
    pick_loopback_port(&[api])
}

pub fn conflict_message(port: u16) -> String {
    format!(
        "Proxy port 127.0.0.1:{port} is already in use. Run `sbc config port auto` to select a free port."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_and_reinstall_ports_are_distinct_from_the_controller() {
        let api = pick_loopback_port(&[]).unwrap();
        let fresh = install_port(None, api).unwrap();
        assert!(fresh >= 1024);
        assert_ne!(fresh, api);
        assert_eq!(install_port(Some(fresh), api).unwrap(), fresh);
        assert_ne!(install_port(Some(api), api).unwrap(), api);
        assert_ne!(pick_loopback_port(&[fresh, api]).unwrap(), fresh);
    }

    #[test]
    fn occupied_saved_port_is_replaced_without_touching_the_owner() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let old = listener.local_addr().unwrap().port();
        let api = pick_loopback_port(&[old]).unwrap();
        let new = install_port(Some(old), api).unwrap();
        assert_ne!(new, old);
        assert_ne!(new, api);
        assert!(proxy_port_busy(old).unwrap());
    }
}

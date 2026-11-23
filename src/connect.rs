//! Network connection boundary for AD-facing commands.

use crate::error::{Error, Result};
use crate::target::Target;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Attempt a TCP connection and return the live stream.
pub fn tcp_connect_stream(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let addr = format!("{host}:{port}");
    let mut addrs = addr.to_socket_addrs().map_err(|e| Error::Connection {
        endpoint: addr.clone(),
        source: e,
    })?;
    let sock = addrs.next().ok_or_else(|| Error::Connection {
        endpoint: addr.clone(),
        source: std::io::Error::new(std::io::ErrorKind::NotFound, "could not resolve host"),
    })?;
    TcpStream::connect_timeout(&sock, timeout).map_err(|e| Error::Connection {
        endpoint: addr,
        source: e,
    })
}

/// Attempt a TCP connection and return a clear connection/target error on failure.
pub fn tcp_connect(host: &str, port: u16, timeout: Duration) -> Result<()> {
    let _ = tcp_connect_stream(host, port, timeout)?;
    Ok(())
}

/// Connect to LDAP for AD-facing commands. Fails clearly when no DC is reachable.
pub fn connect_ldap(target: &Target) -> Result<()> {
    let (host, port) = target.ldap_endpoint()?;
    let endpoint = format!("{}://{host}:{port}", target.ldap_scheme);
    eprintln!("[*] Connecting to {endpoint}");
    tcp_connect(&host, port, target.timeout).map_err(|e| match e {
        Error::Connection { source, .. } => Error::Connection { endpoint, source },
        other => other,
    })
}

/// Connect to a KDC (TCP/88) for certificate authentication.
pub fn connect_kdc(target: &Target) -> Result<()> {
    let host = target.kdc_host().ok_or(Error::NoTarget)?;
    let endpoint = format!("kerberos://{host}:88");
    eprintln!("[*] Connecting to {endpoint}");
    tcp_connect(&host, 88, target.timeout).map_err(|e| match e {
        Error::Connection { source, .. } => Error::Connection { endpoint, source },
        other => other,
    })
}

/// Connect to an HTTP(S) or RPC CA host.
pub fn connect_host(host: &str, port: u16, timeout: Duration, what: &str) -> Result<()> {
    let endpoint = format!("{what}://{host}:{port}");
    eprintln!("[*] Connecting to {endpoint}");
    tcp_connect(host, port, timeout).map_err(|e| match e {
        Error::Connection { source, .. } => Error::Connection { endpoint, source },
        other => other,
    })
}

//! Loopback binding plus a strict Host check prevents browser DNS rebinding.
use std::net::SocketAddr;
pub fn trusted_request(request: &str, address: SocketAddr) -> bool {
    let Some((head, _)) = request.split_once("\r\n\r\n") else {
        return false;
    };
    let mut lines = head.split("\r\n");
    let Some(first) = lines.next() else {
        return false;
    };
    if !first.starts_with("GET ") || !first.ends_with(" HTTP/1.1") {
        return false;
    }
    let mut host = None;
    let mut origin = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        if name.eq_ignore_ascii_case("host") {
            if host.is_some() {
                return false;
            }
            host = Some(value.trim());
        }
        if name.eq_ignore_ascii_case("origin") {
            if origin.is_some() {
                return false;
            }
            origin = Some(value.trim());
        }
    }
    let ip_host = address.to_string();
    let localhost = format!("localhost:{}", address.port());
    host.is_some_and(|h| h == ip_host || h == localhost)
        && origin
            .is_none_or(|o| o == format!("http://{ip_host}") || o == format!("http://{localhost}"))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dns_rebinding_and_duplicate_host_are_refused() {
        let address = "127.0.0.1:9789".parse().unwrap();
        assert!(trusted_request(
            "GET /api/report HTTP/1.1\r\nHost: 127.0.0.1:9789\r\n\r\n",
            address
        ));
        for request in [
            "GET /api/report HTTP/1.1\r\nHost: attacker.example\r\n\r\n",
            "GET /api/report HTTP/1.1\r\nHost: localhost:9789\r\nHost: attacker.example\r\n\r\n",
            "GET /api/report HTTP/1.1\r\n\r\n",
            "GET /api/report HTTP/1.1\r\nHost: 127.0.0.1:9789.attacker\r\n\r\n",
        ] {
            assert!(!trusted_request(request, address));
        }
    }
}

use sentinel_core::{HoneypotConfig, HoneypotProtocol};
use sentinel_honeypot::bind_all;
use std::{
    net::SocketAddr,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, Semaphore},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

fn config() -> HoneypotConfig {
    HoneypotConfig {
        name: "flood-test".into(),
        protocol: HoneypotProtocol::Http,
        bind: "127.0.0.1:0".parse().unwrap(),
        max_connections: 64,
        max_connections_per_source: 4,
        max_new_connections_per_sec: 2000,
        max_new_connections_per_source_per_sec: 1000,
        read_timeout_ms: 300,
        max_bytes: 1024,
        ..Default::default()
    }
}

async fn request(address: SocketAddr, bytes: &[u8]) -> Vec<u8> {
    let mut client = TcpStream::connect(address).await.unwrap();
    let _ = client.write_all(bytes).await;
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
        .await
        .unwrap();
    response
}

#[tokio::test]
async fn apache_facade_covers_root_head_and_every_reachable_error_status() {
    let listener = bind_all(&[config()]).await.unwrap().pop().unwrap();
    let address = listener.local_addr();
    let (tx, _rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let server = tokio::spawn(listener.run(tx, cancel.clone()));
    for (payload, status) in [
        (b"GET / HTTP/1.1\r\nHost: test\r\n\r\n".to_vec(), 200),
        (b"HEAD / HTTP/1.1\r\nHost: test\r\n\r\n".to_vec(), 200),
        (b"GET /missing HTTP/1.0\r\n\r\n".to_vec(), 404),
        (
            b"POST /login HTTP/1.1\r\nContent-Length: 0\r\n\r\n".to_vec(),
            401,
        ),
        (b"BAD HTTP/1.1\r\n\r\n".to_vec(), 400),
        (
            b"POST / HTTP/1.1\r\nContent-Length: 999999\r\n\r\n".to_vec(),
            413,
        ),
        (vec![b'A'; 1024], 431),
    ] {
        let response = request(address, &payload).await;
        let text = std::str::from_utf8(&response).unwrap();
        assert!(text.starts_with(&format!("HTTP/1.1 {status}")));
        assert!(text.contains("\r\nServer: Apache/2.2.22 (Unix)\r\n"));
        assert!(response.len() < 1024);
        if payload.starts_with(b"HEAD ") {
            assert!(response.ends_with(b"\r\n\r\n"));
        } else {
            assert!(text.contains("Apache/2.2.22 (Unix) Server"));
        }
    }
    cancel.cancel();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn one_source_flood_cannot_hold_all_sessions_and_a_second_source_is_served() {
    let attack = config();
    let control = HoneypotConfig {
        name: "control".into(),
        bind: "[::1]:0".parse().unwrap(),
        ..config()
    };
    let mut listeners = match bind_all(&[attack, control]).await {
        Ok(listeners) => listeners,
        Err(error) if error.to_string().contains("[::1]") => {
            eprintln!("SKIP second-source IPv6 socket test: IPv6 loopback unavailable");
            return;
        }
        Err(error) => panic!("{error}"),
    };
    let control = listeners.pop().unwrap();
    let attack = listeners.pop().unwrap();
    let attack_address = attack.local_addr();
    let control_address = control.local_addr();
    let stats = attack.stats();
    let (tx, _rx) = mpsc::channel(4096);
    let cancel = CancellationToken::new();
    let attack_server = tokio::spawn(attack.run(tx.clone(), cancel.clone()));
    let control_server = tokio::spawn(control.run(tx, cancel.clone()));
    let mut held = Vec::new();
    for _ in 0..4 {
        let mut stream = TcpStream::connect(attack_address).await.unwrap();
        stream.write_all(b"GET / HTTP/1.1\r\nHost:").await.unwrap();
        held.push(stream);
    }
    tokio::time::timeout(Duration::from_secs(1), async {
        while stats.active_connections.load(Ordering::Relaxed) < 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let limit = Arc::new(Semaphore::new(64));
    let mut clients = JoinSet::new();
    for _ in 0..1000 {
        let limit = limit.clone();
        clients.spawn(async move {
            let _permit = limit.acquire().await.unwrap();
            if let Ok(mut client) = TcpStream::connect(attack_address).await {
                let mut byte = [0u8; 1];
                let _ = tokio::time::timeout(Duration::from_secs(1), client.read(&mut byte)).await;
            }
        });
    }
    let legitimate = request(control_address, b"GET / HTTP/1.1\r\nHost: control\r\n\r\n").await;
    assert!(legitimate.starts_with(b"HTTP/1.1 200"));
    while clients.join_next().await.is_some() {}
    assert!(stats.refused_capacity.load(Ordering::Relaxed) > 0);
    assert!(stats.peak_connections.load(Ordering::Relaxed) <= 4);
    assert!(stats.tracked_sources.load(Ordering::Relaxed) <= 2);
    drop(held);
    tokio::time::sleep(Duration::from_millis(350)).await;
    let recovered = request(attack_address, b"GET / HTTP/1.1\r\nHost: test\r\n\r\n").await;
    assert!(recovered.starts_with(b"HTTP/1.1 200"));
    cancel.cancel();
    attack_server.await.unwrap().unwrap();
    control_server.await.unwrap().unwrap();
    assert_eq!(stats.active_connections.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn connection_rate_flood_is_counted_and_recovers_after_refill() {
    let cfg = HoneypotConfig {
        max_connections_per_source: 64,
        max_new_connections_per_source_per_sec: 4,
        ..config()
    };
    let listener = bind_all(&[cfg]).await.unwrap().pop().unwrap();
    let address = listener.local_addr();
    let stats = listener.stats();
    let (tx, _rx) = mpsc::channel(1024);
    let cancel = CancellationToken::new();
    let server = tokio::spawn(listener.run(tx, cancel.clone()));
    for _ in 0..40 {
        let _ = request(address, b"GET / HTTP/1.1\r\nHost: flood\r\n\r\n").await;
    }
    assert!(stats.refused_rate_limit.load(Ordering::Relaxed) > 0);
    assert!(stats.peak_connections.load(Ordering::Relaxed) <= 64);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let recovered = request(address, b"GET / HTTP/1.1\r\nHost: recovered\r\n\r\n").await;
    assert!(recovered.starts_with(b"HTTP/1.1 200"));
    cancel.cancel();
    server.await.unwrap().unwrap();
    assert_eq!(stats.active_connections.load(Ordering::Relaxed), 0);
}

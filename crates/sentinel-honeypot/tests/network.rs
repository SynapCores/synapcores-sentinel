use sentinel_core::{Event, EventKind, HoneypotConfig, HoneypotProtocol};
use sentinel_honeypot::bind_all;
use std::{net::SocketAddr, sync::atomic::Ordering, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};
use tokio_util::sync::CancellationToken;

fn config() -> HoneypotConfig {
    HoneypotConfig {
        name: "test".into(),
        protocol: HoneypotProtocol::Http,
        bind: "127.0.0.1:0".parse().unwrap(),
        banner: "service ready".into(),
        max_connections: 2,
        read_timeout_ms: 250,
        max_bytes: 1024,
        public_bind: false,
        ..Default::default()
    }
}

async fn exchange(addr: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(request).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    response
}

async fn event(rx: &mut mpsc::Receiver<Event>) -> Event {
    tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn credentials_are_discarded_and_peer_cannot_be_spoofed() {
    let mut bound = bind_all(&[config()]).await.unwrap();
    let listener = bound.pop().unwrap();
    let addr = listener.local_addr();
    let (tx, mut rx) = mpsc::channel(10);
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(listener.run(tx, shutdown.clone()));
    let response = exchange(addr, b"POST /login/supersecret?password=supersecret HTTP/1.1\r\nHost: test\r\nUser-Agent: curl/supersecret\r\nAuthorization: Basic supersecret\r\nCookie: token=supersecret\r\nX-Forwarded-For: 198.51.100.42\r\nContent-Length: 20\r\n\r\npassword=supersecret").await;
    assert!(response.starts_with(b"HTTP/1.1 401"));
    let event = event(&mut rx).await;
    assert_eq!(event.src.unwrap().to_string(), "127.0.0.1");
    assert!(event.verified_src);
    assert_eq!(event.kind, EventKind::AuthFail);
    assert_eq!(event.http.as_ref().unwrap().path.as_str(), "/login");
    assert_eq!(event.http.as_ref().unwrap().user_agent.as_str(), "curl");
    let stored = serde_json::to_string(&event).unwrap();
    assert!(!stored.contains("supersecret"));
    assert!(!stored.contains("198.51.100.42"));
    assert!(!response.windows(11).any(|s| s == b"supersecret"));
    shutdown.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn size_deadline_and_capacity_are_enforced_and_connections_recover() {
    let mut cfg = config();
    cfg.max_connections = 1;
    let mut bound = bind_all(&[cfg]).await.unwrap();
    let listener = bound.pop().unwrap();
    let addr = listener.local_addr();
    let stats = listener.stats();
    let (tx, mut rx) = mpsc::channel(10);
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(listener.run(tx, shutdown.clone()));
    let mut slow = TcpStream::connect(addr).await.unwrap();
    slow.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while stats.accepted.load(Ordering::Relaxed) < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut rejected = TcpStream::connect(addr).await.unwrap();
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), rejected.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(stats.refused_capacity.load(Ordering::Relaxed), 1);
    let timed_out = event(&mut rx).await;
    assert!(timed_out.raw.as_str().contains("deadline"));
    assert_eq!(stats.timed_out.load(Ordering::Relaxed), 1);
    let response = exchange(
        addr,
        b"POST /login HTTP/1.1\r\nContent-Length: 1000000000\r\n\r\n",
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 413"));
    assert_eq!(event(&mut rx).await.http.unwrap().status, 413);
    let response = exchange(addr, &vec![b'A'; 1024]).await;
    assert!(response.starts_with(b"HTTP/1.1 431"));
    assert_eq!(event(&mut rx).await.http.unwrap().status, 431);
    assert_eq!(stats.oversized.load(Ordering::Relaxed), 2);
    let response = exchange(addr, b"GET /.env HTTP/1.1\r\nHost: test\r\n\r\n").await;
    assert!(response.starts_with(b"HTTP/1.1 404"));
    assert_eq!(event(&mut rx).await.http.unwrap().path.as_str(), "/.env");
    shutdown.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn shutdown_reaps_sessions_and_overloaded_queue_is_counted() {
    let mut bound = bind_all(&[config()]).await.unwrap();
    let listener = bound.pop().unwrap();
    let addr = listener.local_addr();
    let stats = listener.stats();
    let (tx, _rx) = mpsc::channel(1);
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(listener.run(tx, shutdown.clone()));
    exchange(addr, b"GET / HTTP/1.0\r\n\r\n").await;
    exchange(addr, b"GET / HTTP/1.0\r\n\r\n").await;
    tokio::time::timeout(Duration::from_secs(1), async {
        while stats.events_dropped.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let _slow = TcpStream::connect(addr).await.unwrap();
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn banner_discards_payload_and_public_binding_requires_opt_in() {
    let mut cfg = config();
    cfg.bind = "0.0.0.0:0".parse().unwrap();
    assert!(bind_all(&[cfg.clone()]).await.is_err());
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.protocol = HoneypotProtocol::Banner;
    let listener = bind_all(&[cfg]).await.unwrap().pop().unwrap();
    let addr = listener.local_addr();
    let (tx, mut rx) = mpsc::channel(10);
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(listener.run(tx, shutdown.clone()));
    let response = exchange(addr, b"USER supersecret\r\nPASS supersecret\r\n").await;
    assert_eq!(response, b"service ready\r\n");
    assert!(!serde_json::to_string(&event(&mut rx).await)
        .unwrap()
        .contains("supersecret"));
    shutdown.cancel();
    task.await.unwrap().unwrap();
}

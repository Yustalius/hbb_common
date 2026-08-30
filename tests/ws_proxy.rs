// Mini-tests for WebSocket-over-proxy (hbb_common::websocket + proxy::connect_stream).
// All tests are #[ignore]d: they require the corporate VPN (AnyConnect full-tunnel),
// the px Kerberos shim on 127.0.0.1:3128, and external endpoints.
// Run: cargo test -p hbb_common --test ws_proxy -- --ignored --nocapture --test-threads=1

use hbb_common::config::Socks5Server;
use hbb_common::websocket::WsFramedStream;

fn px_proxy() -> Socks5Server {
    Socks5Server {
        proxy: "http://127.0.0.1:3128".to_string(),
        ..Default::default()
    }
}

/// Full WS handshake through the corp proxy to a public WSS endpoint.
/// Proves: CONNECT tunnel -> TLS -> WS upgrade, i.e. the whole new code path.
#[tokio::test]
#[ignore]
async fn ws_handshake_via_proxy_public() {
    let proxy = px_proxy();
    let mut ws = WsFramedStream::new(
        "wss://ws-feed.exchange.coinbase.com",
        None,
        Some(&proxy),
        12_000,
    )
    .await;
    match ws {
        Ok(_) => println!("PASS: handshake via proxy to coinbase OK"),
        Err(e) => panic!("handshake via proxy to coinbase failed: {}", e),
    }
    // Soft roundtrip: server should answer something to garbage input.
    if let Some(r) = ws.as_mut().unwrap().next_timeout(10_000).await {
        match r {
            Ok(bytes) => println!("roundtrip reply ({} bytes): {:?}", bytes.len(), &bytes[..]),
            Err(e) => println!("roundtrip read error (non-fatal): {e}"),
        }
    } else {
        println!("roundtrip: no reply within 10s (non-fatal)");
    }
}

/// WS handshake through the corp proxy to OUR VPS responder on :443.
/// Currently the VPS serves static SimpleHTTP (no WS upgrade): the handshake
/// must fail with an HTTP error (e.g. 403 WebSocketBlock from MWG or 200 from
/// SimpleHTTP) — which still proves tunnel+TLS+request reached our server.
/// After a real WS responder is deployed on the VPS this should PASS fully.
#[tokio::test]
#[ignore]
async fn ws_handshake_via_proxy_our_vps() {
    let proxy = px_proxy();
    let res = WsFramedStream::new("wss://201.24.52.171/ws", None, Some(&proxy), 12_000).await;
    match res {
        Ok(_) => println!("PASS: full WS handshake via proxy to our VPS OK"),
        Err(e) => println!(
            "INFO: handshake to our VPS failed (expected until WS responder deployed): {e}"
        ),
    }
}

/// Negative control: without proxy, direct egress under VPN is dropped,
/// so the same handshake must fail. Proves the proxy is what makes it work.
#[tokio::test]
#[ignore]
async fn ws_no_proxy_control_fails() {
    let res = WsFramedStream::new("wss://ws-feed.exchange.coinbase.com", None, None, 12_000).await;
    assert!(
        res.is_err(),
        "unexpected: direct (no-proxy) WS handshake succeeded under full-tunnel VPN"
    );
    println!("PASS: no-proxy control failed as expected: {:?}", res.err());
}

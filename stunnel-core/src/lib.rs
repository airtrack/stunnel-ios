pub mod config;
pub mod connection;
pub mod engine;
pub mod tcp;
pub mod udp;
pub mod utils;

use std::ffi::CStr;
use std::net::SocketAddr;
use std::os::raw::{c_char, c_void};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use smoltcp::socket::tcp::{Socket as SmolTcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::wire::{IpProtocol, TcpPacket, UdpPacket};
use tokio::runtime::Runtime;
use tokio::sync::Notify;
use tokio::sync::mpsc::{self, error::TrySendError};
use tracing::{Level, error, info};
use tracing_subscriber;

use crate::config::AppConfig;
use crate::connection::ConnectionManager;
use crate::engine::StunnelEngine;
use crate::tcp::{TcpStream, handle_tcp_direct_session, handle_tcp_proxy_session};
use crate::udp::{
    UDP_SESSION_CHANNEL_CAP, UdpDatagram, UdpSessionKey, handle_udp_direct_session,
    handle_udp_proxy_session,
};
use crate::utils::is_private_v4;

/// The main handle for the C interface.
struct CoreContext {
    engine: Arc<Mutex<StunnelEngine>>,
    runtime: Runtime,
    config: AppConfig,
    conn_manager: Arc<ConnectionManager>,
    started: AtomicBool,
}

impl CoreContext {
    fn new(config: AppConfig) -> Self {
        Self {
            engine: Arc::new(Mutex::new(StunnelEngine::new())),
            runtime: Runtime::new().unwrap(),
            config,
            conn_manager: Arc::new(ConnectionManager::new()),
            started: AtomicBool::new(false),
        }
    }
}

type PacketCallback = extern "C" fn(*mut c_void, *const u8, usize);

#[unsafe(no_mangle)]
pub extern "C" fn stunnel_init_logging() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(Level::INFO)
        .try_init();
    info!("stunnel-ios stunnel-core logging initialized");
}

#[unsafe(no_mangle)]
pub extern "C" fn stunnel_create(config_json_ptr: *const c_char) -> *mut c_void {
    let config_json = unsafe {
        if config_json_ptr.is_null() {
            return std::ptr::null_mut();
        }
        CStr::from_ptr(config_json_ptr).to_string_lossy()
    };

    let config: AppConfig = match serde_json::from_str(&config_json) {
        Ok(c) => c,
        Err(e) => {
            error!("Failed to parse config: {:?}", e);
            return std::ptr::null_mut();
        }
    };

    if let Err(error) = config.tunnel_mode() {
        error!("Invalid config: {:?}", error);
        return std::ptr::null_mut();
    }

    info!(
        "Creating stunnel-ios core engine with mode: {}",
        config.mode
    );

    let ctx = Box::new(CoreContext::new(config));
    Box::into_raw(ctx) as *mut c_void
}

#[unsafe(no_mangle)]
pub extern "C" fn stunnel_start(handle: *mut c_void) -> bool {
    if handle.is_null() {
        return false;
    }

    let ctx = unsafe { &*(handle as *const CoreContext) };
    let poll_notify = {
        let engine = ctx.engine.lock().unwrap();
        if engine.device.outbound_callback.is_none() {
            error!("Cannot start stunnel-ios core without a packet callback");
            return false;
        }
        engine.poll_notify()
    };

    if !ctx.started.swap(true, Ordering::AcqRel) {
        let engine = Arc::clone(&ctx.engine);
        ctx.runtime.spawn(run_poll_loop(engine, poll_notify));
    }

    info!("stunnel-ios core runtime started");
    true
}

#[unsafe(no_mangle)]
pub extern "C" fn stunnel_set_packet_callback(
    handle: *mut c_void,
    context: *mut c_void,
    callback: PacketCallback,
) {
    if handle.is_null() {
        return;
    }

    let ctx = unsafe { &*(handle as *const CoreContext) };
    let mut engine = ctx.engine.lock().unwrap();
    engine.device.outbound_callback = Some(callback);
    engine.device.outbound_context = context as usize;
    info!("Rust core: Packet callback registered");
}

#[unsafe(no_mangle)]
pub extern "C" fn stunnel_clear_packet_callback(handle: *mut c_void) {
    if handle.is_null() {
        return;
    }

    let ctx = unsafe { &*(handle as *const CoreContext) };
    let mut engine = ctx.engine.lock().unwrap();
    engine.device.outbound_callback = None;
    engine.device.outbound_context = 0;
    info!("Rust core: Packet callback cleared");
}

#[unsafe(no_mangle)]
pub extern "C" fn stunnel_process_packet(handle: *mut c_void, packet: *const u8, len: usize) {
    if handle.is_null() || packet.is_null() {
        return;
    }

    let ctx = unsafe { &*(handle as *const CoreContext) };
    if !ctx.started.load(Ordering::Acquire) {
        return;
    }

    let packet_data = unsafe { std::slice::from_raw_parts(packet, len) };
    let bytes = Bytes::copy_from_slice(packet_data);

    let mut engine = ctx.engine.lock().unwrap();

    if let Ok(ip_packet) = smoltcp::wire::Ipv4Packet::new_checked(&bytes) {
        let src_addr = ip_packet.src_addr();
        let dst_addr = ip_packet.dst_addr();
        let is_direct = is_private_v4(dst_addr);

        match ip_packet.next_header() {
            IpProtocol::Tcp => {
                handle_tcp_packet(ctx, &mut engine, ip_packet.payload(), dst_addr, is_direct)
            }
            IpProtocol::Udp => {
                handle_udp_packet(
                    ctx,
                    &mut engine,
                    ip_packet.payload(),
                    src_addr,
                    dst_addr,
                    is_direct,
                );
                return;
            }
            _ => {}
        }
    }

    if !engine.push_inbound_packet(bytes) {
        error!("Dropping inbound packet because the queue is full");
        return;
    }

    engine.poll();
    if engine.poll_delay().is_some() {
        engine.notify_poll();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn stunnel_stop(handle: *mut c_void) {
    if handle.is_null() {
        return;
    }
    info!("Stopping stunnel-ios core engine");
    unsafe {
        let _ = Box::from_raw(handle as *mut CoreContext);
    }
}

async fn run_poll_loop(engine: Arc<Mutex<StunnelEngine>>, poll_notify: Arc<Notify>) {
    loop {
        let delay = {
            let mut engine = engine.lock().unwrap();
            engine.poll();
            engine.poll_delay()
        };

        match delay {
            Some(duration) if duration.is_zero() => tokio::task::yield_now().await,
            Some(duration) => {
                tokio::select! {
                    _ = poll_notify.notified() => {}
                    _ = tokio::time::sleep(duration) => {}
                }
            }
            None => {
                poll_notify.notified().await;
            }
        }
    }
}

fn handle_tcp_packet(
    ctx: &CoreContext,
    engine: &mut StunnelEngine,
    payload: &[u8],
    dst_addr: smoltcp::wire::Ipv4Address,
    is_direct: bool,
) {
    let Ok(tcp_packet) = TcpPacket::new_checked(payload) else {
        return;
    };

    if !tcp_packet.syn() || tcp_packet.ack() {
        return;
    }

    let dst_port = tcp_packet.dst_port();
    if dst_port == 0 {
        return;
    }

    info!(
        "Intercepted TCP SYN to {}:{} (direct: {})",
        dst_addr, dst_port, is_direct
    );

    let tcp_rx_buffer = TcpSocketBuffer::new(vec![0; 65536]);
    let tcp_tx_buffer = TcpSocketBuffer::new(vec![0; 65536]);
    let mut socket = SmolTcpSocket::new(tcp_rx_buffer, tcp_tx_buffer);
    if let Err(error) = socket.listen((dst_addr, dst_port)) {
        error!(
            "Failed to listen TCP socket on {}:{}: {:?}",
            dst_addr, dst_port, error
        );
        return;
    }

    let socket_handle = engine.sockets.add(socket);
    let mut stream = TcpStream::new(socket_handle, Arc::clone(&ctx.engine));
    let config = ctx.config.clone();
    let target = format!("{}:{}", dst_addr, dst_port);
    let conn_manager = Arc::clone(&ctx.conn_manager);

    ctx.runtime.spawn(async move {
        let result = if is_direct {
            handle_tcp_direct_session(&mut stream, &target).await
        } else {
            handle_tcp_proxy_session(&mut stream, &config, &target, &conn_manager).await
        };

        if let Err(error) = result {
            error!("TCP session failed for {}: {:?}", target, error);
        }
    });
}

fn handle_udp_packet(
    ctx: &CoreContext,
    engine: &mut StunnelEngine,
    payload: &[u8],
    src_addr: smoltcp::wire::Ipv4Address,
    dst_addr: smoltcp::wire::Ipv4Address,
    is_direct: bool,
) {
    let Ok(udp_packet) = UdpPacket::new_checked(payload) else {
        return;
    };

    let src_port = udp_packet.src_port();
    let dst_port = udp_packet.dst_port();
    if src_port == 0 || dst_port == 0 {
        return;
    }

    let src_endpoint = SocketAddr::new(std::net::IpAddr::V4(src_addr), src_port);
    let target_addr = SocketAddr::new(std::net::IpAddr::V4(dst_addr), dst_port);
    let key = UdpSessionKey {
        src: src_endpoint,
        is_direct,
    };
    let mut datagram = UdpDatagram {
        target: target_addr,
        payload: Bytes::copy_from_slice(udp_packet.payload()),
    };

    if let Some(tx) = engine.udp_sessions.get(&key) {
        match tx.try_send(datagram) {
            Ok(()) => return,
            Err(TrySendError::Full(_)) => {
                error!(
                    "Dropping UDP datagram for {}: session queue is full",
                    src_endpoint
                );
                return;
            }
            Err(TrySendError::Closed(unsent)) => {
                engine.udp_sessions.remove(&key);
                datagram = unsent;
            }
        }
    }

    info!(
        "Intercepted new UDP session from {} to {} (direct: {})",
        src_endpoint, target_addr, is_direct
    );

    let (tx, rx) = mpsc::channel(UDP_SESSION_CHANNEL_CAP);
    if tx.try_send(datagram).is_err() {
        return;
    }
    engine.udp_sessions.insert(key, tx.clone());

    let engine_ref = Arc::clone(&ctx.engine);
    let config = ctx.config.clone();
    let conn_manager = Arc::clone(&ctx.conn_manager);

    ctx.runtime.spawn(async move {
        let result = if is_direct {
            handle_udp_direct_session(engine_ref, key, tx, rx).await
        } else {
            handle_udp_proxy_session(engine_ref, key, tx, rx, &config, &conn_manager).await
        };

        if let Err(error) = result {
            error!("UDP session failed for {}: {:?}", src_endpoint, error);
        }
    });
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::os::raw::c_void;
    use std::ptr;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr,
        TcpSeqNumber, UdpPacket,
    };
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, UdpSocket as TokioUdpSocket};

    use crate::udp::build_ipv4_udp_packet;

    use super::{
        CoreContext, stunnel_clear_packet_callback, stunnel_create, stunnel_process_packet,
        stunnel_set_packet_callback, stunnel_start, stunnel_stop,
    };

    extern "C" fn noop_callback(_context: *mut c_void, _packet: *const u8, _len: usize) {}

    extern "C" fn capture_callback(context: *mut c_void, packet: *const u8, len: usize) {
        let packets = unsafe { &*(context as *const Mutex<Vec<Vec<u8>>>) };
        let bytes = unsafe { std::slice::from_raw_parts(packet, len) };
        packets.lock().unwrap().push(bytes.to_vec());
    }

    fn valid_config_json() -> CString {
        CString::new(
            r#"{"mode":"s2n-quic","server_addr":"127.0.0.1:443","server_name":"localhost","cert":"client.crt","priv_key":"client.key"}"#,
        )
        .unwrap()
    }

    fn build_tcp_segment(
        src_ip: Ipv4Address,
        src_port: u16,
        dst_ip: Ipv4Address,
        dst_port: u16,
        control: TcpControl,
        seq: i32,
        ack: Option<i32>,
    ) -> Vec<u8> {
        let tcp_repr = TcpRepr {
            src_port,
            dst_port,
            control,
            seq_number: TcpSeqNumber(seq),
            ack_number: ack.map(TcpSeqNumber),
            window_len: 65535,
            window_scale: None,
            max_seg_size: if control == TcpControl::Syn {
                Some(1460)
            } else {
                None
            },
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ipv4_repr = Ipv4Repr {
            src_addr: src_ip,
            dst_addr: dst_ip,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let checksum_caps = ChecksumCapabilities::default();
        let mut buffer = vec![0u8; ipv4_repr.buffer_len() + tcp_repr.buffer_len()];
        let mut ip_packet = Ipv4Packet::new_unchecked(&mut buffer);
        ipv4_repr.emit(&mut ip_packet, &checksum_caps);

        let mut tcp_packet = TcpPacket::new_unchecked(ip_packet.payload_mut());
        tcp_repr.emit(
            &mut tcp_packet,
            &IpAddress::Ipv4(src_ip),
            &IpAddress::Ipv4(dst_ip),
            &checksum_caps,
        );
        buffer
    }

    fn wait_for_packets(
        captured: &Mutex<Vec<Vec<u8>>>,
        expected: usize,
        timeout: Duration,
    ) -> Vec<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        loop {
            let snapshot = captured.lock().unwrap().clone();
            if snapshot.len() >= expected || Instant::now() >= deadline {
                return snapshot;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn create_rejects_invalid_json() {
        let invalid = CString::new("{").unwrap();
        let handle = stunnel_create(invalid.as_ptr());

        assert!(handle.is_null());
    }

    #[test]
    fn start_requires_callback_registration() {
        let handle = stunnel_create(valid_config_json().as_ptr());
        assert!(!handle.is_null());

        assert!(!stunnel_start(handle));

        unsafe {
            let ctx = &*(handle as *const CoreContext);
            assert!(!ctx.started.load(Ordering::Acquire));
        }

        stunnel_stop(handle);
    }

    #[test]
    fn start_succeeds_after_callback_registration() {
        let handle = stunnel_create(valid_config_json().as_ptr());
        assert!(!handle.is_null());

        stunnel_set_packet_callback(handle, ptr::null_mut(), noop_callback);
        assert!(stunnel_start(handle));

        unsafe {
            let ctx = &*(handle as *const CoreContext);
            assert!(ctx.started.load(Ordering::Acquire));
        }

        stunnel_clear_packet_callback(handle);
        stunnel_stop(handle);
    }

    #[test]
    fn create_rejects_unsupported_tunnel_mode() {
        let invalid = CString::new(
            r#"{"mode":"invalid","server_addr":"127.0.0.1:443","server_name":"localhost","cert":"client.crt","priv_key":"client.key"}"#,
        )
        .unwrap();
        let handle = stunnel_create(invalid.as_ptr());

        assert!(handle.is_null());
    }

    #[test]
    fn process_packet_is_a_no_op_until_started() {
        let handle = stunnel_create(valid_config_json().as_ptr());
        assert!(!handle.is_null());

        let packet = Bytes::from_static(&[0, 1, 2, 3]);
        stunnel_process_packet(handle, packet.as_ptr(), packet.len());

        unsafe {
            let ctx = &*(handle as *const CoreContext);
            let engine = ctx.engine.lock().unwrap();
            assert!(engine.device.inbound_packets.is_empty());
        }

        stunnel_stop(handle);
    }

    #[test]
    fn udp_multiplexing_handles_concurrent_clients_and_multiple_targets() {
        let handle = stunnel_create(valid_config_json().as_ptr());
        assert!(!handle.is_null());

        let captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        stunnel_set_packet_callback(
            handle,
            Arc::as_ptr(&captured) as *mut c_void,
            capture_callback,
        );
        assert!(stunnel_start(handle));

        let (echo_addr_1, echo_addr_2) = unsafe {
            let ctx = &*(handle as *const CoreContext);
            ctx.runtime.block_on(async {
                let s1 = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
                let addr1 = s1.local_addr().unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    for _ in 0..2 {
                        let (n, peer) = s1.recv_from(&mut buf).await.unwrap();
                        s1.send_to(&buf[..n], peer).await.unwrap();
                    }
                });

                let s2 = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
                let addr2 = s2.local_addr().unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    let (n, peer) = s2.recv_from(&mut buf).await.unwrap();
                    s2.send_to(&buf[..n], peer).await.unwrap();
                });

                (addr1, addr2)
            })
        };

        let client_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), 50001);
        let client_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), 50002);

        // Two clients hit echo_addr_1 concurrently, and client_1 also hits echo_addr_2.
        for (src, dst, payload) in [
            (client_1, echo_addr_1, b"c1-t1".as_slice()),
            (client_2, echo_addr_1, b"c2-t1".as_slice()),
            (client_1, echo_addr_2, b"c1-t2".as_slice()),
        ] {
            let pkt = build_ipv4_udp_packet(src, dst, payload).unwrap();
            stunnel_process_packet(handle, pkt.as_ptr(), pkt.len());
        }

        let replies = wait_for_packets(&captured, 3, Duration::from_secs(2));
        assert_eq!(replies.len(), 3);

        let mut decoded = Vec::new();
        for raw in &replies {
            let ip = Ipv4Packet::new_checked(raw).unwrap();
            assert!(ip.verify_checksum());
            let udp = UdpPacket::new_checked(ip.payload()).unwrap();
            assert!(udp.verify_checksum(
                &IpAddress::Ipv4(ip.src_addr()),
                &IpAddress::Ipv4(ip.dst_addr())
            ));
            decoded.push((
                SocketAddr::new(IpAddr::V4(ip.src_addr()), udp.src_port()),
                SocketAddr::new(IpAddr::V4(ip.dst_addr()), udp.dst_port()),
                udp.payload().to_vec(),
            ));
        }

        assert!(decoded.contains(&(echo_addr_1, client_1, b"c1-t1".to_vec())));
        assert!(decoded.contains(&(echo_addr_1, client_2, b"c2-t1".to_vec())));
        assert!(decoded.contains(&(echo_addr_2, client_1, b"c1-t2".to_vec())));

        stunnel_clear_packet_callback(handle);
        stunnel_stop(handle);
    }

    #[test]
    fn tcp_server_reply_is_transmitted_by_poll_loop_without_new_inbound_packets() {
        let handle = stunnel_create(valid_config_json().as_ptr());
        assert!(!handle.is_null());

        let captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        stunnel_set_packet_callback(
            handle,
            Arc::as_ptr(&captured) as *mut c_void,
            capture_callback,
        );
        assert!(stunnel_start(handle));

        let server_addr = unsafe {
            let ctx = &*(handle as *const CoreContext);
            ctx.runtime.block_on(async {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                tokio::spawn(async move {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    stream.write_all(b"hello-from-server").await.unwrap();
                    tokio::time::sleep(Duration::from_millis(200)).await;
                });
                addr
            })
        };

        let client_ip = Ipv4Address::new(198, 18, 0, 2);
        let server_ip = Ipv4Address::new(127, 0, 0, 1);
        let syn = build_tcp_segment(
            client_ip,
            51000,
            server_ip,
            server_addr.port(),
            TcpControl::Syn,
            1000,
            None,
        );
        stunnel_process_packet(handle, syn.as_ptr(), syn.len());

        let packets = wait_for_packets(&captured, 1, Duration::from_secs(2));
        assert!(!packets.is_empty());
        let syn_ack_ip = Ipv4Packet::new_checked(&packets[0]).unwrap();
        let syn_ack = TcpPacket::new_checked(syn_ack_ip.payload()).unwrap();
        assert!(syn_ack.syn() && syn_ack.ack());

        let ack = build_tcp_segment(
            client_ip,
            51000,
            server_ip,
            server_addr.port(),
            TcpControl::None,
            1001,
            Some(syn_ack.seq_number().0.wrapping_add(1)),
        );
        stunnel_process_packet(handle, ack.as_ptr(), ack.len());

        // Wait for server payload without sending any additional inbound packets.
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut received_payload = false;
        while Instant::now() < deadline {
            let snapshot = captured.lock().unwrap().clone();
            for raw in &snapshot {
                let ip = Ipv4Packet::new_checked(raw).unwrap();
                assert!(ip.verify_checksum());
                let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                assert!(tcp.verify_checksum(
                    &IpAddress::Ipv4(ip.src_addr()),
                    &IpAddress::Ipv4(ip.dst_addr())
                ));
                if tcp.payload() == b"hello-from-server" {
                    received_payload = true;
                    break;
                }
            }
            if received_payload {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        assert!(received_payload);

        stunnel_clear_packet_callback(handle);
        stunnel_stop(handle);
    }
}

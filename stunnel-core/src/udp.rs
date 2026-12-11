use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, UdpPacket, UdpRepr,
};
use stunnel::tunnel::{AsyncReadDatagramExt, AsyncWriteDatagramExt, Tunnel};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Mutex as TokioMutex, mpsc};
use tokio::time::Instant as TokioInstant;
use tracing::{info, warn};

use crate::config::{AppConfig, TunnelMode};
use crate::connection::ConnectionManager;
use crate::engine::{StunnelEngine, lock_engine};

pub const UDP_SESSION_CHANNEL_CAP: usize = 64;

const UDP_BUFFER_SIZE: usize = 2048;
const UDP_IDLE_CHECK_INTERVAL: Duration = Duration::from_secs(10);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_IP_HOP_LIMIT: u8 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpSessionKey {
    pub src: SocketAddr,
    pub is_direct: bool,
}

pub struct UdpDatagram {
    pub target: SocketAddr,
    pub payload: Bytes,
}

struct UdpSessionGuard {
    key: UdpSessionKey,
    sender: mpsc::Sender<UdpDatagram>,
    engine: Arc<Mutex<StunnelEngine>>,
}

impl Drop for UdpSessionGuard {
    fn drop(&mut self) {
        let mut engine = lock_engine(&self.engine);
        let should_remove = engine
            .udp_sessions
            .get(&self.key)
            .is_some_and(|current| current.same_channel(&self.sender));
        if should_remove {
            engine.udp_sessions.remove(&self.key);
            info!("UDP session {:?} removed", self.key);
        }
    }
}

impl UdpSessionGuard {
    fn new(
        key: UdpSessionKey,
        sender: mpsc::Sender<UdpDatagram>,
        engine: Arc<Mutex<StunnelEngine>>,
    ) -> Self {
        Self {
            key,
            sender,
            engine,
        }
    }
}

pub fn build_udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    match (src, dst) {
        (SocketAddr::V4(src_v4), SocketAddr::V4(dst_v4)) => {
            let udp_repr = UdpRepr {
                src_port: src_v4.port(),
                dst_port: dst_v4.port(),
            };
            let udp_len = udp_repr.header_len().checked_add(payload.len())?;
            let ipv4_repr = Ipv4Repr {
                src_addr: *src_v4.ip(),
                dst_addr: *dst_v4.ip(),
                next_header: IpProtocol::Udp,
                payload_len: udp_len,
                hop_limit: DEFAULT_IP_HOP_LIMIT,
            };

            let total_len = ipv4_repr.buffer_len().checked_add(udp_len)?;
            if total_len > u16::MAX as usize {
                return None;
            }

            let checksum_caps = ChecksumCapabilities::default();
            let mut buffer = vec![0u8; total_len];
            let mut ip_packet = Ipv4Packet::new_unchecked(&mut buffer);
            ipv4_repr.emit(&mut ip_packet, &checksum_caps);

            let mut udp_packet = UdpPacket::new_unchecked(ip_packet.payload_mut());
            udp_repr.emit(
                &mut udp_packet,
                &IpAddress::Ipv4(ipv4_repr.src_addr),
                &IpAddress::Ipv4(ipv4_repr.dst_addr),
                payload.len(),
                |buf| buf.copy_from_slice(payload),
                &checksum_caps,
            );

            Some(buffer)
        }
        (SocketAddr::V6(src_v6), SocketAddr::V6(dst_v6)) => {
            let udp_repr = UdpRepr {
                src_port: src_v6.port(),
                dst_port: dst_v6.port(),
            };
            let udp_len = udp_repr.header_len().checked_add(payload.len())?;
            if udp_len > u16::MAX as usize {
                return None;
            }
            let ipv6_repr = Ipv6Repr {
                src_addr: *src_v6.ip(),
                dst_addr: *dst_v6.ip(),
                next_header: IpProtocol::Udp,
                payload_len: udp_len,
                hop_limit: DEFAULT_IP_HOP_LIMIT,
            };

            let total_len = ipv6_repr.buffer_len().checked_add(udp_len)?;
            let checksum_caps = ChecksumCapabilities::default();
            let mut buffer = vec![0u8; total_len];
            let mut ip_packet = Ipv6Packet::new_unchecked(&mut buffer);
            ipv6_repr.emit(&mut ip_packet);

            let mut udp_packet = UdpPacket::new_unchecked(ip_packet.payload_mut());
            udp_repr.emit(
                &mut udp_packet,
                &IpAddress::Ipv6(ipv6_repr.src_addr),
                &IpAddress::Ipv6(ipv6_repr.dst_addr),
                payload.len(),
                |buf| buf.copy_from_slice(payload),
                &checksum_caps,
            );

            Some(buffer)
        }
        _ => None,
    }
}

fn emit_udp_reply(
    engine: &Mutex<StunnelEngine>,
    remote_src: SocketAddr,
    client_dst: SocketAddr,
    payload: &[u8],
) {
    let Some(packet) = build_udp_packet(remote_src, client_dst, payload) else {
        warn!(
            "Skipping mismatched-family or oversized UDP reply from {} to {}",
            remote_src, client_dst
        );
        return;
    };

    let engine = lock_engine(engine);
    engine.emit_raw_packet(&packet);
}

pub async fn handle_udp_direct_session(
    engine: Arc<Mutex<StunnelEngine>>,
    key: UdpSessionKey,
    sender: mpsc::Sender<UdpDatagram>,
    mut rx: mpsc::Receiver<UdpDatagram>,
) -> io::Result<()> {
    let _guard = UdpSessionGuard::new(key, sender, Arc::clone(&engine));
    let bind_addr = if key.src.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let outbound = tokio::net::UdpSocket::bind(bind_addr).await?;
    let last_activity = Arc::new(TokioMutex::new(TokioInstant::now()));

    let last_activity_s = Arc::clone(&last_activity);
    let s_task = async {
        while let Some(datagram) = rx.recv().await {
            *last_activity_s.lock().await = TokioInstant::now();
            outbound.send_to(&datagram.payload, datagram.target).await?;
        }
        Ok(())
    };

    let last_activity_r = Arc::clone(&last_activity);
    let client_src = key.src;
    let r_task = async {
        let mut buf = vec![0u8; UDP_BUFFER_SIZE];
        loop {
            let (n, remote_src) = outbound.recv_from(&mut buf).await?;
            *last_activity_r.lock().await = TokioInstant::now();
            emit_udp_reply(&engine, remote_src, client_src, &buf[..n]);
        }
    };

    let timeout_task = async { idle_timeout(last_activity).await };

    tokio::select! {
        res = s_task => res,
        res = r_task => res,
        res = timeout_task => res,
    }
}

async fn idle_timeout(last_activity: Arc<TokioMutex<TokioInstant>>) -> io::Result<()> {
    loop {
        tokio::time::sleep(UDP_IDLE_CHECK_INTERVAL).await;
        let last = *last_activity.lock().await;
        if last.elapsed() > UDP_IDLE_TIMEOUT {
            return Ok(());
        }
    }
}

pub async fn handle_udp_proxy_session(
    engine: Arc<Mutex<StunnelEngine>>,
    key: UdpSessionKey,
    sender: mpsc::Sender<UdpDatagram>,
    rx: mpsc::Receiver<UdpDatagram>,
    config: &AppConfig,
    conn_manager: &ConnectionManager,
) -> io::Result<()> {
    let _guard = UdpSessionGuard::new(key, sender, Arc::clone(&engine));

    match config.tunnel_mode()? {
        TunnelMode::S2nQuic => {
            let handle = conn_manager.get_s2n_handle(config).await?;
            let tunnel = stunnel::tunnel::client::connect_udp_tunnel(handle).await?;
            run_udp_forward(engine, key.src, rx, tunnel).await
        }
        TunnelMode::TlsTcp => {
            let connector = conn_manager.get_tlstcp_connector(config).await?;
            let tunnel = stunnel::tunnel::client::connect_udp_tunnel(connector).await?;
            run_udp_forward(engine, key.src, rx, tunnel).await
        }
    }
}

async fn run_udp_forward<S, R>(
    engine: Arc<Mutex<StunnelEngine>>,
    src_endpoint: SocketAddr,
    mut rx: mpsc::Receiver<UdpDatagram>,
    tunnel: Tunnel<S, R>,
) -> io::Result<()>
where
    S: AsyncWrite + Send + Unpin,
    R: AsyncRead + Send + Unpin,
{
    let (mut tun_send, mut tun_recv) = tunnel.split();
    let last_activity = Arc::new(TokioMutex::new(TokioInstant::now()));

    let last_activity_s = Arc::clone(&last_activity);
    let s_task = async {
        while let Some(datagram) = rx.recv().await {
            *last_activity_s.lock().await = TokioInstant::now();
            tun_send
                .send_datagram(&datagram.payload, datagram.target)
                .await?;
        }
        Ok(())
    };

    let last_activity_r = Arc::clone(&last_activity);
    let r_task = async {
        let mut buf = vec![0u8; UDP_BUFFER_SIZE];
        loop {
            let (n, remote_src) = tun_recv.recv_datagram(&mut buf).await?;
            *last_activity_r.lock().await = TokioInstant::now();
            emit_udp_reply(&engine, remote_src, src_endpoint, &buf[..n]);
        }
    };

    let timeout_task = async { idle_timeout(last_activity).await };

    tokio::select! {
        res = s_task => res,
        res = r_task => res,
        res = timeout_task => res,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv6Packet, UdpPacket};

    use super::build_udp_packet;

    #[test]
    fn build_udp_packet_sets_ipv4_addresses_and_valid_checksums() {
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
        let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), 54321);
        let payload = b"dns-response";

        let raw = build_udp_packet(remote, client, payload).unwrap();
        let ip = Ipv4Packet::new_checked(&raw).unwrap();

        assert!(ip.verify_checksum());
        assert_eq!(ip.next_header(), IpProtocol::Udp);
        assert_eq!(ip.src_addr(), smoltcp::wire::Ipv4Address::new(8, 8, 8, 8));
        assert_eq!(
            ip.dst_addr(),
            smoltcp::wire::Ipv4Address::new(198, 18, 0, 2)
        );

        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert!(udp.verify_checksum(
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr())
        ));
        assert_eq!(udp.src_port(), 53);
        assert_eq!(udp.dst_port(), 54321);
        assert_eq!(udp.payload(), payload);
    }

    #[test]
    fn build_udp_packet_sets_ipv6_addresses_and_valid_checksum() {
        let remote = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
            53,
        );
        let client = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0, 2)),
            54321,
        );
        let payload = b"dns-v6-response";

        let raw = build_udp_packet(remote, client, payload).unwrap();
        let ip = Ipv6Packet::new_checked(&raw).unwrap();

        assert_eq!(ip.next_header(), IpProtocol::Udp);
        assert_eq!(
            ip.src_addr(),
            smoltcp::wire::Ipv6Address::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)
        );
        assert_eq!(
            ip.dst_addr(),
            smoltcp::wire::Ipv6Address::new(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0, 2)
        );

        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert!(udp.verify_checksum(
            &IpAddress::Ipv6(ip.src_addr()),
            &IpAddress::Ipv6(ip.dst_addr())
        ));
        assert_eq!(udp.src_port(), 53);
        assert_eq!(udp.dst_port(), 54321);
        assert_eq!(udp.payload(), payload);
    }
}

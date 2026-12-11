use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::os::raw::c_void;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::Waker;
use std::time::{Duration, Instant as StdInstant};

use bytes::Bytes;
use smoltcp::iface::{Config as SmolConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{Socket as SmolTcpSocket, State as TcpState};
use smoltcp::time::Instant;
use smoltcp::wire::{IpCidr, Ipv4Address, Ipv6Address};
use tokio::sync::{Notify, mpsc};
use tracing::info;

use crate::udp::{UdpDatagram, UdpSessionKey};

const TUN_ADDR: Ipv4Address = Ipv4Address::new(198, 18, 0, 1);
const TUN_PREFIX_LEN: u8 = 24;
const TUN_ADDR_V6: Ipv6Address = Ipv6Address::new(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0, 1);
const TUN_PREFIX_LEN_V6: u8 = 64;
const TUN_MTU: usize = 1500;
const MAX_INBOUND_PACKETS: usize = 1024;
const TCP_CLOSE_LINGER: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpFlowKey {
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

struct ClosingTcpSocket {
    flow: TcpFlowKey,
    deadline: StdInstant,
}

pub fn lock_engine(engine: &Mutex<StunnelEngine>) -> MutexGuard<'_, StunnelEngine> {
    engine
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A simple buffer-backed device for smoltcp
pub struct TunDevice {
    pub inbound_packets: VecDeque<Bytes>,
    pub outbound_callback: Option<extern "C" fn(*mut c_void, *const u8, usize)>,
    pub outbound_context: usize,
}

impl TunDevice {
    fn new() -> Self {
        Self {
            inbound_packets: VecDeque::new(),
            outbound_callback: None,
            outbound_context: 0,
        }
    }
}

impl Device for TunDevice {
    type RxToken<'a>
        = RxToken
    where
        Self: 'a;
    type TxToken<'a>
        = TxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.inbound_packets
            .pop_front()
            .map(|packet| (RxToken { packet }, TxToken { device: self }))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(TxToken { device: self })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = TUN_MTU;
        let mut checksum = ChecksumCapabilities::ignored();
        checksum.ipv4 = Checksum::Tx;
        checksum.tcp = Checksum::Tx;
        checksum.udp = Checksum::Tx;
        checksum.icmpv4 = Checksum::Tx;
        checksum.icmpv6 = Checksum::Tx;
        caps.checksum = checksum;
        caps
    }
}

pub struct RxToken {
    packet: Bytes,
}

impl smoltcp::phy::RxToken for RxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.packet)
    }
}

pub struct TxToken<'a> {
    device: &'a mut TunDevice,
}

impl<'a> smoltcp::phy::TxToken for TxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0u8; len];
        let result = f(&mut buffer);
        if let Some(callback) = self.device.outbound_callback {
            callback(
                self.device.outbound_context as *mut c_void,
                buffer.as_ptr(),
                buffer.len(),
            );
        }
        result
    }
}

/// The core engine managing the TCP/IP stack.
pub struct StunnelEngine {
    pub device: TunDevice,
    pub interface: Interface,
    pub sockets: SocketSet<'static>,
    pub wakers: HashMap<SocketHandle, Waker>,
    pub tcp_flows: HashMap<TcpFlowKey, SocketHandle>,
    closing_tcp_sockets: HashMap<SocketHandle, ClosingTcpSocket>,
    pub udp_sessions: HashMap<UdpSessionKey, mpsc::Sender<UdpDatagram>>,
    poll_notify: Arc<Notify>,
}

impl Default for StunnelEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl StunnelEngine {
    pub fn new() -> Self {
        let mut device = TunDevice::new();
        let config = SmolConfig::new(smoltcp::wire::HardwareAddress::Ip);
        let mut interface = Interface::new(config, &mut device, Instant::now());
        interface.set_any_ip(true);

        interface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(TUN_ADDR.into(), TUN_PREFIX_LEN))
                .unwrap();
            addrs
                .push(IpCidr::new(TUN_ADDR_V6.into(), TUN_PREFIX_LEN_V6))
                .unwrap();
        });

        interface
            .routes_mut()
            .add_default_ipv4_route(TUN_ADDR)
            .unwrap();
        interface
            .routes_mut()
            .add_default_ipv6_route(TUN_ADDR_V6)
            .unwrap();

        Self {
            device,
            interface,
            sockets: SocketSet::new(vec![]),
            wakers: HashMap::new(),
            tcp_flows: HashMap::new(),
            closing_tcp_sockets: HashMap::new(),
            udp_sessions: HashMap::new(),
            poll_notify: Arc::new(Notify::new()),
        }
    }

    pub fn poll(&mut self) {
        let timestamp = Instant::now();
        self.interface
            .poll(timestamp, &mut self.device, &mut self.sockets);
        self.reap_closing_tcp_sockets();

        for waker in self.wakers.values() {
            waker.wake_by_ref();
        }
        self.wakers.clear();
    }

    pub fn poll_delay(&mut self) -> Option<Duration> {
        let iface_delay = self
            .interface
            .poll_delay(Instant::now(), &self.sockets)
            .map(|delay| Duration::from_micros(delay.total_micros()));

        let now = StdInstant::now();
        let linger_delay = self
            .closing_tcp_sockets
            .values()
            .map(|closing| closing.deadline.saturating_duration_since(now))
            .min();

        match (iface_delay, linger_delay) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    pub fn poll_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.poll_notify)
    }

    pub fn notify_poll(&self) {
        self.poll_notify.notify_one();
    }

    pub fn emit_raw_packet(&self, packet: &[u8]) {
        if let Some(callback) = self.device.outbound_callback {
            callback(
                self.device.outbound_context as *mut c_void,
                packet.as_ptr(),
                packet.len(),
            );
        }
    }

    pub fn register_waker(&mut self, handle: SocketHandle, waker: Waker) {
        self.wakers.insert(handle, waker);
    }

    pub fn can_push_inbound_packet(&self) -> bool {
        self.device.inbound_packets.len() < MAX_INBOUND_PACKETS
    }

    pub fn push_inbound_packet(&mut self, packet: Bytes) -> bool {
        if !self.can_push_inbound_packet() {
            return false;
        }

        self.device.inbound_packets.push_back(packet);
        true
    }

    pub fn has_active_tcp_flow(&mut self, flow: &TcpFlowKey) -> bool {
        let Some(&handle) = self.tcp_flows.get(flow) else {
            return false;
        };

        let state = self.sockets.get::<SmolTcpSocket>(handle).state();
        if matches!(state, TcpState::Closed | TcpState::TimeWait) {
            self.remove_tcp_socket(handle, *flow);
            return false;
        }

        true
    }

    pub fn register_tcp_flow(&mut self, flow: TcpFlowKey, handle: SocketHandle) {
        self.tcp_flows.insert(flow, handle);
    }

    pub fn close_tcp_socket(&mut self, handle: SocketHandle, flow: TcpFlowKey) {
        let state = {
            let socket = self.sockets.get_mut::<SmolTcpSocket>(handle);
            let state = socket.state();
            if !matches!(state, TcpState::Listen | TcpState::Closed) {
                socket.close();
            }
            state
        };

        if matches!(state, TcpState::Listen | TcpState::Closed) {
            self.remove_tcp_socket(handle, flow);
            return;
        }

        self.closing_tcp_sockets.insert(
            handle,
            ClosingTcpSocket {
                flow,
                deadline: StdInstant::now() + TCP_CLOSE_LINGER,
            },
        );
        self.notify_poll();
    }

    fn reap_closing_tcp_sockets(&mut self) {
        let now = StdInstant::now();
        let mut to_remove = Vec::new();

        for (&handle, closing) in &self.closing_tcp_sockets {
            let socket = self.sockets.get::<SmolTcpSocket>(handle);
            let finished = socket.state() == TcpState::Closed
                || (socket.state() == TcpState::TimeWait && socket.send_queue() == 0);
            if finished || now >= closing.deadline {
                to_remove.push((handle, closing.flow));
            }
        }

        for (handle, flow) in to_remove {
            self.remove_tcp_socket(handle, flow);
        }
    }

    fn remove_tcp_socket(&mut self, handle: SocketHandle, flow: TcpFlowKey) {
        self.closing_tcp_sockets.remove(&handle);
        self.wakers.remove(&handle);
        self.sockets.remove(handle);
        if self.tcp_flows.get(&flow) == Some(&handle) {
            self.tcp_flows.remove(&flow);
        }
        info!("TCP socket {:?} removed for flow {:?}", handle, flow);
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::os::raw::c_void;
    use std::sync::Mutex;

    use bytes::Bytes;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::socket::tcp::{Socket as SmolTcpSocket, SocketBuffer as TcpSocketBuffer};
    use smoltcp::wire::{
        IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr,
        TcpSeqNumber,
    };

    use super::{MAX_INBOUND_PACKETS, StunnelEngine, TcpFlowKey};

    extern "C" fn capture_packet(context: *mut c_void, packet: *const u8, len: usize) {
        let captured = unsafe { &*(context as *const Mutex<Vec<Vec<u8>>>) };
        let data = unsafe { std::slice::from_raw_parts(packet, len) };
        captured.lock().unwrap().push(data.to_vec());
    }

    fn build_tcp_syn(
        src_ip: Ipv4Address,
        src_port: u16,
        dst_ip: Ipv4Address,
        dst_port: u16,
    ) -> Bytes {
        let tcp_repr = TcpRepr {
            src_port,
            dst_port,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(100),
            ack_number: None,
            window_len: 65535,
            window_scale: None,
            max_seg_size: Some(1460),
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
        Bytes::from(buffer)
    }

    #[test]
    fn inbound_queue_has_a_hard_cap() {
        let mut engine = StunnelEngine::new();

        for _ in 0..MAX_INBOUND_PACKETS {
            assert!(engine.push_inbound_packet(Bytes::from_static(&[1, 2, 3, 4])));
        }

        assert!(!engine.can_push_inbound_packet());
        assert!(!engine.push_inbound_packet(Bytes::from_static(&[9, 9, 9, 9])));
        assert_eq!(engine.device.inbound_packets.len(), MAX_INBOUND_PACKETS);
    }

    #[test]
    fn any_ip_and_tx_checksums_emit_valid_syn_ack_for_external_destination() {
        let mut engine = StunnelEngine::new();
        let captured = Mutex::new(Vec::<Vec<u8>>::new());
        engine.device.outbound_callback = Some(capture_packet);
        engine.device.outbound_context = (&captured as *const Mutex<Vec<Vec<u8>>>) as usize;

        let client_ip = Ipv4Address::new(198, 18, 0, 2);
        let remote_ip = Ipv4Address::new(8, 8, 8, 8);
        let mut socket = SmolTcpSocket::new(
            TcpSocketBuffer::new(vec![0; 4096]),
            TcpSocketBuffer::new(vec![0; 4096]),
        );
        socket.listen((remote_ip, 443)).unwrap();
        engine.sockets.add(socket);

        assert!(engine.push_inbound_packet(build_tcp_syn(client_ip, 50000, remote_ip, 443)));
        engine.poll();

        let packets = captured.lock().unwrap();
        assert_eq!(packets.len(), 1);

        let ip = Ipv4Packet::new_checked(&packets[0]).unwrap();
        assert!(ip.verify_checksum());
        assert_eq!(ip.src_addr(), remote_ip);
        assert_eq!(ip.dst_addr(), client_ip);

        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.verify_checksum(
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr())
        ));
        assert!(tcp.syn() && tcp.ack());
        assert_eq!(tcp.src_port(), 443);
        assert_eq!(tcp.dst_port(), 50000);
    }

    #[test]
    fn close_tcp_socket_removes_unaccepted_listen_socket_immediately() {
        let mut engine = StunnelEngine::new();
        let remote_ip = Ipv4Address::new(8, 8, 8, 8);
        let flow = TcpFlowKey {
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), 50000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443),
        };
        let mut socket = SmolTcpSocket::new(
            TcpSocketBuffer::new(vec![0; 4096]),
            TcpSocketBuffer::new(vec![0; 4096]),
        );
        socket.listen((remote_ip, 443)).unwrap();
        let handle = engine.sockets.add(socket);
        engine.register_tcp_flow(flow, handle);

        assert!(engine.has_active_tcp_flow(&flow));
        engine.close_tcp_socket(handle, flow);

        assert!(!engine.has_active_tcp_flow(&flow));
        assert!(engine.tcp_flows.is_empty());
        assert_eq!(engine.sockets.iter().count(), 0);
    }

    #[test]
    fn any_ip_and_tx_checksums_emit_valid_ipv6_syn_ack_for_external_destination() {
        use smoltcp::wire::{Ipv6Address, Ipv6Packet, Ipv6Repr};

        let mut engine = StunnelEngine::new();
        let captured = Mutex::new(Vec::<Vec<u8>>::new());
        engine.device.outbound_callback = Some(capture_packet);
        engine.device.outbound_context = (&captured as *const Mutex<Vec<Vec<u8>>>) as usize;

        let client_ip = Ipv6Address::new(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0, 2);
        let remote_ip = Ipv6Address::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
        let mut socket = SmolTcpSocket::new(
            TcpSocketBuffer::new(vec![0; 4096]),
            TcpSocketBuffer::new(vec![0; 4096]),
        );
        socket.listen((remote_ip, 443)).unwrap();
        engine.sockets.add(socket);

        let tcp_repr = TcpRepr {
            src_port: 54000,
            dst_port: 443,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(200),
            ack_number: None,
            window_len: 65535,
            window_scale: None,
            max_seg_size: Some(1440),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ipv6_repr = Ipv6Repr {
            src_addr: client_ip,
            dst_addr: remote_ip,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let checksum_caps = ChecksumCapabilities::default();
        let mut buffer = vec![0u8; ipv6_repr.buffer_len() + tcp_repr.buffer_len()];
        let mut ip_packet = Ipv6Packet::new_unchecked(&mut buffer);
        ipv6_repr.emit(&mut ip_packet);
        let mut tcp_packet = TcpPacket::new_unchecked(ip_packet.payload_mut());
        tcp_repr.emit(
            &mut tcp_packet,
            &IpAddress::Ipv6(client_ip),
            &IpAddress::Ipv6(remote_ip),
            &checksum_caps,
        );

        assert!(engine.push_inbound_packet(Bytes::from(buffer)));
        engine.poll();

        let packets = captured.lock().unwrap();
        assert_eq!(packets.len(), 1);

        let ip = Ipv6Packet::new_checked(&packets[0]).unwrap();
        assert_eq!(ip.src_addr(), remote_ip);
        assert_eq!(ip.dst_addr(), client_ip);

        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.verify_checksum(
            &IpAddress::Ipv6(ip.src_addr()),
            &IpAddress::Ipv6(ip.dst_addr())
        ));
        assert!(tcp.syn() && tcp.ack());
        assert_eq!(tcp.src_port(), 443);
        assert_eq!(tcp.dst_port(), 54000);
    }
}

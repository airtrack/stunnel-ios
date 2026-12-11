use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp::{Socket as TcpSocket, State as TcpState};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::config::{AppConfig, TunnelMode};
use crate::connection::ConnectionManager;
use crate::engine::{StunnelEngine, TcpFlowKey, lock_engine};

pub struct TcpStream {
    handle: SocketHandle,
    flow: TcpFlowKey,
    engine: Arc<Mutex<StunnelEngine>>,
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let mut engine = lock_engine(&self.engine);
        engine.close_tcp_socket(self.handle, self.flow);
    }
}

impl TcpStream {
    pub fn new(handle: SocketHandle, flow: TcpFlowKey, engine: Arc<Mutex<StunnelEngine>>) -> Self {
        Self {
            handle,
            flow,
            engine,
        }
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let mut engine = lock_engine(&self.engine);
        let socket = engine.sockets.get_mut::<TcpSocket>(self.handle);

        if socket.can_recv() {
            let result = socket.recv(|data| {
                let n = std::cmp::min(data.len(), buf.remaining());
                buf.put_slice(&data[..n]);
                (n, n)
            });

            match result {
                Ok(n) => {
                    if n > 0 {
                        engine.notify_poll();
                    }
                    Poll::Ready(Ok(()))
                }
                Err(error) => Poll::Ready(Err(io::Error::other(error))),
            }
        } else {
            match socket.state() {
                TcpState::Closed
                | TcpState::CloseWait
                | TcpState::Closing
                | TcpState::LastAck
                | TcpState::TimeWait => Poll::Ready(Ok(())), // EOF
                _ => {
                    engine.register_waker(self.handle, cx.waker().clone());
                    Poll::Pending
                }
            }
        }
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let mut engine = lock_engine(&self.engine);
        let socket = engine.sockets.get_mut::<TcpSocket>(self.handle);

        if socket.can_send() {
            match socket.send_slice(buf) {
                Ok(n) => {
                    if n > 0 {
                        engine.notify_poll();
                    }
                    Poll::Ready(Ok(n))
                }
                Err(error) => Poll::Ready(Err(io::Error::other(error))),
            }
        } else {
            match socket.state() {
                TcpState::Closed
                | TcpState::FinWait1
                | TcpState::FinWait2
                | TcpState::Closing
                | TcpState::LastAck
                | TcpState::TimeWait => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "connection closed",
                ))),
                _ => {
                    engine.register_waker(self.handle, cx.waker().clone());
                    Poll::Pending
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let engine = lock_engine(&self.engine);
        engine.notify_poll();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut engine = lock_engine(&self.engine);
        let socket = engine.sockets.get_mut::<TcpSocket>(self.handle);
        socket.close();
        engine.notify_poll();
        Poll::Ready(Ok(()))
    }
}

pub async fn handle_tcp_direct_session(stream: &mut TcpStream, target: &str) -> io::Result<()> {
    let mut outbound = tokio::net::TcpStream::connect(target).await?;
    tokio::io::copy_bidirectional(stream, &mut outbound).await?;
    Ok(())
}

pub async fn handle_tcp_proxy_session(
    stream: &mut TcpStream,
    config: &AppConfig,
    target: &str,
    conn_manager: &ConnectionManager,
) -> io::Result<()> {
    match config.tunnel_mode()? {
        TunnelMode::S2nQuic => {
            let handle = conn_manager.get_s2n_handle(config).await?;
            let mut tunnel = stunnel::tunnel::client::connect_tcp_tunnel(handle, target)
                .await?
                .1;
            tokio::io::copy_bidirectional(stream, &mut tunnel).await?;
        }
        TunnelMode::TlsTcp => {
            let connector = conn_manager.get_tlstcp_connector(config).await?;
            let mut tunnel = stunnel::tunnel::client::connect_tcp_tunnel(connector, target)
                .await?
                .1;
            tokio::io::copy_bidirectional(stream, &mut tunnel).await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    use bytes::Bytes;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::socket::tcp::{
        Socket as SmolTcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState,
    };
    use smoltcp::wire::{
        IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr,
        TcpSeqNumber,
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use crate::engine::{StunnelEngine, TcpFlowKey};

    use super::TcpStream;

    fn build_tcp_packet(
        src_ip: Ipv4Address,
        src_port: u16,
        dst_ip: Ipv4Address,
        dst_port: u16,
        control: TcpControl,
        seq: i32,
        ack: Option<i32>,
    ) -> Bytes {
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
        Bytes::from(buffer)
    }

    #[test]
    fn poll_write_waits_instead_of_broken_pipe_when_close_wait_buffer_is_full() {
        use std::os::raw::c_void;

        extern "C" fn capture(context: *mut c_void, packet: *const u8, len: usize) {
            let captured = unsafe { &*(context as *const Mutex<Vec<Vec<u8>>>) };
            let data = unsafe { std::slice::from_raw_parts(packet, len) };
            captured.lock().unwrap().push(data.to_vec());
        }

        let engine = Arc::new(Mutex::new(StunnelEngine::new()));
        let captured = Mutex::new(Vec::<Vec<u8>>::new());
        let client_ip = Ipv4Address::new(198, 18, 0, 2);
        let server_ip = Ipv4Address::new(8, 8, 8, 8);
        let flow = TcpFlowKey {
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), 52000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 80),
        };

        let handle = {
            let mut guard = engine.lock().unwrap();
            guard.device.outbound_callback = Some(capture);
            guard.device.outbound_context = (&captured as *const Mutex<Vec<Vec<u8>>>) as usize;

            let mut socket = SmolTcpSocket::new(
                TcpSocketBuffer::new(vec![0; 64]),
                TcpSocketBuffer::new(vec![0; 8]),
            );
            socket.listen((server_ip, 80)).unwrap();
            let handle = guard.sockets.add(socket);
            guard.register_tcp_flow(flow, handle);

            // Handshake: SYN -> SYN-ACK -> ACK+FIN (entering CloseWait).
            guard.push_inbound_packet(build_tcp_packet(
                client_ip,
                52000,
                server_ip,
                80,
                TcpControl::Syn,
                100,
                None,
            ));
            guard.poll();

            let syn_ack_seq = {
                let packets = captured.lock().unwrap();
                let ip = Ipv4Packet::new_checked(&packets[0]).unwrap();
                let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                tcp.seq_number().0
            };

            guard.push_inbound_packet(build_tcp_packet(
                client_ip,
                52000,
                server_ip,
                80,
                TcpControl::Fin,
                101,
                Some(syn_ack_seq.wrapping_add(1)),
            ));
            guard.poll();

            let state = guard.sockets.get::<SmolTcpSocket>(handle).state();
            assert_eq!(state, TcpState::CloseWait);

            // Fill the small TX buffer completely.
            let written = guard
                .sockets
                .get_mut::<SmolTcpSocket>(handle)
                .send_slice(&[b'a'; 8])
                .unwrap();
            assert_eq!(written, 8);
            guard.device.outbound_callback = None;
            guard.device.outbound_context = 0;
            handle
        };

        let mut stream = TcpStream::new(handle, flow, Arc::clone(&engine));
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // In CloseWait, peer closed its write half: poll_read returns EOF (Ok),
        // while poll_write with a full TX buffer must return Pending (not BrokenPipe).
        let mut read_storage = [0u8; 16];
        let mut read_buf = ReadBuf::new(&mut read_storage);
        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut cx, &mut read_buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(read_buf.filled().len(), 0);

        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"more"),
            Poll::Pending
        ));
    }
}

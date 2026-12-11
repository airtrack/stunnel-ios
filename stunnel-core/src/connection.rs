use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::sync::{Mutex as TokioMutex, OnceCell};
use tracing::info;

use crate::config::AppConfig;

const QUIC_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

pub trait ConnectionState {
    fn in_good_condition(&mut self) -> io::Result<()>;
}

impl ConnectionState for s2n_quic::connection::Handle {
    fn in_good_condition(&mut self) -> io::Result<()> {
        self.keep_alive(true)
            .map_err(|error| io::Error::new(io::ErrorKind::ConnectionReset, error))
    }
}

struct S2nConnection {
    _client: s2n_quic::Client,
    handle: s2n_quic::connection::Handle,
}

/// Manages the lifecycle of outbound connections.
pub struct ConnectionManager {
    s2n_connection: TokioMutex<Option<S2nConnection>>,
    tlstcp_connector: OnceCell<stunnel::tlstcp::client::Connector>,
}

impl Default for ConnectionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionManager {
    pub fn new() -> Self {
        Self {
            s2n_connection: TokioMutex::new(None),
            tlstcp_connector: OnceCell::new(),
        }
    }

    pub async fn get_s2n_handle(
        &self,
        config: &AppConfig,
    ) -> io::Result<s2n_quic::connection::Handle> {
        let mut lock = self.s2n_connection.lock().await;

        if let Some(existing) = lock.as_mut() {
            if existing.handle.in_good_condition().is_ok() {
                return Ok(existing.handle.clone());
            }
            info!("QUIC connection broken, rebuilding client and reconnecting...");
            *lock = None;
        }

        let quic_config = stunnel::quic::Config {
            addr: "0.0.0.0:0".to_string(),
            cert: config.cert.clone(),
            priv_key: config.priv_key.clone(),
            loss_threshold: 10,
        };
        let client = stunnel::quic::s2n_quic::client::new(&quic_config)?;

        let addr: SocketAddr = config.server_addr.parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Invalid addr: {:?}", e),
            )
        })?;
        let connect =
            s2n_quic::client::Connect::new(addr).with_server_name(config.server_name.as_str());

        let mut conn = tokio::time::timeout(QUIC_CONNECT_TIMEOUT, client.connect(connect))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "QUIC connect timed out"))?
            .map_err(|error| io::Error::other(format!("QUIC connect error: {:?}", error)))?;
        conn.keep_alive(true)
            .map_err(|error| io::Error::other(format!("QUIC keep-alive error: {:?}", error)))?;

        let handle = conn.handle();
        *lock = Some(S2nConnection {
            _client: client,
            handle: handle.clone(),
        });
        Ok(handle)
    }

    pub async fn get_tlstcp_connector(
        &self,
        config: &AppConfig,
    ) -> io::Result<stunnel::tlstcp::client::Connector> {
        self.tlstcp_connector
            .get_or_try_init(|| async {
                let tls_config = stunnel::tlstcp::client::Config {
                    server_addr: config.server_addr.clone(),
                    server_name: config.server_name.clone(),
                    cert: config.cert.clone(),
                    priv_key: config.priv_key.clone(),
                };
                Ok(stunnel::tlstcp::client::new(&tls_config))
            })
            .await
            .cloned()
    }
}

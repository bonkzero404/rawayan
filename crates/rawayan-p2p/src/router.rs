//! One handler per ALPN on one endpoint (SPEC §12.3).

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use tokio::task::{JoinHandle, JoinSet};

use crate::endpoint::{Connection, Endpoint};

/// ALPNs one router serves at most.
pub const MAX_ALPNS: usize = 32;
/// The application error code a connection closes with when its handler fails.
pub const HANDLER_ERROR: u64 = 1;

type Handler = Arc<dyn Fn(Connection) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Why [`RouterBuilder::spawn`] failed.
#[derive(Debug)]
pub enum RouterError {
    /// No ALPN registered, more than 32, one empty or above 255 bytes, or one registered twice.
    Alpn,
    /// A router already runs on this endpoint.
    Spawned,
    /// The server config could not be built.
    Tls(rawayan::rustls::Error),
}

impl fmt::Display for RouterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Alpn => f.write_str("1 to 32 distinct ALPNs of 1 to 255 bytes are needed"),
            Self::Spawned => f.write_str("a router already runs on this endpoint"),
            Self::Tls(e) => write!(f, "TLS setup failed: {e}"),
        }
    }
}

impl std::error::Error for RouterError {}

/// Collects the handlers before [`RouterBuilder::spawn`].
pub struct RouterBuilder {
    ep: Endpoint,
    alpns: Vec<Vec<u8>>,
    handlers: HashMap<Vec<u8>, Handler>,
    invalid: bool,
}

impl fmt::Debug for RouterBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouterBuilder")
            .field("alpns", &self.alpns)
            .finish_non_exhaustive()
    }
}

impl RouterBuilder {
    /// Runs `handler` in its own task for every connection that settles on
    /// `alpn`. An `Err` closes that connection with code 1. Mistakes in the
    /// ALPN list are reported by [`RouterBuilder::spawn`].
    pub fn accept<F, Fut, E>(mut self, alpn: &[u8], handler: F) -> Self
    where
        F: Fn(Connection) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), E>> + Send + 'static,
    {
        if alpn.is_empty()
            || alpn.len() > 255
            || self.alpns.len() >= MAX_ALPNS
            || self.handlers.contains_key(alpn)
        {
            self.invalid = true;
            return self;
        }
        let handler: Handler = Arc::new(move |conn| {
            let done = handler(conn);
            Box::pin(async move { done.await.is_ok() })
        });
        self.alpns.push(alpn.to_vec());
        self.handlers.insert(alpn.to_vec(), handler);
        self
    }

    /// Installs a server config offering exactly the registered ALPNs and
    /// starts accepting. Call it once per endpoint.
    pub fn spawn(self) -> Result<Router, RouterError> {
        if self.invalid || self.alpns.is_empty() {
            return Err(RouterError::Alpn);
        }
        let config = self
            .ep
            .server_config(self.alpns)
            .map_err(RouterError::Tls)?;
        if self.ep.inner.routed.swap(true, Ordering::AcqRel) {
            return Err(RouterError::Spawned);
        }
        self.ep.inner.ep.set_server_config(config);
        let task = self
            .ep
            .inner
            .runtime
            .spawn(run(self.ep.clone(), Arc::new(self.handlers)));
        Ok(Router { ep: self.ep, task })
    }
}

/// The accept loop of one endpoint. Dropping it closes the endpoint like
/// [`Router::shutdown`] without waiting for the handlers; the loop holds an
/// [`Endpoint`] clone, so nothing else would end it.
#[derive(Debug)]
pub struct Router {
    ep: Endpoint,
    task: JoinHandle<()>,
}

impl Router {
    /// Starts registering handlers for `endpoint`.
    pub fn builder(endpoint: Endpoint) -> RouterBuilder {
        RouterBuilder {
            ep: endpoint,
            alpns: Vec::new(),
            handlers: HashMap::new(),
            invalid: false,
        }
    }

    /// Closes the endpoint and every connection with code 0, then waits for
    /// the handler tasks to return.
    pub async fn shutdown(mut self) {
        self.ep.inner.ep.close(0, b"");
        let _ = (&mut self.task).await;
    }
}

impl Drop for Router {
    fn drop(&mut self) {
        self.ep.inner.ep.close(0, b"");
    }
}

async fn run(ep: Endpoint, handlers: Arc<HashMap<Vec<u8>, Handler>>) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            connecting = ep.inner.ep.accept() => {
                let Some(connecting) = connecting else { break };
                tasks.spawn(serve(ep.clone(), connecting, Arc::clone(&handlers)));
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    while tasks.join_next().await.is_some() {}
}

/// One accepted connection: its handshake, then its handler.
async fn serve(
    ep: Endpoint,
    connecting: rawayan::Connecting,
    handlers: Arc<HashMap<Vec<u8>, Handler>>,
) {
    let relay = connecting.remote_address().and_then(|a| ep.hold(a));
    let Ok(conn) = connecting.await else { return };
    let Some(conn) = Connection::new(conn, relay) else {
        return;
    };
    // rustls refuses a client offering none of our ALPNs, so this always finds one.
    let Some(handler) = conn.alpn_protocol().and_then(|a| handlers.get(&a).cloned()) else {
        return;
    };
    let conn = ep.punch(conn, false);
    if !handler(conn.clone()).await {
        conn.close(HANDLER_ERROR, b"");
    }
}

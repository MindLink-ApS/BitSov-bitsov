//! Local Bitcoin Core RPC fault boundary for an owned-tip node: plain TCP
//! relay to the regtest Core, or every connection cut and refused. It relays
//! real Core bytes only; it never answers for Core.
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub struct RpcFaultProxy {
    pub addr: SocketAddr,
    refusing: Arc<AtomicBool>,
    refused: Arc<AtomicU64>,
    relays: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    task: tokio::task::JoinHandle<()>,
}

impl RpcFaultProxy {
    pub async fn start(upstream: SocketAddr) -> Self {
        assert!(upstream.ip().is_loopback(), "isolated regtest Core only");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let refusing = Arc::new(AtomicBool::new(false));
        let refused = Arc::new(AtomicU64::new(0));
        let relays: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>> = Default::default();
        let (gate, count, open) = (refusing.clone(), refused.clone(), relays.clone());
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut inbound, _)) = listener.accept().await else {
                    continue;
                };
                if gate.load(Ordering::SeqCst) {
                    count.fetch_add(1, Ordering::SeqCst);
                    drop(inbound);
                    continue;
                }
                let relay = tokio::spawn(async move {
                    if let Ok(mut outbound) = tokio::net::TcpStream::connect(upstream).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
                let mut open = open.lock().unwrap();
                open.retain(|relay| !relay.is_finished());
                open.push(relay);
            }
        });
        Self {
            addr,
            refusing,
            refused,
            relays,
            task,
        }
    }

    /// Refuse new connections and cut every open one, so a pooled keep-alive
    /// connection cannot keep reading the tip after the source went away.
    pub fn set_unreadable(&self, unreadable: bool) {
        self.refusing.store(unreadable, Ordering::SeqCst);
        if unreadable {
            for relay in self.relays.lock().unwrap().drain(..) {
                relay.abort();
            }
        }
    }

    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::SeqCst)
    }
}

impl Drop for RpcFaultProxy {
    fn drop(&mut self) {
        self.task.abort();
        for relay in self.relays.lock().unwrap().drain(..) {
            relay.abort();
        }
    }
}

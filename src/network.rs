// primus-net-opt/src/network.rs — P2P Network Protocol
//
// Refactored to fix data loss in TCP framing and Send bounds.

use anyhow::{anyhow, Result};
use futures::{SinkExt, StreamExt, future::BoxFuture};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

use crate::peer::PrimusNR;
use crate::dht::PrimusDHT;
use crate::gossip::GossipService;

const MAX_FRAME_BYTES: u32 = 16 * 1024 * 1024; // 16 MiB

/// Abstraction over whatever sits above the network layer.
///
/// Blockchain-era `CoreHandle` had chain-height sync, mempool ingestion, and
/// Merkle proofs baked in. For the messenger, the only thing the network
/// layer needs from the application is a place to hand off decrypted
/// application payloads (`Envelope`) — direct messages, delivery receipts,
/// presence updates, etc. `messenger-core` implements this trait and decides
/// what an envelope actually contains.
#[async_trait::async_trait]
pub trait CoreHandle: Send + Sync + 'static {
    /// Ingest a raw application-layer envelope received from a peer
    /// (either directly or via gossip relay).
    async fn on_envelope(&self, envelope_bytes: Vec<u8>) -> Result<()>;

    /// Local metadata advertised during handshake. Kept as an opaque string
    /// (e.g. a semver-ish version tag) — no chain height / energy accounting.
    async fn local_meta(&self) -> String {
        "0.1.0".to_string()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum PrimusMessage {
    Ping,
    Pong,
    Handshake {
        version: String,
        node_id: String,
        listener_port: u16,
    },
    GetPeers,
    PeersResponse(Vec<String>),
    /// Generic application payload with TTL-decayed gossip relay.
    /// This is the single hook `messenger-core` plugs into — everything
    /// application-specific (message content, delivery receipts, presence)
    /// travels as an opaque envelope here. The network layer never inspects
    /// the bytes; they are ML-DSA/Noise-protected before they ever reach it.
    Envelope(Vec<u8>, u8), // data, ttl
    NodeError { reason: String },
}

pub struct PrimusNetwork<H: CoreHandle> {
    pub port: u16,
    pub core: Arc<H>,
    pub dht: Arc<PrimusDHT>,
    pub gossip: Option<Arc<GossipService<H>>>,
    pub quic_sessions: Arc<dashmap::DashMap<std::net::SocketAddr, Arc<crate::server::PeerSession>>>,
    /// Shared frame drop counter.
    /// Same Arc as PrimusServer.frame_drops and IpcServer counter.
    /// Injected via new() — do NOT create a new Arc here.
    pub frame_drops: Arc<AtomicU64>,
    #[allow(clippy::type_complexity)]
    pub tcp_cache: Arc<dashmap::DashMap<String, Arc<Mutex<Framed<TcpStream, LengthDelimitedCodec>>>>>,
}

impl<H: CoreHandle> Clone for PrimusNetwork<H> {
    fn clone(&self) -> Self {
        Self {
            port: self.port,
            core: self.core.clone(),
            dht: self.dht.clone(),
            gossip: self.gossip.clone(),
            quic_sessions: self.quic_sessions.clone(),
            frame_drops: self.frame_drops.clone(),
            tcp_cache: self.tcp_cache.clone(),
        }
    }
}

impl<H: CoreHandle> PrimusNetwork<H> {
    pub fn new(port: u16, core: Arc<H>, dht: Arc<PrimusDHT>, frame_drops: Arc<AtomicU64>) -> Self {
        Self {
            port,
            core,
            dht,
            gossip: None,
            quic_sessions: Arc::new(dashmap::DashMap::new()),
            frame_drops,
            tcp_cache: Arc::new(dashmap::DashMap::new()),
        }
    }

    pub fn set_gossip(&mut self, gossip: Arc<GossipService<H>>) {
        self.gossip = Some(gossip);
    }

    pub async fn start_listener(&self) -> Result<()> {
        let addr = format!("0.0.0.0:{}", self.port);
        let listener = TcpListener::bind(&addr).await?;
        log::info!("Network: TCP listener active on {}", addr);
        loop {
            let (socket, _) = listener.accept().await?;
            let net = self.clone();
            tokio::spawn(async move {
                let framed = Framed::new(socket, LengthDelimitedCodec::builder()
                    .max_frame_length(MAX_FRAME_BYTES as usize)
                    .new_codec());
                if let Err(e) = handle_peer_logic(net, framed).await {
                    log::warn!("Peer session error: {}", e);
                }
            });
        }
    }

    pub async fn connect_to_peer(&self, target_addr: &str) -> Result<()> {
        if target_addr.ends_with(&format!(":{}", self.port)) { return Ok(()); }
        if self.dht.get_peer_list().await.contains(&target_addr.to_string()) { return Ok(()); }
        log::info!("Connecting to peer: {}", target_addr);
        let stream = TcpStream::connect(target_addr).await?;
        self.dht.register_peer_addr(target_addr.to_string()).await;

        let mut framed = Framed::new(stream, LengthDelimitedCodec::builder()
            .max_frame_length(MAX_FRAME_BYTES as usize)
            .new_codec());

        let version = self.core.local_meta().await;
        let handshake = PrimusMessage::Handshake {
            version,
            node_id: format!("Node-{}", self.port),
            listener_port: self.port,
        };
        framed.send(bincode::serialize(&handshake)?.into()).await?;
        framed.send(bincode::serialize(&PrimusMessage::GetPeers)?.into()).await?;

        let net = self.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_peer_logic(net, framed).await {
                log::warn!("Outbound peer session error: {}", e);
            }
        });
        Ok(())
    }

    pub async fn send_to_peer(&self, target_addr: &str, message: PrimusMessage) -> Result<()> {
        let stream_mutex = if let Some(cached) = self.tcp_cache.get(target_addr) {
            cached.value().clone()
        } else {
            let stream = TcpStream::connect(target_addr).await?;
            let framed = Framed::new(stream, LengthDelimitedCodec::builder()
                .max_frame_length(MAX_FRAME_BYTES as usize)
                .new_codec());
            let mutex = Arc::new(Mutex::new(framed));
            self.tcp_cache.insert(target_addr.to_string(), mutex.clone());
            mutex
        };

        let mut framed = stream_mutex.lock().await;
        let bytes = bincode::serialize(&message)?;
        if let Err(e) = framed.send(bytes.into()).await {
            // Evict the broken socket so the next send_to_peer reconnects cleanly.
            // Without this, subsequent writes go into a half-closed socket,
            // leaving a dangling length prefix in the peer's LengthDelimitedCodec
            // buffer → "Frame read error: bytes remaining on stream".
            drop(framed);
            self.tcp_cache.remove(target_addr);
            return Err(anyhow!("TCP send failed: {}", e));
        }
        Ok(())
    }

    pub async fn broadcast_message(&self, msg: PrimusMessage) -> Result<()> {
        // Use get_peer_list() — this merges the Kademlia NR table AND the flat
        // addr_peers bootstrap list (populated by register_peer_addr() on handshake).
        // get_all_records() only returns NR-verified Kademlia peers, which are
        // absent during normal bootstrap; peers from handshake only live in addr_peers.
        // Additionally, PrimusNR.addr() returns the QUIC port (my_port+1), not the
        // TCP listener port — get_peer_list() returns the correct TCP strings directly.
        for addr in self.dht.get_peer_list().await {
            let (msg_c, net_c) = (msg.clone(), self.clone());
            tokio::spawn(async move {
                let _ = net_c.send_to_peer(&addr, msg_c).await;
            });
        }
        Ok(())
    }

    pub async fn run_discovery_loop(&self) {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            interval.tick().await;
            for peer in self.dht.get_peer_list().await {
                let _ = self.send_to_peer(&peer, PrimusMessage::GetPeers).await;
            }
        }
    }
}

// FIX: Use BoxFuture to explicitly satisfy Send bounds for tokio::spawn.
fn handle_peer_logic<H: CoreHandle>(net: PrimusNetwork<H>, mut framed: Framed<TcpStream, LengthDelimitedCodec>) -> BoxFuture<'static, Result<()>> {
    Box::pin(async move {
        let peer_ip = framed.get_ref().peer_addr()?.ip().to_string();
        let semaphore = Arc::new(Semaphore::new(50));

        while let Some(frame) = framed.next().await {
            let bytes = frame.map_err(|e| anyhow!("Frame read error: {}", e))?;
            let message: PrimusMessage = bincode::deserialize(&bytes)?;

            match message {
                PrimusMessage::Ping => {
                    framed.send(bincode::serialize(&PrimusMessage::Pong)?.into()).await?;
                }
                PrimusMessage::GetPeers => {
                    let peers = net.dht.get_peer_list().await;
                    framed.send(bincode::serialize(&PrimusMessage::PeersResponse(peers))?.into()).await?;
                }
                PrimusMessage::PeersResponse(peers) => {
                    for peer in peers {
                        let net_c = net.clone();
                        tokio::spawn(async move { let _ = net_c.connect_to_peer(&peer).await; });
                    }
                }
                PrimusMessage::Handshake { node_id, listener_port, version, .. } => {
                    let stable_addr = format!("{}:{}", peer_ip, listener_port);
                    log::info!("Handshake from {} ({}): version={}", node_id, stable_addr, version);
                    net.dht.register_peer_addr(stable_addr.clone()).await;
                }
                PrimusMessage::Envelope(ref data, _) => {
                    let (net_c, d, m, p) = (net.clone(), data.clone(), message.clone(), peer_ip.clone());
                    let sem = semaphore.clone();
                    tokio::spawn(async move {
                        let _permit = sem.acquire().await;
                        if let Err(e) = net_c.core.on_envelope(d).await {
                            log::warn!("Envelope rejected from {}: {}", p, e);
                        } else if let Some(ref g) = net_c.gossip {
                            g.spread(m, Some(p)).await;
                        }
                    });
                }
                _ => {}
            }
        }
        net.dht.remove_peer_addr(&peer_ip).await;
        net.tcp_cache.remove(&peer_ip);
        log::info!("Connection closed by peer {}", peer_ip);
        Ok(())
    })
}

#[async_trait::async_trait]
impl<H: CoreHandle> crate::dht::NodePinger for PrimusNetwork<H> {
    async fn ping(&self, nr: &PrimusNR) -> bool {
        let addr = nr.addr();
        let sessions = self.quic_sessions.clone();
        let net = self.clone();

        tokio::time::timeout(std::time::Duration::from_secs(5), async move {
            if let Some(session) = sessions.get(&addr) {
                let msg = PrimusMessage::Ping;
                if let Ok(payload) = bincode::serialize(&msg) {
                    return session.send_gossip(&payload).await.is_ok();
                }
            }
            net.send_to_peer(&addr.to_string(), PrimusMessage::Ping).await.is_ok()
        }).await.unwrap_or(false)
    }
}
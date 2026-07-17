# primus-net-opt

**A standalone, post-quantum-secured P2P networking layer for Rust.**

Kademlia DHT routing, a Noise_XX handshake bound to ML-DSA-87 identities, QUIC/WebTransport/TCP transport, TTL-decayed gossip, LAN discovery, and UPnP NAT traversal — with **zero application-layer assumptions**. This crate carries no chat, no ledger, no consensus, no anything above the wire. What travels over it is a single opaque `Envelope(bytes, ttl)`; what that envelope means is entirely up to whoever builds on top.

It was extracted from a larger blockchain-node codebase, with every chain-specific type, message, and code path removed. What's left is the general-purpose overlay network underneath, with no application logic baked in.

> **Status: pre-alpha, unaudited.** The ML-DSA-87 crate integration in `peer.rs` has not been compiled against a live build yet — see [Known gaps](#known-gaps). Do not use this for anything security-critical until that's resolved and the crate has had a real audit.

---

## Table of contents

- [Why this exists](#why-this-exists)
- [Architecture](#architecture)
- [Module reference](#module-reference)
- [Protocol specification](#protocol-specification)
    - [Wire framing](#wire-framing)
    - [Noise_XX + ML-DSA-87 handshake](#noise_xx--ml-dsa-87-handshake)
    - [Node Record (`PrimusNR`)](#node-record-primusnr)
    - [Application messages (`PrimusMessage`)](#application-messages-primusmessage)
    - [Kademlia routing](#kademlia-routing)
    - [Gossip](#gossip)
    - [Discovery](#discovery)
- [Extension point: `CoreHandle`](#extension-point-corehandle)
- [Building](#building)
- [Known gaps](#known-gaps)
- [Non-goals](#non-goals)
- [License](#license)

---

## Why this exists

Most P2P stacks either come bundled with a specific application (a blockchain, a specific chat protocol) or are so generic they punt on identity and transport security entirely. This crate tries to sit in between: a complete, opinionated networking layer — real transport security, real peer identity, real routing — that stops exactly at the point where "what does a message mean" begins.

Two consequences of that design:

1. **No forced upgrade path.** Adding a new application on top never requires touching `dht.rs`, `noise.rs`, or `server.rs`. You implement one trait (`CoreHandle`) and you're wired in.
2. **Post-quantum by default, not by option.** Every peer identity is an ML-DSA-87 keypair. Every transport session is bound to that identity via a signed Noise handshake. There is no classical-crypto-only code path to fall back to.

## Architecture

```
                          ┌─────────────────────────────┐
                          │        Application           │
                          │  (implements CoreHandle)     │
                          └───────────────┬───────────────┘
                                          │ on_envelope(bytes)
                          ┌───────────────▼───────────────┐
                          │           gossip.rs            │  TTL-decayed relay,
                          │       GossipService<H>         │  dedup by SHA3-256(msg)
                          └───────────────┬───────────────┘
                                          │
        ┌─────────────────────────────────┼─────────────────────────────────┐
        │                                 │                                 │
┌───────▼────────┐               ┌────────▼─────────┐              ┌────────▼────────┐
│   network.rs     │               │     server.rs      │              │   discovery.rs    │
│  TCP + bincode    │               │  QUIC + WebTransport │              │  UDP LAN beacon   │
│  PrimusMessage     │               │  MessageIngress<M>   │              │  + listener        │
└───────┬────────┘               └────────┬─────────┘              └────────┬────────┘
        │                                 │                                 │
        └─────────────────┬───────────────┴─────────────────┬───────────────┘
                          │                                 │
                 ┌────────▼─────────┐               ┌────────▼─────────┐
                 │     noise.rs       │               │      dht.rs        │
                 │  Noise_XX_25519_   │               │  Kademlia XOR      │
                 │  ChaChaPoly_SHA256 │               │  RoutingTable      │
                 │  + ML-DSA-87 bind  │               │  (PrimusDHT)       │
                 └────────┬─────────┘               └────────┬─────────┘
                          │                                 │
                          └───────────────┬─────────────────┘
                                          │
                                 ┌────────▼─────────┐
                                 │      peer.rs        │
                                 │  PrimusNR — self-    │
                                 │  signed Node Record  │
                                 └───────────────────┘

                        ┌─────────────────┐
                        │      nat.rs        │  UPnP port mapping, independent
                        │  NatService         │  of the rest — called once at
                        └─────────────────┘  startup by the binary, not the lib
                        ┌─────────────────┐
                        │   transport.rs     │  shared inbound-handshake glue
                        │  handle_inbound()   │  used by both server.rs paths
                        └─────────────────┘
```

## Module reference

| Module | Responsibility |
|---|---|
| `peer.rs` | `PrimusNR` — self-signed Node Record (ML-DSA-87 public key + address + signature). The identity primitive everything else is built on. |
| `noise.rs` | `NoiseStream<S>` — Noise_XX_25519_ChaChaPoly_SHA256 transport, with an identity-binding step (each side signs the other's ephemeral key with ML-DSA-87). Frame codec for both TCP-style and WASM/WebTransport padding. |
| `dht.rs` | Unified Kademlia routing table (`RoutingTable`, 256 buckets, k=20) and `PrimusDHT`, the TCP-bootstrap-aware wrapper around it. |
| `network.rs` | TCP transport: `PrimusNetwork<H>`, `PrimusMessage` wire enum, peer-session dispatch loop. The `CoreHandle` extension trait lives here. |
| `server.rs` | QUIC + WebTransport transport: `PrimusNetworkServer<M, K>`, per-connection `PeerSession` with anti-replay nonce counters, gossip uni-stream ingestion. |
| `gossip.rs` | `GossipService<H>` — TTL-decayed flood relay with SHA3-256 dedup, generic over any single-envelope payload. |
| `discovery.rs` | UDP LAN beacon/listener for same-network peer discovery, `SO_REUSEPORT`-based so multiple local nodes coexist. |
| `nat.rs` | UPnP (`igd-next`) port mapping for TCP+UDP, returns external IP. |
| `transport.rs` | Shared `handle_inbound()` used by both QUIC and WebTransport accept paths in `server.rs`. |
| `lib.rs` | `KademliaEngine` — the QUIC-RPC-based Kademlia `FIND_NODE` iterative lookup, wired to `dht::RoutingTable`. |

## Protocol specification

### Wire framing

Two independent framings coexist, one per transport:

- **TCP (`network.rs`)** — `tokio_util::codec::LengthDelimitedCodec`, 4-byte big-endian length prefix, 16 MiB max frame, payload is `bincode`-serialized `PrimusMessage`.
- **QUIC/WebTransport gossip uni-streams (`server.rs`)** — an 8-byte header: `[type: u8][flags: u8][length: u32 BE][padding: u8 × 2]`, `type = 0x01` for gossip. Payload is Noise-encrypted; after decryption it's `bincode`-serialized `PrimusMessage`.
- **QUIC control bi-streams (Kademlia RPC, `lib.rs`)** — `LengthDelimitedCodec` again, `bincode`-serialized `KademliaMsg`, running inside a `NoiseStream`.
- **Noise handshake messages (`noise.rs`)** — `[u16 BE length]` + optional 6 zero-bytes (WebTransport padding) + payload, capped at 65535 bytes (Noise's own per-message limit).

### Noise_XX + ML-DSA-87 handshake

Standard Noise XX pattern, `Noise_XX_25519_ChaChaPoly_SHA256`, with an added identity-binding step at messages 2 and 3:

```
1. initiator -> responder :  e
2. responder -> initiator :  e, ee, s, es  +  NoiseHandshakePayload{ nr: responder_NR, ephemeral_sig: Sign(responder_sk, initiator_e) }
3. initiator -> responder :  s, se         +  NoiseHandshakePayload{ nr: initiator_NR, ephemeral_sig: Sign(initiator_sk, responder_e) }
```

Each side:
1. Verifies the peer's `PrimusNR.verify()` (self-signature over `addr || public_key`).
2. Verifies `ephemeral_sig` is a valid ML-DSA-87 signature, by the key in `nr.public_key`, over *its own* ephemeral Noise public key.

Step 2 is what stops a MITM from swapping in its own Noise static key mid-handshake — the peer's long-term ML-DSA-87 identity vouches specifically for *this session's* ephemeral key, not just for some address.

After the handshake, `handshake.into_stateless_transport_mode()` is used: nonces are tracked explicitly by the caller (`NoiseStream::read_nonce` / `write_nonce`, or `PeerSession::recv_nonce` / `send_nonce` on the QUIC side) rather than by `snow` internally, to keep nonce management auditable and rekey-ready.

### Node Record (`PrimusNR`)

```rust
pub struct PrimusNR {
    pub public_key: Vec<u8>,   // 2592 bytes — ML-DSA-87 verifying key
    pub addr: SocketAddr,
    pub signature: Vec<u8>,    // 4627 bytes — self-signature over addr || public_key
}
```

- `PrimusNR::new(addr, ml_dsa_sk)` builds and self-signs a record.
- `.verify()` checks the self-signature — proves the address is vouched for by whoever holds the signing key. It does **not** prove liveness or reachability at that address (that's Kademlia's ping-on-evict path, see below).
- `.node_id()` = `SHA3-256(public_key)` — the 256-bit Kademlia key.

### Application messages (`PrimusMessage`)

```rust
pub enum PrimusMessage {
    Ping,
    Pong,
    Handshake { version: String, node_id: String, listener_port: u16 },
    GetPeers,
    PeersResponse(Vec<String>),
    Envelope(Vec<u8>, u8),        // (payload, ttl) — the one application hook
    NodeError { reason: String },
}
```

`Envelope` is the entire application surface. The network layer never inspects its contents — by the time it reaches `CoreHandle::on_envelope()`, it's whatever the application layer put there (already encrypted/signed at whatever layer the application chooses to add, if any).

### Kademlia routing

- 256 buckets (`NBUCKETS`), matching the 256-bit `NodeID` = `SHA3-256(public_key)`.
- `K = 20` peers per bucket, most-recently-seen first.
- Bucket selection: `bucket_index(xor_distance(local_id, peer_id))` = index of the most significant differing bit.
- Eviction: on a full bucket, the tail (oldest) entry is pinged (`NodePinger::ping`); if it doesn't respond, it's replaced by the new candidate. Otherwise the new candidate is dropped.
- `RoutingTable` is shared between `PrimusDHT` (TCP path, address-only bootstrap peers plus verified `PrimusNR` peers) and `KademliaEngine` (QUIC `FIND_NODE` RPC, iterative lookup with α=3 parallelism).

### Gossip

`GossipService::spread(PrimusMessage::Envelope(data, ttl), source_addr)`:

1. Reject if `ttl == 0`.
2. Dedup by `SHA3-256(bincode(message))`, bounded LRU-ish set (evict oldest 10% past 10,000 entries).
3. Hand off to `CoreHandle::on_envelope()` locally (the node always processes its own gossip).
4. Fan out `Envelope(data, ttl - 1)` to every known peer except the sender, over TCP (`send_to_peer`).

### Discovery

UDP broadcast, `PRIMUS_PEER:<tcp_port>` every 10s, to `255.255.255.255` across a fixed common-port range (9000–9010) plus a 16-port window relative to the node's own TCP port. `SO_REUSEPORT` lets multiple local nodes each own their own discovery socket. New peers are handed to a caller-supplied `connect_fn` after a 500ms grace delay (so the remote's TCP listener has time to come up).

## Extension point: `CoreHandle`

This is the entire integration surface:

```rust
#[async_trait::async_trait]
pub trait CoreHandle: Send + Sync + 'static {
    async fn on_envelope(&self, envelope_bytes: Vec<u8>) -> Result<()>;
    async fn local_meta(&self) -> String { "0.1.0".to_string() }
}
```

Implement it on whatever handle your application uses (a message store, a delivery queue, a routing-table probe — anything), pass it to `PrimusNetwork::new()` / `PrimusNetworkServer::new()`, and you're wired into TCP, QUIC, WebTransport, and gossip simultaneously.

## Building

```bash
cargo build
cargo test
cargo bench   # xor_routing, gossip_dedup, discovery_beacon
```

No path dependencies — everything comes from crates.io. See [Known gaps](#known-gaps) before relying on `peer.rs` in a real build.

## Known gaps

- **`peer.rs` ML-DSA API is unverified.** `SigningKey::decode`, `.verifying_key().encode()`, `Signature::decode` are written to match patterns already present in `noise.rs`, but this module hasn't been compiled against a live `ml-dsa = "0.0.4"` build. Expect to adjust method names/signatures on first `cargo build`.
- **No real keygen path yet.** `peer.rs`'s tests stub out ML-DSA keypairs; there's no `PrimusNR::generate()` helper wired to `ml-dsa`'s `Generate` trait yet.
- **No persistence.** Routing table, seen-message dedup set, and discovery's known-peers set are all in-memory only; a restart forgets everything.
- **Self-signed TLS certs only** in `server.rs` — fine for the Noise-authenticated transport (TLS here is transport-only encryption, not identity), but no CA-signed cert path exists yet for production deployment.
- **`gossip_dedup` and `discovery_beacon` benches** referenced in `Cargo.toml` are not included in this extraction and will need their `NewReaction`/`NewCrystal` references (if any) updated to `Envelope`.

## Non-goals

This crate intentionally does **not** provide:

- Any application-layer message schema (chat, presence, delivery receipts — all of that is `CoreHandle`'s job).
- Consensus, ledger state, or anything blockchain-shaped (deliberately removed — see git history if you need the archived version).
- Anonymity or traffic-analysis resistance (Kademlia's XOR routing leaks the peer graph by design).
- Transport obfuscation against deep packet inspection (out of scope for this layer; a planned future phase, not started here).

## License

Apache-2.0.

---

**Topics:** `rust` `p2p` `peer-to-peer` `networking` `kademlia` `dht` `post-quantum-cryptography` `ml-dsa` `noise-protocol` `quic` `webtransport` `gossip-protocol` `nat-traversal` `p2p-messenger` `dilithium` `pqc`
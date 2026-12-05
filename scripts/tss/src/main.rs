//! kanarya-tss — the honeypot key ceremony, with REAL threshold ECDSA (CGGMP21, n-of-n).
//!
//! Goal: create secp256k1 trap wallets that (1) look like ordinary used wallets, i.e. have signed a few transactions
//! so their public keys are on-chain, and (2) whose private key NEVER exists anywhere. Every party holds one additive
//! share; the full key is never assembled, not even during signing. After the exposure transactions are signed,
//! every party drops its share (the share was never written to disk) and posts a signed erasure statement.
//! If at least ONE party really erased, the only way to move the trap's funds is to break secp256k1.
//!
//! Protocol stack: cggmp21 v0.6 (LFDT-Lockness, audited by Kudelski), security level 128, SHA-256,
//! reliable broadcast enforced. Transport: see wire.rs (Ed25519-signed, X25519-encrypted envelopes over an
//! untrusted relay, net.rs).
//!
//! Commands:
//!   identity --out <file>              create a party/coordinator identity (Ed25519 + X25519), prints public keys
//!   relay --listen <host:port>         run the untrusted relay
//!   party --identity <file> --roster <file> --relay <host:port> [--auto-approve]
//!                                      run the whole ceremony as one party
//!   pubkey-address --pub <hex>         helper: Ethereum address of an uncompressed public key

mod net;
mod tx;
mod wire;

use anyhow::{anyhow, bail, Context, Result};
use cggmp21::generic_ec::{Point, Scalar};
use cggmp21::security_level::SecurityLevel128;
use cggmp21::supported_curves::Secp256k1;
use cggmp21::{DataToSign, ExecutionId, KeyShare, PregeneratedPrimes};
use clap::{Parser, Subcommand};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tx::{SigningPolicy, TxFields};
use wire::{Identity, Peer};

type E = Secp256k1;
type L = SecurityLevel128;
type D = Sha256;

#[derive(Parser)]
#[command(name = "kanarya-tss", about = "KANARYA honeypot ceremony with CGGMP21 threshold ECDSA")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Identity {
        #[arg(long)]
        out: String,
    },
    Relay {
        #[arg(long, default_value = "127.0.0.1:7400")]
        listen: String,
    },
    Party {
        #[arg(long)]
        identity: String,
        #[arg(long)]
        roster: String,
        #[arg(long, default_value = "127.0.0.1:7400")]
        relay: String,
        /// Sign requests that pass the roster's signing policy without asking on the terminal.
        #[arg(long)]
        auto_approve: bool,
    },
    PubkeyAddress {
        #[arg(long)]
        r#pub: String,
    },
}

// ------------------------------------------------------------------------------------------------ data types

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Roster {
    pub session: String,
    /// number of trap keys to generate in this ceremony
    pub keys: u32,
    pub parties: Vec<RosterParty>,
    pub coordinator: RosterCoordinator,
    pub policy: SigningPolicy,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct RosterParty {
    pub name: String,
    pub ed25519: String,
    pub x25519: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct RosterCoordinator {
    pub ed25519: String,
}

#[derive(Serialize, Deserialize)]
struct IdentityFile {
    #[serde(rename = "WARNING")]
    warning: String,
    ed25519_secret: String,
    x25519_secret: String,
    ed25519: String,
    x25519: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
struct PubkeyAnnouncement {
    roster_hash: String,
    key: u32,
    public_key: String,
    address: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct SignRequest {
    id: String,
    key: u32,
    tx: TxFields,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct SignRequests {
    requests: Vec<SignRequest>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct SignatureMsg {
    id: String,
    key: u32,
    sighash: String,
    r: String,
    s: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
struct ErasureStatement {
    roster_hash: String,
    party: String,
    addresses: Vec<String>,
    statement: String,
    unix_time: u64,
}

// --------------------------------------------------------------------------------------------------- helpers

fn load_identity(path: &str) -> Result<Identity> {
    let f: IdentityFile = serde_json::from_str(&std::fs::read_to_string(path).with_context(|| format!("read {path}"))?)?;
    let ed: [u8; 32] = hex::decode(&f.ed25519_secret)?.try_into().map_err(|_| anyhow!("bad ed25519 secret"))?;
    let xb: [u8; 32] = hex::decode(&f.x25519_secret)?.try_into().map_err(|_| anyhow!("bad x25519 secret"))?;
    Ok(Identity { signing: ed25519_dalek::SigningKey::from_bytes(&ed), boxing: crypto_box::SecretKey::from(xb) })
}

fn write_identity(path: &str, id: &Identity) -> Result<()> {
    let f = IdentityFile {
        warning: "Ceremony transport identity (NOT a wallet key). Keep private; it authenticates you to the other parties.".into(),
        ed25519_secret: hex::encode(id.signing.to_bytes()),
        x25519_secret: hex::encode(id.boxing.to_bytes()),
        ed25519: id.ed25519_hex(),
        x25519: id.x25519_hex(),
    };
    std::fs::write(path, serde_json::to_string_pretty(&f)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

pub fn roster_hash(r: &Roster) -> String {
    hex::encode(Sha256::digest(serde_json::to_vec(r).expect("roster serializes")))
}

fn eid_bytes(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(b"KANARYA-TSS-EID-V1");
    for p in parts {
        h.update((p.len() as u32).to_be_bytes());
        h.update(p);
    }
    h.finalize().to_vec()
}

pub fn eth_address(pubkey_uncompressed: &[u8]) -> Result<String> {
    if pubkey_uncompressed.len() != 65 || pubkey_uncompressed[0] != 4 {
        bail!("expected 65-byte uncompressed point");
    }
    let h = Keccak256::digest(&pubkey_uncompressed[1..]);
    Ok(format!("0x{}", hex::encode(&h[12..])))
}

fn log(me: &str, msg: impl AsRef<str>) {
    eprintln!("[party {me}] {}", msg.as_ref());
}

async fn recv_one(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<net::Routed>,
    timeout: Duration,
    what: &str,
) -> Result<net::Routed> {
    tokio::time::timeout(timeout, rx.recv()).await.map_err(|_| anyhow!("timed out waiting for {what}"))?.ok_or_else(|| anyhow!("connection closed"))
}

fn approve_interactively(req: &SignRequest, address: &str) -> Result<bool> {
    use std::io::{BufRead, Write};
    eprintln!("\n  Sign request {} for trap {} :", req.id, address);
    eprintln!("    chainId {}  nonce {}  to {}  value {} wei  gas {}  maxFee {}", req.tx.chain_id, req.tx.nonce, req.tx.to, req.tx.value, req.tx.gas, req.tx.max_fee_per_gas);
    eprint!("  approve? [y/N] ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().eq_ignore_ascii_case("y"))
}

// ------------------------------------------------------------------------------------------------ the party

pub struct PartyOutcome {
    pub addresses: Vec<String>,
    pub signatures: usize,
}

pub async fn run_party(identity: Identity, roster: Roster, relay: &str, auto_approve: bool) -> Result<PartyOutcome> {
    let identity = Arc::new(identity);
    let my_ed = identity.ed25519_hex();
    let me = roster.parties.iter().position(|p| p.ed25519.trim_start_matches("0x").eq_ignore_ascii_case(&my_ed)).ok_or_else(|| anyhow!("my identity is not in the roster"))? as u16;
    let name = roster.parties[me as usize].name.clone();
    let n = roster.parties.len() as u16;
    if n < 2 {
        bail!("need at least 2 parties");
    }
    if roster.keys == 0 || roster.keys > 16 {
        bail!("keys must be 1..=16");
    }
    let rh = roster_hash(&roster);
    let peers = roster
        .parties
        .iter()
        .map(|p| Ok(Peer { verify: wire::parse_ed25519(&p.ed25519)?, boxing: Some(wire::parse_x25519(&p.x25519)?) }))
        .collect::<Result<Vec<_>>>()?;
    let coordinator = Peer { verify: wire::parse_ed25519(&roster.coordinator.ed25519)?, boxing: None };
    log(&name, format!("index {me} of {n}, session {}, roster {}…", roster.session, &rh[..16]));

    let conn = net::Conn::connect(relay, &roster.session, me, identity.clone(), peers, coordinator).await?;

    // 1. Auxiliary info (Paillier moduli + ZK proofs). Safe-prime generation is the slow part.
    let t = Instant::now();
    log(&name, "generating safe primes for Paillier (this takes a while)…");
    let primes = tokio::task::spawn_blocking(|| PregeneratedPrimes::<L>::generate(&mut OsRng)).await?;
    log(&name, format!("primes ready in {:.1}s; running aux-info protocol", t.elapsed().as_secs_f64()));
    let eid = eid_bytes(&[b"aux", roster.session.as_bytes(), rh.as_bytes()]);
    let party = round_based::MpcParty::connected(conn.delivery("aux")?);
    let aux = tokio::time::timeout(
        Duration::from_secs(1800),
        cggmp21::aux_info_gen(ExecutionId::new(&eid), me, n, primes).enforce_reliable_broadcast(true).start(&mut OsRng, party),
    )
    .await
    .map_err(|_| anyhow!("aux timeout"))?
    .map_err(|e| anyhow!("aux-info protocol failed: {e:?}"))?;
    log(&name, format!("aux info done ({:.1}s total)", t.elapsed().as_secs_f64()));

    // 2. Distributed key generation, one n-of-n key per trap.
    let mut shares: Vec<KeyShare<E, L>> = Vec::new();
    let mut addresses = Vec::new();
    for k in 0..roster.keys {
        let phase = format!("keygen/{k}");
        let eid = eid_bytes(&[b"keygen", roster.session.as_bytes(), rh.as_bytes(), &k.to_be_bytes()]);
        let party = round_based::MpcParty::connected(conn.delivery(&phase)?);
        let incomplete = tokio::time::timeout(
            Duration::from_secs(600),
            cggmp21::keygen::<E>(ExecutionId::new(&eid), me, n)
                .set_security_level::<L>()
                .set_digest::<D>()
                .enforce_reliable_broadcast(true)
                .start(&mut OsRng, party),
        )
        .await
        .map_err(|_| anyhow!("keygen timeout"))?
        .map_err(|e| anyhow!("keygen failed: {e:?}"))?;
        let share = KeyShare::from_parts((incomplete, aux.clone())).map_err(|e| anyhow!("invalid key share: {e:?}"))?;
        let pk = share.shared_public_key.to_bytes(false);
        let address = eth_address(pk.as_bytes())?;
        log(&name, format!("key {k}: trap address {address} (no party knows its private key)"));
        let ann = PubkeyAnnouncement { roster_hash: rh.clone(), key: k, public_key: format!("0x{}", hex::encode(pk.as_bytes())), address: address.clone() };
        conn.send(&format!("pubkey/{k}"), None, &serde_json::to_vec(&ann)?)?;
        addresses.push(address);
        shares.push(share);
    }
    // all parties must agree on every public key and on the roster
    for k in 0..roster.keys {
        let mut rx = conn.take(&format!("pubkey/{k}"))?;
        let mut got = 0;
        while got < n - 1 {
            let m = recv_one(&mut rx, Duration::from_secs(600), "public key announcements").await?;
            if m.from == wire::COORDINATOR {
                continue;
            }
            let a: PubkeyAnnouncement = serde_json::from_slice(&m.body)?;
            if a.roster_hash != rh || a.address != addresses[k as usize] {
                bail!("party {} disagrees on key {k}: {:?}", m.from, a);
            }
            got += 1;
        }
    }
    log(&name, "all parties agree on the trap public keys");

    // 3. Exposure transactions: only what the policy allows, sighash computed locally.
    let mut req_rx = conn.take("sign-request")?;
    let reqs: SignRequests = loop {
        let m = recv_one(&mut req_rx, Duration::from_secs(3600), "sign requests from the coordinator").await?;
        if m.from == wire::COORDINATOR {
            break serde_json::from_slice(&m.body)?;
        }
    };
    let mut next_nonce = vec![0u64; roster.keys as usize];
    let mut sigs = 0;
    for req in &reqs.requests {
        let k = req.key as usize;
        if k >= shares.len() {
            bail!("request {} for unknown key {}", req.id, req.key);
        }
        if next_nonce[k] >= roster.policy.max_txs_per_key as u64 {
            bail!("request {} exceeds max_txs_per_key", req.id);
        }
        roster.policy.check(&req.tx, next_nonce[k]).with_context(|| format!("request {} violates the signing policy", req.id))?;
        if !auto_approve && !approve_interactively(req, &addresses[k])? {
            bail!("request {} rejected by operator", req.id);
        }
        next_nonce[k] += 1;
        let sighash = req.tx.sighash()?;
        let phase = format!("sign/{}", req.id);
        let eid = eid_bytes(&[b"sign", roster.session.as_bytes(), rh.as_bytes(), req.id.as_bytes(), &sighash]);
        let party = round_based::MpcParty::connected(conn.delivery(&phase)?);
        let signers: Vec<u16> = (0..n).collect();
        let data = DataToSign::<E>::from_scalar(Scalar::<E>::from_be_bytes_mod_order(sighash));
        let sig = tokio::time::timeout(
            Duration::from_secs(600),
            cggmp21::signing(ExecutionId::new(&eid), me, &signers, &shares[k]).set_digest::<D>().enforce_reliable_broadcast(true).sign(&mut OsRng, party, data),
        )
        .await
        .map_err(|_| anyhow!("signing timeout"))?
        .map_err(|e| anyhow!("signing failed: {e:?}"))?
        .normalize_s(); // EIP-2: low-s
        let pk: Point<E> = *shares[k].shared_public_key;
        sig.verify(&pk, &data).map_err(|_| anyhow!("produced signature does not verify"))?;
        let msg = SignatureMsg {
            id: req.id.clone(),
            key: req.key,
            sighash: format!("0x{}", hex::encode(sighash)),
            r: format!("0x{}", hex::encode((*sig.r).to_be_bytes().as_bytes())),
            s: format!("0x{}", hex::encode((*sig.s).to_be_bytes().as_bytes())),
        };
        conn.send("signature", None, &serde_json::to_vec(&msg)?)?;
        sigs += 1;
        log(&name, format!("signed {} (key {}, nonce {})", req.id, req.key, req.tx.nonce));
    }

    // 4. Erasure. Shares only ever lived in this process's memory; SecretScalar zeroizes on drop.
    let n_keys = shares.len();
    drop(shares);
    drop(aux);
    let st = ErasureStatement {
        roster_hash: rh,
        party: name.clone(),
        addresses: addresses.clone(),
        statement: format!(
            "I, {name}, erased my secret shares of these {n_keys} keys. They were never written to persistent storage."
        ),
        unix_time: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs(),
    };
    conn.send("erased", None, &serde_json::to_vec(&st)?)?;
    log(&name, "shares erased; signed erasure statement published");
    // give the writer task a moment to flush
    tokio::time::sleep(Duration::from_millis(300)).await;
    Ok(PartyOutcome { addresses, signatures: sigs })
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Identity { out } => {
            let id = Identity::generate();
            write_identity(&out, &id)?;
            println!("{}", serde_json::json!({ "ed25519": id.ed25519_hex(), "x25519": id.x25519_hex() }));
        }
        Cmd::Relay { listen } => net::run_relay(&listen).await?,
        Cmd::Party { identity, roster, relay, auto_approve } => {
            let id = load_identity(&identity)?;
            let r: Roster = serde_json::from_str(&std::fs::read_to_string(&roster)?)?;
            let out = run_party(id, r, &relay, auto_approve).await?;
            println!("{}", serde_json::json!({ "addresses": out.addresses, "signatures": out.signatures }));
        }
        Cmd::PubkeyAddress { r#pub } => {
            let b = hex::decode(r#pub.trim_start_matches("0x"))?;
            println!("{}", eth_address(&b)?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_of_generator() {
        // address of private key 1 (secp256k1 generator)
        let g = Point::<E>::generator().to_point().to_bytes(false);
        assert_eq!(eth_address(g.as_bytes()).unwrap(), "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf");
    }
}

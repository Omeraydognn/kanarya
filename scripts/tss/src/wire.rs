//! Wire format between ceremony participants.
//!
//! Every message travels through an UNTRUSTED relay as one JSON line (an `Envelope`). Security does not depend on
//! the relay:
//!  * authenticity: every envelope is signed with the sender's Ed25519 identity key from the roster, over a
//!    canonical, length-prefixed encoding of all its fields (session, phase, sender, recipient, seq, nonce, body);
//!  * confidentiality: point-to-point protocol messages are encrypted to the recipient's X25519 key with
//!    crypto_box (X25519 + XSalsa20-Poly1305, libsodium-compatible), as CGGMP21 requires for p2p messages;
//!  * replay: the session id is signed into every envelope and receivers drop duplicate (sender, phase, seq).
//!
//! The coordinator (a Node.js script) produces the same signature with @noble/curves ed25519; see
//! `signing_bytes` and scripts/ceremony/tss-wire.mjs, which are kept byte-for-byte identical and cross-tested.

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use crypto_box::{aead::Aead, PublicKey as BoxPublic, SalsaBox, SecretKey as BoxSecret};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const ENVELOPE_DOMAIN: &[u8] = b"KANARYA-TSS-ENVELOPE-V1";
/// Sender index used by the coordinator (parties are 0..n-1).
pub const COORDINATOR: u16 = u16::MAX;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Envelope {
    pub session: String,
    pub phase: String,
    pub from: u16,
    /// None = broadcast to every participant
    pub to: Option<u16>,
    pub seq: u64,
    /// base64; 24-byte crypto_box nonce for p2p, empty for broadcast
    pub nonce: String,
    /// base64; plaintext JSON for broadcast, ciphertext for p2p
    pub body: String,
    /// base64 Ed25519 signature over signing_bytes()
    pub sig: String,
}

/// sha256( DOMAIN || lp(session) || lp(phase) || from:u16be || has_to:u8 || to:u16be || seq:u64be || lp(nonce) || lp(body) )
/// where lp(x) = u32be(len(x)) || x. Nonce and body are the RAW bytes (not base64).
pub fn signing_bytes(session: &str, phase: &str, from: u16, to: Option<u16>, seq: u64, nonce: &[u8], body: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ENVELOPE_DOMAIN);
    let lp = |h: &mut Sha256, b: &[u8]| {
        h.update((b.len() as u32).to_be_bytes());
        h.update(b);
    };
    lp(&mut h, session.as_bytes());
    lp(&mut h, phase.as_bytes());
    h.update(from.to_be_bytes());
    h.update([to.is_some() as u8]);
    h.update(to.unwrap_or(0).to_be_bytes());
    h.update(seq.to_be_bytes());
    lp(&mut h, nonce);
    lp(&mut h, body);
    h.finalize().into()
}

pub struct Identity {
    pub signing: SigningKey,
    pub boxing: BoxSecret,
}

impl Identity {
    pub fn generate() -> Self {
        Identity { signing: SigningKey::generate(&mut OsRng), boxing: BoxSecret::generate(&mut OsRng) }
    }
    pub fn ed25519_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes())
    }
    pub fn x25519_hex(&self) -> String {
        hex::encode(self.boxing.public_key().as_bytes())
    }
}

/// Public identity of a roster member.
#[derive(Clone)]
pub struct Peer {
    pub verify: VerifyingKey,
    pub boxing: Option<BoxPublic>,
}

pub fn parse_ed25519(hexstr: &str) -> Result<VerifyingKey> {
    let b: [u8; 32] = hex::decode(hexstr.trim_start_matches("0x"))?.try_into().map_err(|_| anyhow!("ed25519 key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&b).context("invalid ed25519 key")
}

pub fn parse_x25519(hexstr: &str) -> Result<BoxPublic> {
    let b: [u8; 32] = hex::decode(hexstr.trim_start_matches("0x"))?.try_into().map_err(|_| anyhow!("x25519 key must be 32 bytes"))?;
    Ok(BoxPublic::from(b))
}

/// Build and sign an envelope. For p2p, `recipient` must carry the recipient's X25519 key.
pub fn seal(
    me: &Identity,
    session: &str,
    phase: &str,
    from: u16,
    to: Option<(u16, &BoxPublic)>,
    seq: u64,
    plaintext: &[u8],
) -> Result<Envelope> {
    let (nonce, body) = match to {
        Some((_, pk)) => {
            let mut n = [0u8; 24];
            OsRng.fill_bytes(&mut n);
            let b = SalsaBox::new(pk, &me.boxing);
            let ct = b.encrypt(&n.into(), plaintext).map_err(|_| anyhow!("encryption failed"))?;
            (n.to_vec(), ct)
        }
        None => (vec![], plaintext.to_vec()),
    };
    let to_idx = to.map(|(i, _)| i);
    let digest = signing_bytes(session, phase, from, to_idx, seq, &nonce, &body);
    let sig: Signature = me.signing.sign(&digest);
    Ok(Envelope {
        session: session.to_string(),
        phase: phase.to_string(),
        from,
        to: to_idx,
        seq,
        nonce: B64.encode(&nonce),
        body: B64.encode(&body),
        sig: B64.encode(sig.to_bytes()),
    })
}

/// Verify the sender's signature and, for p2p messages addressed to us, decrypt. Returns the plaintext.
pub fn open(env: &Envelope, sender: &Peer, me: &Identity) -> Result<Vec<u8>> {
    let nonce = B64.decode(&env.nonce)?;
    let body = B64.decode(&env.body)?;
    let sig_bytes: [u8; 64] = B64.decode(&env.sig)?.try_into().map_err(|_| anyhow!("bad signature length"))?;
    let digest = signing_bytes(&env.session, &env.phase, env.from, env.to, env.seq, &nonce, &body);
    sender.verify.verify(&digest, &Signature::from_bytes(&sig_bytes)).map_err(|_| anyhow!("bad envelope signature"))?;
    if env.to.is_none() {
        if !nonce.is_empty() {
            bail!("broadcast with nonce");
        }
        return Ok(body);
    }
    let n: [u8; 24] = nonce.try_into().map_err(|_| anyhow!("bad nonce length"))?;
    let pk = sender.boxing.as_ref().ok_or_else(|| anyhow!("sender has no box key"))?;
    SalsaBox::new(pk, &me.boxing).decrypt(&n.into(), body.as_slice()).map_err(|_| anyhow!("decryption failed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_tamper() {
        let a = Identity::generate();
        let b = Identity::generate();
        let pa = Peer { verify: a.signing.verifying_key(), boxing: Some(a.boxing.public_key()) };
        let bpk = b.boxing.public_key();
        let env = seal(&a, "s", "keygen", 0, Some((1, &bpk)), 7, b"secret share").unwrap();
        assert_eq!(open(&env, &pa, &b).unwrap(), b"secret share");
        // a third party cannot decrypt
        let c = Identity::generate();
        assert!(open(&env, &pa, &c).is_err());
        // any field change breaks the signature
        let mut t = env.clone();
        t.seq = 8;
        assert!(open(&t, &pa, &b).is_err());
        let mut t = env.clone();
        t.session = "other".into();
        assert!(open(&t, &pa, &b).is_err());
        let mut t = env.clone();
        t.to = Some(2);
        assert!(open(&t, &pa, &b).is_err());
        // broadcast
        let env = seal(&a, "s", "pub", 0, None, 1, b"hello").unwrap();
        assert_eq!(open(&env, &pa, &b).unwrap(), b"hello");
    }

    /// Fixed vector shared with scripts/ceremony/tss-wire.test.mjs (the JS coordinator implementation).
    #[test]
    fn signing_bytes_vector() {
        let d = signing_bytes("sess-1", "sign-request", COORDINATOR, None, 3, &[], br#"{"a":1}"#);
        assert_eq!(hex::encode(d), include_str!("../testdata/signing_bytes_vector.txt").trim());
    }
}

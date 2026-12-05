//! EIP-1559 (type 2) transaction signing hash, computed independently by every party.
//!
//! A party never signs a digest handed to it: the coordinator sends the transaction FIELDS, the party checks them
//! against its signing policy, and computes   keccak256(0x02 || rlp([chainId, nonce, maxPriorityFeePerGas,
//! maxFeePerGas, gasLimit, to, value, data, accessList]))   itself (EIP-1559 / EIP-2718).

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TxFields {
    pub chain_id: String,
    pub nonce: String,
    pub max_priority_fee_per_gas: String,
    pub max_fee_per_gas: String,
    pub gas: String,
    pub to: String,
    pub value: String,
    pub data: String,
}

pub fn parse_u128(s: &str) -> Result<u128> {
    if let Some(h) = s.strip_prefix("0x") {
        u128::from_str_radix(h, 16).map_err(|e| anyhow!("bad hex integer {s}: {e}"))
    } else {
        s.parse::<u128>().map_err(|e| anyhow!("bad integer {s}: {e}"))
    }
}

fn hex_bytes(s: &str) -> Result<Vec<u8>> {
    Ok(hex::decode(s.trim_start_matches("0x"))?)
}

/// Minimal big-endian encoding (no leading zeros; zero -> empty), as RLP requires for integers.
fn be_min(v: u128) -> Vec<u8> {
    let b = v.to_be_bytes();
    let first = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    b[first..].to_vec()
}

fn rlp_len_prefix(len: usize, short: u8, long: u8) -> Vec<u8> {
    if len <= 55 {
        vec![short + len as u8]
    } else {
        let l = be_min(len as u128);
        let mut out = vec![long + l.len() as u8];
        out.extend(l);
        out
    }
}

pub fn rlp_bytes(b: &[u8]) -> Vec<u8> {
    if b.len() == 1 && b[0] < 0x80 {
        return b.to_vec();
    }
    let mut out = rlp_len_prefix(b.len(), 0x80, 0xb7);
    out.extend_from_slice(b);
    out
}

pub fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload: Vec<u8> = items.concat();
    let mut out = rlp_len_prefix(payload.len(), 0xc0, 0xf7);
    out.extend(payload);
    out
}

impl TxFields {
    pub fn to_address(&self) -> Result<[u8; 20]> {
        hex_bytes(&self.to)?.try_into().map_err(|_| anyhow!("`to` must be a 20-byte address"))
    }
    pub fn data_bytes(&self) -> Result<Vec<u8>> {
        hex_bytes(&self.data)
    }

    /// The unsigned type-2 payload: 0x02 || rlp([...]).
    pub fn unsigned_payload(&self) -> Result<Vec<u8>> {
        let to = self.to_address()?;
        let items = vec![
            rlp_bytes(&be_min(parse_u128(&self.chain_id)?)),
            rlp_bytes(&be_min(parse_u128(&self.nonce)?)),
            rlp_bytes(&be_min(parse_u128(&self.max_priority_fee_per_gas)?)),
            rlp_bytes(&be_min(parse_u128(&self.max_fee_per_gas)?)),
            rlp_bytes(&be_min(parse_u128(&self.gas)?)),
            rlp_bytes(&to),
            rlp_bytes(&be_min(parse_u128(&self.value)?)),
            rlp_bytes(&self.data_bytes()?),
            rlp_list(&[]), // empty access list
        ];
        let mut out = vec![0x02];
        out.extend(rlp_list(&items));
        Ok(out)
    }

    pub fn sighash(&self) -> Result<[u8; 32]> {
        Ok(Keccak256::digest(self.unsigned_payload()?).into())
    }
}

/// What a party is willing to sign. Set in the roster that every party reviews before joining.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SigningPolicy {
    /// The only chain the trap may ever transact on.
    pub chain_id: String,
    /// Upper bound on each transaction's value (wei).
    pub max_value_wei: String,
    /// Upper bound on each transaction's gas limit.
    pub max_gas: String,
    /// Upper bound on maxFeePerGas (wei).
    pub max_fee_per_gas: String,
    /// Maximum number of transactions per key (they only need to expose the public key).
    pub max_txs_per_key: u32,
}

impl SigningPolicy {
    pub fn check(&self, tx: &TxFields, expected_nonce: u64) -> Result<()> {
        if parse_u128(&tx.chain_id)? != parse_u128(&self.chain_id)? {
            bail!("chainId {} not allowed (policy: {})", tx.chain_id, self.chain_id);
        }
        if parse_u128(&tx.nonce)? != expected_nonce as u128 {
            bail!("nonce {} unexpected (want {expected_nonce})", tx.nonce);
        }
        if parse_u128(&tx.value)? > parse_u128(&self.max_value_wei)? {
            bail!("value {} above policy max {}", tx.value, self.max_value_wei);
        }
        if parse_u128(&tx.gas)? > parse_u128(&self.max_gas)? {
            bail!("gas {} above policy max {}", tx.gas, self.max_gas);
        }
        if parse_u128(&tx.max_fee_per_gas)? > parse_u128(&self.max_fee_per_gas)? {
            bail!("maxFeePerGas above policy");
        }
        if parse_u128(&tx.max_priority_fee_per_gas)? > parse_u128(&tx.max_fee_per_gas)? {
            bail!("priority fee above max fee");
        }
        if !tx.data_bytes()?.is_empty() {
            bail!("transactions with calldata are not allowed (plain transfers only)");
        }
        tx.to_address()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rlp_basics() {
        // Ethereum wiki RLP examples
        assert_eq!(rlp_bytes(b"dog"), vec![0x83, b'd', b'o', b'g']);
        assert_eq!(rlp_bytes(&[]), vec![0x80]);
        assert_eq!(rlp_bytes(&[0x0f]), vec![0x0f]);
        assert_eq!(rlp_bytes(&[0x04, 0x00]), vec![0x82, 0x04, 0x00]);
        assert_eq!(rlp_list(&[rlp_bytes(b"cat"), rlp_bytes(b"dog")]), vec![0xc8, 0x83, b'c', b'a', b't', 0x83, b'd', b'o', b'g']);
        assert_eq!(rlp_list(&[]), vec![0xc0]);
        let long = vec![b'a'; 56];
        let enc = rlp_bytes(&long);
        assert_eq!(&enc[..2], &[0xb8, 56]);
        assert_eq!(be_min(0), Vec::<u8>::new());
        assert_eq!(be_min(1024), vec![0x04, 0x00]);
    }

    /// Vector produced by viem (serializeTransaction + keccak256), see testdata/eip1559_vector.json.
    #[test]
    fn sighash_matches_viem() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../testdata/eip1559_vector.json")).unwrap();
        let tx: TxFields = serde_json::from_value(v["tx"].clone()).unwrap();
        assert_eq!(format!("0x{}", hex::encode(tx.unsigned_payload().unwrap())), v["unsigned"].as_str().unwrap());
        assert_eq!(format!("0x{}", hex::encode(tx.sighash().unwrap())), v["sighash"].as_str().unwrap());
    }

    #[test]
    fn policy() {
        let p = SigningPolicy {
            chain_id: "10143".into(),
            max_value_wei: "1000".into(),
            max_gas: "21000".into(),
            max_fee_per_gas: "1000000000000".into(),
            max_txs_per_key: 3,
        };
        let ok = TxFields {
            chain_id: "10143".into(),
            nonce: "0".into(),
            max_priority_fee_per_gas: "1".into(),
            max_fee_per_gas: "2".into(),
            gas: "21000".into(),
            to: "0x00000000000000000000000000000000000000aa".into(),
            value: "999".into(),
            data: "0x".into(),
        };
        p.check(&ok, 0).unwrap();
        assert!(p.check(&ok, 1).is_err());
        let mut t = ok.clone();
        t.chain_id = "1".into();
        assert!(p.check(&t, 0).is_err());
        let mut t = ok.clone();
        t.value = "1001".into();
        assert!(p.check(&t, 0).is_err());
        let mut t = ok.clone();
        t.data = "0xa9059cbb".into();
        assert!(p.check(&t, 0).is_err());
        let mut t = ok.clone();
        t.gas = "21001".into();
        assert!(p.check(&t, 0).is_err());
    }
}

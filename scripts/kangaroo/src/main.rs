//! Parallel Pollard kangaroo (van Oorschot–Wiener, distinguished points) for secp256k1.
//!
//! Solves Q = k*G for k in [lower, lower + 2^bits). Expected work ~ 2*sqrt(2^bits) group operations.
//! Used by the KANARYA live demo to "kill" a graduated (reduced-difficulty) canary.
//!
//! usage: kangaroo --pub <x||y hex, 64 bytes (or 04||x||y)> --bits <n> [--lower <hex>] [--threads <t>]
//!        kangaroo --bench <bits>      (generates a random key in range and solves it)
//!
//! Prints the private key as 0x-prefixed 64-hex on stdout. Progress/stats go to stderr.

use k256::elliptic_curve::group::Curve;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::elliptic_curve::PrimeField;
use k256::{AffinePoint, EncodedPoint, ProjectivePoint, Scalar, U256};
use rand::Rng;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const NUM_JUMPS: usize = 64;
const BATCH: usize = 64; // kangaroos per thread, normalized together (batch inversion)

fn scalar_from_u128(v: u128) -> Scalar {
    let mut bytes = [0u8; 32];
    bytes[16..].copy_from_slice(&v.to_be_bytes());
    Scalar::from_repr(bytes.into()).unwrap()
}

fn scalar_to_hex(s: &Scalar) -> String {
    format!("0x{}", hex::encode(s.to_bytes()))
}

fn parse_scalar_hex(h: &str) -> Scalar {
    let h = h.trim_start_matches("0x");
    let mut bytes = [0u8; 32];
    let raw = hex::decode(format!("{:0>64}", h)).expect("bad hex");
    bytes.copy_from_slice(&raw);
    Option::from(Scalar::from_repr(bytes.into())).expect("scalar out of range")
}

fn parse_point(h: &str) -> ProjectivePoint {
    let h = h.trim_start_matches("0x");
    let raw = hex::decode(h).expect("bad pub hex");
    let raw = match raw.len() {
        64 => {
            let mut v = vec![4u8];
            v.extend_from_slice(&raw);
            v
        }
        65 => raw,
        33 => raw,
        _ => panic!("pubkey must be 64 (x||y), 65 (04||x||y) or 33 bytes"),
    };
    let ep = EncodedPoint::from_bytes(&raw).expect("bad encoding");
    let ap = Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&ep)).expect("point not on curve");
    ProjectivePoint::from(ap)
}

/// 32-byte x coordinate of an affine point (non-identity).
#[inline]
fn x_bytes(p: &AffinePoint) -> [u8; 32] {
    let ep = p.to_encoded_point(false);
    let mut out = [0u8; 32];
    out.copy_from_slice(ep.x().expect("identity"));
    out
}

#[derive(Clone, Copy)]
struct DpEntry {
    /// None = tame herd, Some(t) = wild kangaroo of target t
    herd: Option<u32>,
    dist: u128,
}

struct Shared {
    /// print "index,0xkey" on stdout the moment a target is solved (multi-target CLI mode)
    stream: bool,
    started: Instant,
    table: Mutex<HashMap<[u8; 32], DpEntry>>,
    solved: Mutex<Vec<Option<Scalar>>>,
    remaining: AtomicU64,
    stop: AtomicBool,
    steps: AtomicU64,
}

/// Single-target convenience wrapper (no deadline).
fn solve(q: ProjectivePoint, lower: Scalar, bits: u32, threads: usize) -> Option<Scalar> {
    solve_multi(vec![q], lower, bits, threads, None, false).pop().flatten()
}

/// Multi-target kangaroo: ONE tame herd shared by all targets, wild kangaroos spread over the targets that are
/// still unsolved. A tame/wild(t) collision at a distinguished point gives k_t = d_tame - d_wild. Targets whose
/// key is outside [lower, lower + 2^bits) are never solved; the run then ends at `deadline`.
/// This is the standard way to attack many public keys at once (work is shared through the tame herd).
fn solve_multi(
    targets: Vec<ProjectivePoint>,
    lower: Scalar,
    bits: u32,
    threads: usize,
    deadline: Option<Instant>,
    stream: bool,
) -> Vec<Option<Scalar>> {
    assert!(bits >= 8 && bits <= 100, "bits must be in [8, 100]");
    assert!(!targets.is_empty());
    let g = ProjectivePoint::GENERATOR;
    // Shift so we solve Q' = Q - lower*G with k' in [0, 2^bits).
    let qs: Vec<ProjectivePoint> = targets.iter().map(|q| *q - g * lower).collect();
    let nt = qs.len();
    let n: u128 = 1u128 << bits;

    let total_k = (threads * BATCH) as f64;
    // Optimal mean jump for parallel kangaroo: ~ K * sqrt(N) / 4
    let mean = ((total_k * (n as f64).sqrt()) / 4.0).max(1.0);
    // distinguished-point bits: keep expected DP-path length well below per-kangaroo work
    let per_kangaroo = 2.0 * (n as f64).sqrt() / total_k;
    let dp_bits: u32 = ((per_kangaroo / 16.0).max(1.0).log2().floor() as u32).min(30);

    let mut rng = rand::thread_rng();
    let jumps: Vec<u128> = (0..NUM_JUMPS).map(|_| (rng.gen_range(0.0..2.0 * mean) as u128).max(1)).collect();
    let jump_pts: Vec<ProjectivePoint> = jumps.iter().map(|d| g * scalar_from_u128(*d)).collect();
    let jump_aff: Vec<AffinePoint> = {
        let mut out = vec![AffinePoint::IDENTITY; NUM_JUMPS];
        ProjectivePoint::batch_normalize(&jump_pts, &mut out);
        out
    };

    eprintln!(
        "[kangaroo] targets={} bits={} threads={} kangaroos={} mean_jump=2^{:.1} dp_bits={} expected_ops/target~2^{:.1}",
        nt,
        bits,
        threads,
        threads * BATCH,
        mean.log2(),
        dp_bits,
        ((n as f64).sqrt() * 2.0).log2()
    );

    let shared = Arc::new(Shared {
        stream,
        started: Instant::now(),
        table: Mutex::new(HashMap::new()),
        solved: Mutex::new(vec![None; nt]),
        remaining: AtomicU64::new(nt as u64),
        stop: AtomicBool::new(false),
        steps: AtomicU64::new(0),
    });
    let qs = Arc::new(qs);
    let jumps = Arc::new(jumps);
    let jump_aff = Arc::new(jump_aff);
    let dp_mask: u32 = if dp_bits == 0 { 0 } else { (1u32 << dp_bits) - 1 };

    let mut handles = vec![];
    for t in 0..threads {
        let shared = shared.clone();
        let qs = qs.clone();
        let jumps = jumps.clone();
        let jump_aff = jump_aff.clone();
        handles.push(std::thread::spawn(move || {
            let mut rng = rand::thread_rng();
            let g = ProjectivePoint::GENERATOR;
            // Half the kangaroos are tame (start in [N/2, N)), half wild (start at Q_t' + d, d in [0, N/2)).
            let mut herd: [Option<u32>; BATCH] = [None; BATCH];
            let mut dist = [0u128; BATCH];
            let mut pts = vec![ProjectivePoint::IDENTITY; BATCH];
            let mut next_target = t;
            let spawn = |i: usize,
                         rng: &mut rand::rngs::ThreadRng,
                         herd: &mut [Option<u32>; BATCH],
                         dist: &mut [u128; BATCH],
                         pts: &mut Vec<ProjectivePoint>,
                         next_target: &mut usize,
                         solved: &Vec<Option<Scalar>>| {
                let is_tame = (i + t) % 2 == 0;
                if is_tame {
                    let d = n / 2 + rng.gen_range(0..(n / 2));
                    herd[i] = None;
                    dist[i] = d;
                    pts[i] = g * scalar_from_u128(d);
                } else {
                    // round-robin over unsolved targets
                    let mut tgt = *next_target % qs.len();
                    for _ in 0..qs.len() {
                        if solved[tgt].is_none() {
                            break;
                        }
                        tgt = (tgt + 1) % qs.len();
                    }
                    *next_target = tgt + 1;
                    let d = rng.gen_range(0..(n / 2));
                    herd[i] = Some(tgt as u32);
                    dist[i] = d;
                    pts[i] = qs[tgt] + g * scalar_from_u128(d);
                }
            };
            {
                let solved = shared.solved.lock().unwrap().clone();
                for i in 0..BATCH {
                    spawn(i, &mut rng, &mut herd, &mut dist, &mut pts, &mut next_target, &solved);
                }
            }
            let mut aff = vec![AffinePoint::IDENTITY; BATCH];
            let mut local_steps: u64 = 0;
            loop {
                if shared.stop.load(Ordering::Relaxed) {
                    break;
                }
                ProjectivePoint::batch_normalize(&pts, &mut aff);
                for i in 0..BATCH {
                    let xb = x_bytes(&aff[i]);
                    let h = u32::from_be_bytes([xb[28], xb[29], xb[30], xb[31]]);
                    let mut respawn = false;
                    if h & dp_mask == 0 {
                        let mut table = shared.table.lock().unwrap();
                        match table.get(&xb).copied() {
                            Some(e) if e.herd.is_none() != herd[i].is_none() => {
                                // tame_dist*G == Q_t' + wild_dist*G  =>  k_t' = tame - wild
                                let (td, wd, tgt) = match herd[i] {
                                    None => (dist[i], e.dist, e.herd.unwrap() as usize),
                                    Some(w) => (e.dist, dist[i], w as usize),
                                };
                                let cand = if td >= wd { scalar_from_u128(td - wd) } else { -scalar_from_u128(wd - td) };
                                drop(table);
                                if g * cand == qs[tgt] {
                                    let mut solved = shared.solved.lock().unwrap();
                                    if solved[tgt].is_none() {
                                        solved[tgt] = Some(cand);
                                        eprintln!("[kangaroo] target {} solved after {:.2?}", tgt, shared.started.elapsed());
                                        if shared.stream {
                                            use std::io::Write;
                                            let mut out = std::io::stdout().lock();
                                            let _ = writeln!(out, "{},{}", tgt, scalar_to_hex(&(cand + lower)));
                                            let _ = out.flush();
                                        }
                                        if shared.remaining.fetch_sub(1, Ordering::SeqCst) == 1 {
                                            shared.stop.store(true, Ordering::Relaxed);
                                        }
                                    }
                                }
                                // this wild kangaroo's target is done (or it was a false positive): move on
                                if herd[i].is_some() {
                                    respawn = true;
                                }
                            }
                            Some(_) => {
                                // same-herd collision (or wild/wild of two targets): it would now follow the other
                                // kangaroo forever; respawn it
                                respawn = true;
                            }
                            None => {
                                table.insert(xb, DpEntry { herd: herd[i], dist: dist[i] });
                            }
                        }
                    }
                    if !respawn {
                        if let Some(w) = herd[i] {
                            // wild kangaroo of an already-solved target, or one that wandered too far: respawn
                            if dist[i] > 4 * n || (local_steps & 0x3ff == 0 && shared.solved.lock().unwrap()[w as usize].is_some()) {
                                respawn = true;
                            }
                        }
                    }
                    if respawn {
                        let solved = shared.solved.lock().unwrap().clone();
                        spawn(i, &mut rng, &mut herd, &mut dist, &mut pts, &mut next_target, &solved);
                        continue;
                    }
                    let j = (h as usize) % NUM_JUMPS;
                    pts[i] += jump_aff[j];
                    dist[i] += jumps[j];
                }
                local_steps += BATCH as u64;
                if local_steps >= 1 << 16 {
                    shared.steps.fetch_add(local_steps, Ordering::Relaxed);
                    local_steps = 0;
                    if let Some(d) = deadline {
                        if Instant::now() >= d {
                            shared.stop.store(true, Ordering::Relaxed);
                        }
                    }
                }
            }
            shared.steps.fetch_add(local_steps, Ordering::Relaxed);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let steps = shared.steps.load(Ordering::Relaxed);
    eprintln!("[kangaroo] total group ops: {} (2^{:.2})", steps, (steps as f64).log2());
    let solved = shared.solved.lock().unwrap().clone();
    solved.into_iter().map(|r| r.map(|k| k + lower)).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let get = |flag: &str| args.iter().position(|a| a == flag).map(|i| args[i + 1].clone());
    let threads = get("--threads")
        .map(|t| t.parse().unwrap())
        .unwrap_or_else(num_cpus::get);

    if let Some(b) = get("--bench") {
        let bits: u32 = b.parse().unwrap();
        let mut rng = rand::thread_rng();
        let k_val: u128 = rng.gen_range((1u128 << (bits - 1))..(1u128 << bits));
        let k = scalar_from_u128(k_val);
        let q = ProjectivePoint::GENERATOR * k;
        let start = Instant::now();
        let found = solve(q, Scalar::ZERO, bits, threads).expect("not found");
        let el = start.elapsed();
        assert_eq!(found, k, "wrong key");
        eprintln!("[bench] bits={} solved in {:.2?}", bits, el);
        println!("{}", scalar_to_hex(&found));
        return;
    }

    // Multi-target mode: --pubs <file, one hex public key per line> --bits n [--timeout-ms t]
    // Streams "index,0xkey" on stdout as each target is solved; unsolved ones (keys outside the range) never appear.
    if let Some(file) = get("--pubs") {
        let bits: u32 = get("--bits").expect("--bits required").parse().unwrap();
        let lower = get("--lower").map(|h| parse_scalar_hex(&h)).unwrap_or(Scalar::ZERO);
        let timeout = get("--timeout-ms").map(|t| t.parse::<u64>().unwrap()).unwrap_or(10_000);
        let text = std::fs::read_to_string(&file).expect("read --pubs file");
        let targets: Vec<ProjectivePoint> = text.lines().map(str::trim).filter(|l| !l.is_empty()).map(parse_point).collect();
        let start = Instant::now();
        let res = solve_multi(targets, lower, bits, threads, Some(start + std::time::Duration::from_millis(timeout)), true);
        let found = res.iter().filter(|r| r.is_some()).count();
        eprintln!("[kangaroo] {} of {} targets solved in {:.2?}", found, res.len(), start.elapsed());
        return;
    }

    let pubhex = get("--pub").expect("--pub required");
    let bits: u32 = get("--bits").expect("--bits required").parse().unwrap();
    let lower = get("--lower").map(|h| parse_scalar_hex(&h)).unwrap_or(Scalar::ZERO);
    let q = parse_point(&pubhex);
    let _ = U256::ZERO; // keep import (used by k256 feature set)
    let _ = q.to_affine();
    let start = Instant::now();
    match solve(q, lower, bits, threads) {
        Some(k) => {
            eprintln!("[kangaroo] solved in {:.2?}", start.elapsed());
            println!("{}", scalar_to_hex(&k));
        }
        None => {
            eprintln!("[kangaroo] no solution");
            std::process::exit(2);
        }
    }
}

//! Transport: a dumb, untrusted TCP relay and the client side used by parties.
//!
//! Relay: JSON lines. A client first sends {"hello":{"session":...}}; the relay then replays every envelope it has
//! stored for that session and forwards each new envelope to all clients of the session. It never inspects or
//! modifies envelope contents (all authenticity/confidentiality is end-to-end, see wire.rs).
//!
//! Client: one task reads lines, authenticates/decrypts them and routes plaintexts to per-phase channels;
//! protocol runs take the channel for their phase. Messages for phases that have not started yet are buffered.

use crate::wire::{self, Envelope, Identity, Peer, COORDINATOR};
use anyhow::{anyhow, Context, Result};
use futures::{Sink, Stream, StreamExt};
use round_based::{Incoming, MessageDestination, MessageType, Outgoing};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};

#[derive(Serialize, Deserialize)]
struct Hello {
    hello: HelloBody,
}
#[derive(Serialize, Deserialize)]
struct HelloBody {
    session: String,
}

/// Max accepted line (protects the relay and parties from memory exhaustion). CGGMP21 aux-info messages with
/// ZK proofs are the largest, well below this.
const MAX_LINE: usize = 8 * 1024 * 1024;

// ----------------------------------------------------------------------------------------------------- relay

pub async fn run_relay(listen: &str) -> Result<()> {
    let listener = TcpListener::bind(listen).await.with_context(|| format!("bind {listen}"))?;
    eprintln!("[relay] listening on {listen} (untrusted: it only stores and forwards signed envelopes)");
    type SessionState = (Vec<String>, broadcast::Sender<String>);
    let sessions: Arc<Mutex<HashMap<String, SessionState>>> = Arc::new(Mutex::new(HashMap::new()));
    loop {
        let (sock, peer) = listener.accept().await?;
        let sessions = sessions.clone();
        tokio::spawn(async move {
            if let Err(e) = relay_client(sock, sessions).await {
                eprintln!("[relay] client {peer}: {e}");
            }
        });
    }
}

async fn relay_client(
    sock: TcpStream,
    sessions: Arc<Mutex<HashMap<String, (Vec<String>, broadcast::Sender<String>)>>>,
) -> Result<()> {
    let (rd, mut wr) = sock.into_split();
    let mut lines = BufReader::new(rd).lines();
    let first = lines.next_line().await?.ok_or_else(|| anyhow!("no hello"))?;
    let hello: Hello = serde_json::from_str(&first).context("bad hello")?;
    let session = hello.hello.session;
    let (backlog, mut rx, tx) = {
        let mut s = sessions.lock().unwrap();
        let entry = s.entry(session.clone()).or_insert_with(|| (Vec::new(), broadcast::channel(65536).0));
        (entry.0.clone(), entry.1.subscribe(), entry.1.clone())
    };
    // writer: backlog first, then live
    let writer = tokio::spawn(async move {
        for l in backlog {
            if wr.write_all(format!("{l}\n").as_bytes()).await.is_err() {
                return;
            }
        }
        while let Ok(l) = rx.recv().await {
            if wr.write_all(format!("{l}\n").as_bytes()).await.is_err() {
                return;
            }
        }
    });
    while let Some(line) = lines.next_line().await? {
        if line.len() > MAX_LINE {
            break;
        }
        // only well-formed envelopes of this session are stored (contents are NOT trusted)
        let ok = serde_json::from_str::<Envelope>(&line).map(|e| e.session == session).unwrap_or(false);
        if !ok {
            continue;
        }
        {
            let mut s = sessions.lock().unwrap();
            s.get_mut(&session).unwrap().0.push(line.clone());
        }
        let _ = tx.send(line);
    }
    writer.abort();
    Ok(())
}

// ---------------------------------------------------------------------------------------------------- client

/// A routed, authenticated plaintext.
#[derive(Debug, Clone)]
pub struct Routed {
    pub from: u16,
    pub p2p: bool,
    pub body: Vec<u8>,
}

type Channels = HashMap<String, (mpsc::UnboundedSender<Routed>, Option<mpsc::UnboundedReceiver<Routed>>)>;

pub struct Conn {
    pub me: u16,
    pub session: String,
    identity: Arc<Identity>,
    peers: Arc<Vec<Peer>>,
    coordinator: Peer,
    out: mpsc::UnboundedSender<String>,
    seq: AtomicU64,
    channels: Arc<Mutex<Channels>>,
}

impl Conn {
    pub async fn connect(
        relay: &str,
        session: &str,
        me: u16,
        identity: Arc<Identity>,
        peers: Vec<Peer>,
        coordinator: Peer,
    ) -> Result<Arc<Conn>> {
        let sock = TcpStream::connect(relay).await.with_context(|| format!("connect relay {relay}"))?;
        let (rd, mut wr) = sock.into_split();
        let hello = serde_json::to_string(&Hello { hello: HelloBody { session: session.to_string() } })?;
        wr.write_all(format!("{hello}\n").as_bytes()).await?;
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<String>();
        tokio::spawn(async move {
            while let Some(l) = out_rx.recv().await {
                if wr.write_all(format!("{l}\n").as_bytes()).await.is_err() {
                    break;
                }
            }
        });
        let conn = Arc::new(Conn {
            me,
            session: session.to_string(),
            identity,
            peers: Arc::new(peers),
            coordinator,
            out: out_tx,
            seq: AtomicU64::new(0),
            channels: Arc::new(Mutex::new(HashMap::new())),
        });
        let reader = conn.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(rd).lines();
            let mut seen: HashSet<(u16, String, u64)> = HashSet::new();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.len() > MAX_LINE {
                    continue;
                }
                let Ok(env) = serde_json::from_str::<Envelope>(&line) else { continue };
                if env.session != reader.session || env.from == reader.me {
                    continue;
                }
                if let Some(to) = env.to {
                    if to != reader.me {
                        continue; // p2p for someone else
                    }
                }
                let sender = if env.from == COORDINATOR {
                    &reader.coordinator
                } else if let Some(p) = reader.peers.get(env.from as usize) {
                    p
                } else {
                    continue;
                };
                match wire::open(&env, sender, &reader.identity) {
                    Ok(body) => {
                        if !seen.insert((env.from, env.phase.clone(), env.seq)) {
                            continue; // replayed
                        }
                        let tx = reader.channel(&env.phase).0;
                        let _ = tx.send(Routed { from: env.from, p2p: env.to.is_some(), body });
                    }
                    Err(e) => eprintln!("[party {}] dropped envelope from {}: {e}", reader.me, env.from),
                }
            }
        });
        Ok(conn)
    }

    fn channel(&self, phase: &str) -> (mpsc::UnboundedSender<Routed>, ()) {
        let mut ch = self.channels.lock().unwrap();
        let e = ch.entry(phase.to_string()).or_insert_with(|| {
            let (tx, rx) = mpsc::unbounded_channel();
            (tx, Some(rx))
        });
        (e.0.clone(), ())
    }

    /// Take the receiving end for a phase (once).
    pub fn take(&self, phase: &str) -> Result<mpsc::UnboundedReceiver<Routed>> {
        self.channel(phase);
        let mut ch = self.channels.lock().unwrap();
        ch.get_mut(phase).unwrap().1.take().ok_or_else(|| anyhow!("phase {phase} already taken"))
    }

    pub fn send(&self, phase: &str, to: Option<u16>, plaintext: &[u8]) -> Result<()> {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        let to_pk = match to {
            Some(i) => {
                let p = self.peers.get(i as usize).ok_or_else(|| anyhow!("no party {i}"))?;
                Some((i, p.boxing.as_ref().ok_or_else(|| anyhow!("party {i} has no box key"))?))
            }
            None => None,
        };
        let env = wire::seal(&self.identity, &self.session, phase, self.me, to_pk, seq, plaintext)?;
        self.out.send(serde_json::to_string(&env)?).map_err(|_| anyhow!("connection closed"))
    }

    pub fn n(&self) -> u16 {
        self.peers.len() as u16
    }

    /// round_based delivery for protocol message type M on `phase`.
    pub fn delivery<M>(self: &Arc<Self>, phase: &str) -> Result<(ProtoIncoming<M>, ProtoOutgoing<M>)>
    where
        M: Serialize + DeserializeOwned + Send + 'static,
    {
        let rx = self.take(phase)?;
        let counter = Arc::new(AtomicU64::new(0));
        let incoming = tokio_stream_from(rx).filter_map(move |r| {
            let id = counter.fetch_add(1, Ordering::SeqCst);
            async move {
                if r.from == COORDINATOR {
                    return None; // the coordinator never takes part in the MPC protocol itself
                }
                match serde_json::from_slice::<M>(&r.body) {
                    Ok(msg) => Some(Ok(Incoming {
                        id,
                        sender: r.from,
                        msg_type: if r.p2p { MessageType::P2P } else { MessageType::Broadcast },
                        msg,
                    })),
                    Err(e) => Some(Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e))),
                }
            }
        });
        let conn = self.clone();
        let phase = phase.to_string();
        let outgoing = futures::sink::unfold((conn, phase), |(conn, phase), o: Outgoing<M>| async move {
            let body = serde_json::to_vec(&o.msg).map_err(std::io::Error::other)?;
            let to = match o.recipient {
                MessageDestination::AllParties => None,
                MessageDestination::OneParty(i) => Some(i),
            };
            conn.send(&phase, to, &body).map_err(std::io::Error::other)?;
            Ok::<_, std::io::Error>((conn, phase))
        });
        Ok((Box::pin(incoming), Box::pin(outgoing)))
    }
}

pub type ProtoIncoming<M> = Pin<Box<dyn Stream<Item = Result<Incoming<M>, std::io::Error>> + Send>>;
pub type ProtoOutgoing<M> = Pin<Box<dyn Sink<Outgoing<M>, Error = std::io::Error> + Send>>;

fn tokio_stream_from<T: Send + 'static>(mut rx: mpsc::UnboundedReceiver<T>) -> impl Stream<Item = T> + Send {
    futures::stream::poll_fn(move |cx| rx.poll_recv(cx))
}

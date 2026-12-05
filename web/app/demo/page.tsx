'use client';
import { useEffect, useRef, useState } from 'react';
import { useKanarya } from '@/lib/useKanarya';
import { fmt, NETWORK, explorerTx, explorerAddress, deployment } from '@/lib/chain';

type Job = { enabled: boolean; running: boolean; action: string; lines: string[]; code: number | null };

const STEPS = [
  { action: 'setup', title: 'Dünyayı kur', desc: 'Yeni yerel zincir, kontratlar, çok taraflı kanaryalar, zayıf demo cüzdanları, MPC töreniyle tuzaklar, watcher ve anomali monitörü (~3 dk).', btn: 'Kur', cls: 'btn', localOnly: true },
  { action: 'kangaroo', title: '44-bit kanaryayı canlı kır', desc: 'Pollard kangaroo zincirdeki açık anahtardan özel anahtarı bulur ve ödülü talep eder. Kademeli kanarya: ilerleme sinyali, alarm değil.', btn: 'Kır', cls: 'btn primary' },
  { action: 'attack', title: 'Sessiz saldırganı başlat', desc: 'İmzalardan açık anahtarları çıkarır, kırabildiği cüzdanları boşaltır. Biri tuzak: alarm KIRMIZI olur, kasa kilitlenir.', btn: 'Başlat', cls: 'btn danger' },
  { action: 'pqexit', title: 'Post-kuantum çıkış', desc: 'Kasa kilitliyken gerçek sahip Lamport tek kullanımlık imzalarla parasını çeker. Saldırganın ECDSA anahtarı işe yaramaz.', btn: 'Çık', cls: 'btn primary' },
  { action: 'rotating', title: 'Dönen anahtarlı hesap', desc: 'Her işlemde imza anahtarı değişir; zincirde saldırılacak canlı açık anahtar kalmaz.', btn: 'Çalıştır', cls: 'btn' },
];

// What each step produced when it was played on Monad testnet (real transactions, shown on the hosted panel).
const EVIDENCE: Record<string, { label: string; href?: string }[]> = {
  setup: [{ label: `kontratlar · blok #${deployment?.deployBlock ?? ''}`, href: explorerAddress(deployment?.AlarmHub) }],
  kangaroo: [{ label: '44-bit kanarya talebi', href: explorerTx('0xc43e167b2b862f6289985f3c7222b880a6716c38d5d5a418c7a337b910aa8453') }],
  attack: [
    { label: 'tuzak → KIRMIZI', href: explorerTx('0x5932398c057ee5a49ef5263ad7c04dc5c3f0445f1f50ac3a65bdde25a8ffc34e') },
    { label: 'kasa donduruldu', href: explorerTx('0x54fa8bd177f709024ebff8da810a8958f28d1cbadcb7eec9437d904ce3b2ccf0') },
  ],
  pqexit: [
    { label: 'Lamport çekim #1', href: explorerTx('0xd69c803f869ad299b9264fc80ae296a7c1a4be17965e8b072d08c0aed7d303bf') },
    { label: '#4', href: explorerTx('0x46d53a3e7f927a8b954accc83340da242f4628bbaa87b664eb0146d39c4b7cfe') },
  ],
  rotating: [{ label: 'dönen hesap', href: explorerAddress(deployment?.RotatingKeyAccount ?? '0x3f89bad402dec3bb3835ace994564c953927d864') }],
};

function tone(line: string) {
  if (/\bRED\b|REVERT|SPRUNG|!!!|FROZEN|Frozen|refused/i.test(line)) return 'l-red';
  if (/CRACKED|drained|YELLOW|draining/i.test(line)) return 'l-warn';
  if (/SOLVED|mined|done|recovered|accepted|published|claimed/i.test(line)) return 'l-ok';
  if (line.startsWith('$') || line.startsWith('[exit')) return 'l-dim';
  return '';
}

export default function Demo() {
  const s = useKanarya(800);
  const [job, setJob] = useState<Job | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [done, setDone] = useState<Record<string, boolean>>({});
  const logRef = useRef<HTMLPreElement>(null);

  useEffect(() => {
    let stop = false;
    const poll = async () => {
      try {
        const r = await fetch('/api/demo', { cache: 'no-store' });
        const j: Job = await r.json();
        if (stop) return;
        setJob(j);
        if (!j.running && j.code === 0 && j.action) setDone((d) => (d[j.action] ? d : { ...d, [j.action]: true }));
      } catch {}
    };
    poll();
    const id = setInterval(poll, 600);
    return () => { stop = true; clearInterval(id); };
  }, []);
  useEffect(() => { logRef.current?.scrollTo(0, logRef.current.scrollHeight); }, [job?.lines.length]);

  async function run(action: string) {
    setErr(null);
    if (action === 'setup') setDone({});
    const r = await fetch('/api/demo', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ action }) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) setErr(j.error ?? 'bilinmeyen hata');
  }

  const level = s.levels[0] ?? 0;
  const v = s.vault;
  const enabled = !!job?.enabled;
  const busy = !!job?.running;
  const hosted = !enabled && NETWORK === 'testnet';

  return (
    <div className="stack">
      <section className="card">
        <h3 style={{ marginBottom: 10 }}>Canlı demo</h3>
        <h1 style={{ marginBottom: 10 }}>Saldırıyı başlat, alarmı izle.</h1>
        <p className="lead">
          Her adım gerçek bir script çalıştırır ve gerçek işlemler gönderir. Tek ölçek küçültme: laptop kuantum bilgisayarı oynuyor, bu yüzden
          demo cüzdanlarının anahtarları 40-bit. Tam güçteki anahtarlar (tuzaklar, kanaryalar) kırılamaz.
        </p>
      </section>

      {!enabled && (
        <div className="notice">
          <b>Bu senaryo Monad testnet’te oynandı.</b> Her adımın yanında zincirdeki gerçek işlemi açabilirsin; sağdaki göstergeler canlı okunuyor.
          Adımları kendin yeniden oynatmak için (kangaroo çözücü ve MPC töreni yerel çalışır): <span className="mono">./scripts/demo.sh</span>
        </div>
      )}
      {enabled && NETWORK !== 'local' && (
        <div className="notice">
          Panel <b>Monad testnet</b>’i izliyor; göstergeler oradaki gerçek dağıtımın durumu. “Dünyayı kur” sadece yerel zincirde çalışır.
        </div>
      )}
      {err && <div className="notice warn" role="alert"><b>Adım başlatılamadı:</b> {err}</div>}

      <div className="grid">
        <section className={`card ${hosted ? 's8' : 's5'}`}>
          <div className="card-head"><h2>Senaryo</h2><span className="hint">sırayla</span></div>
          <div className="steps">
            {STEPS.map((st, i) => {
              const active = busy && job?.action === st.action;
              const disabled = !enabled || busy || (!!st.localOnly && NETWORK !== 'local');
              return (
                <div key={st.action} className={`step ${active ? 'active' : done[st.action] ? 'done' : ''}`}>
                  <span className="idx">{done[st.action] && !active ? '✓' : i}</span>
                  <div>
                    <div className="t">{st.title}</div>
                    <div className="d">{st.desc}</div>
                    {hosted && (
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px 14px', marginTop: 6 }}>
                        {EVIDENCE[st.action]?.map((e) => (
                          <a key={e.label} className="link" style={{ fontSize: 12.5 }} href={e.href} target="_blank" rel="noreferrer">{e.label} ↗</a>
                        ))}
                      </div>
                    )}
                  </div>
                  {hosted ? (
                    <span className="pill ok">testnet ✓</span>
                  ) : (
                    <button className={st.cls} type="button" disabled={disabled} onClick={() => run(st.action)} aria-busy={active}>
                      {active ? 'Çalışıyor…' : st.btn}
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        </section>

        <section className={`${hosted ? 's4' : 's7'} stack`}>
          <div className="kpis" style={{ gridTemplateColumns: hosted ? '1fr' : 'repeat(3, minmax(0, 1fr))' }}>
            <div className="kpi">
              <span className="label">secp256k1 alarmı</span>
              <span className="value" style={{ fontSize: 22, color: level === 2 ? 'var(--red)' : level === 1 ? 'var(--warn)' : 'var(--ok)' }}>
                {level === 2 ? 'KIRMIZI' : level === 1 ? 'SARI' : 'YOK'}
              </span>
            </div>
            <div className="kpi">
              <span className="label">Kasa</span>
              <span className="value" style={{ fontSize: 22, color: v?.frozen ? 'var(--red)' : undefined }}>{v ? (v.frozen ? 'KİLİTLİ' : 'AÇIK') : '—'}</span>
              <span className="sub">{v ? `${fmt(v.tvl, 3)} MON` : ''}</span>
            </div>
            <div className="kpi">
              <span className="label">Tuzak / kanarya</span>
              <span className="value" style={{ fontSize: 22 }}>{s.trapsTripped.toString()} / {s.canaries.filter((c) => c.claimed).length}</span>
              <span className="sub">tetiklenen / çözülen</span>
            </div>
          </div>
          {!hosted && <div className="card" style={{ padding: 14 }}>
            <div className="card-head" style={{ marginBottom: 10 }}>
              <h2>Çıktı</h2>
              <span className="hint">{busy ? `çalışıyor: ${job?.action}` : job?.action ? `son: ${job.action} · çıkış ${job.code}` : 'henüz adım çalışmadı'}</span>
            </div>
            <pre className="console" ref={logRef} tabIndex={0} aria-label="Script çıktısı">
              {job?.lines.length
                ? job.lines.map((l, i) => <div key={i} className={tone(l)}>{l}</div>)
                : <span className="l-dim">Soldan bir adım seç.</span>}
            </pre>
          </div>}
        </section>
      </div>
    </div>
  );
}

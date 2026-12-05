'use client';
import { useKanarya, type CanaryRow } from '@/lib/useKanarya';
import { fmt, short, addr, deployment, explorerAddress, explorerTx, NETWORK } from '@/lib/chain';

const SCHEMES = [
  { key: 'secp256k1', what: 'Ethereum/Monad cüzdanları' },
  { key: 'P-256', what: 'Passkey, WebAuthn' },
  { key: 'BN254', what: 'zk ispatları, pairing' },
  { key: 'BLS12-381', what: 'Konsensüs imzaları' },
  { key: 'RSA-2048', what: 'Klasik PKI' },
  { key: 'ML-DSA', what: 'Post-kuantum (izleniyor)' },
];
const LEVEL = [
  { label: 'SİNYAL YOK', cls: 'ok' },
  { label: 'SARI', cls: 'warn' },
  { label: 'KIRMIZI', cls: 'red' },
] as const;

const LAYERS = [
  { n: '01', t: 'Kanaryalar', d: 'Sadece kriptografi kırılırsa açılabilen ödüller. Talep, talep edenin adresine bağlı.', c: 'Matematiksel kanıt' },
  { n: '02', t: 'Gizli tuzaklar', d: 'MPC ile üretilmiş, normal cüzdan gibi görünen adresler. Boşaltılırsa alarm.', c: 'Zincirde doğrulanır' },
  { n: '03', t: 'Korunan kasalar', d: 'Alarmı okuyan protokoller: blok başına limit, KIRMIZI’da kilit.', c: 'Abone kontrat' },
  { n: '04', t: 'Anomali oracle’ı', d: 'Uyuyan açık anahtarlı cüzdanlardan toplu boşaltmayı yakalar.', c: 'En fazla SARI' },
  { n: '05', t: 'Dönen anahtarlı hesap', d: 'Her işlemde anahtar değişir; zincirde saldırılacak açık anahtar kalmaz.', c: 'Önleyici' },
];

function Verdict({ levels, unclaimed, block, ok }: { levels: number[]; unclaimed: bigint; block: bigint; ok: boolean }) {
  const worst = Math.max(...levels);
  const redSchemes = levels.map((l, i) => (l === 2 ? SCHEMES[i].key : null)).filter(Boolean);
  const yellowSchemes = levels.map((l, i) => (l === 1 ? SCHEMES[i].key : null)).filter(Boolean);
  const cls = worst === 2 ? 'red' : worst === 1 ? 'warn' : 'ok';
  if (block === 0n) {
    // never claim "no break" before the chain has actually been read
    return (
      <section className="verdict" aria-live="polite">
        <div className="eyebrow">Zincir okunuyor</div>
        <h1>Alarm durumu zincirden okunuyor…</h1>
        <p className="lead">AlarmHub, kanaryalar ve kasa doğrudan Monad {ok ? '' : 'RPC’sinden'} okunuyor; birkaç saniye sürebilir.</p>
      </section>
    );
  }
  return (
    <section className={`verdict ${cls}`} aria-live="polite">
      <div className="eyebrow"><span className="pulse" aria-hidden="true" />{worst === 2 ? 'Kırmızı alarm' : worst === 1 ? 'Sarı alarm' : 'Durum normal'}</div>
      {worst === 2 ? (
        <>
          <h1>{redSchemes.join(', ')} için kırılma kanıtı zincirde.</h1>
          <p className="lead">Bir tuzak ya da tam güçteki bir kanarya, anahtarı bilinmeyen bir adresten harcandı. Alarma abone protokoller normal çekimleri durdurdu; kullanıcılar yalnızca post-kuantum imzayla çıkabilir.</p>
        </>
      ) : worst === 1 ? (
        <>
          <h1>{yellowSchemes.join(', ')} için olağandışı hareket.</h1>
          <p className="lead">İstatistiksel bir sinyal ya da yüksek zorluklu bir kanarya düştü. Bu kesin kanıt değildir: protokoller durmaz, sadece çekim limitleri dörtte bire iner.</p>
        </>
      ) : (
        <>
          <h1>Kanıtlanmış bir kırılma yok.</h1>
          <p className="lead">Tam güçteki kanaryalarda <b className="mono">{fmt(unclaimed)} MON</b> ödül duruyor ve kimse alamadı. Biri bu eğrileri kırabilseydi, ödülü almak bu ekranı anında kırmızıya çevirirdi.</p>
        </>
      )}
      <div className="meta">
        <span>{ok ? <>Son blok <b className="mono">#{block.toString()}</b></> : 'Zincire bağlanılıyor…'}</span>
        <span>Veriler her birkaç saniyede zincirden okunur</span>
      </div>
    </section>
  );
}

function groupCanaries(rows: CanaryRow[]) {
  const by = new Map<number, CanaryRow[]>();
  for (const r of rows) by.set(r.scheme, [...(by.get(r.scheme) ?? []), r]);
  for (const v of by.values()) v.sort((a, b) => a.bits - b.bits);
  return [...by.entries()].sort((a, b) => a[0] - b[0]);
}

export default function Overview() {
  const s = useKanarya(1000);
  const alive = s.canaries.filter((c) => !c.claimed).length;
  const dead = s.canaries.length - alive;
  const v = s.vault;
  const worst = Math.max(...s.levels);
  const limitPct = v && v.baseLimit > 0n ? Number((v.limit * 100n) / v.baseLimit) : 0;
  const contracts = ['AlarmHub', 'Secp256k1Canary', 'HoneypotRegistry', 'GuardedVault', 'AnomalyOracle', 'Bn254Canary', 'P256Canary', 'Bls12381Canary', 'Rsa2048Canary', 'BreakMarketFactory'];

  return (
    <div className="stack">
      {!s.ok && s.error && (
        <div className="notice warn"><b>Zincire ulaşılamıyor.</b> {s.error}</div>
      )}

      <div className="hero">
        <Verdict levels={s.levels} unclaimed={s.unclaimedFull} block={s.block} ok={s.ok} />
        <div className="kpis">
          <div className="kpi wide">
            <span className="label">Kimsenin alamadığı ödül</span>
            <span className="value">{fmt(s.unclaimedFull, 3)}<small>MON</small></span>
            <span className="sub">Tam güçteki kanaryalarda bekleyen ödül: “kanıtlanmış kırılma yok” verisi</span>
          </div>
          <div className="kpi">
            <span className="label">Kanaryalar</span>
            <span className="value">{alive}<small>/ {s.canaries.length} canlı</small></span>
            <span className="sub">{dead} tanesi çözüldü (kademeli)</span>
          </div>
          <div className="kpi">
            <span className="label">Tetiklenen tuzak</span>
            <span className="value" style={{ color: s.trapsTripped > 0n ? 'var(--red)' : undefined }}>{s.trapsTripped.toString()}</span>
            <span className="sub">Gizli liste, zincirde sadece Merkle kökü</span>
          </div>
        </div>
      </div>

      <section className="card">
        <div className="card-head"><h2>Şema bazında alarm durumu</h2><span className="hint">AlarmHub · KIRMIZI kalıcıdır</span></div>
        <div className="schemes">
          {SCHEMES.map((sc, i) => {
            const l = LEVEL[s.levels[i] ?? 0];
            return (
              <div key={sc.key} className={`scheme ${l.cls === 'ok' ? '' : l.cls}`}>
                <span className="name">{sc.key}</span>
                <span className={`pill ${l.cls}`}>{l.label}</span>
                <span className="what">{sc.what}</span>
              </div>
            );
          })}
        </div>
      </section>

      <div className="grid">
        <section className="card s8">
          <div className="card-head"><h2>Barometre</h2><span className="hint">Zorluk arttıkça ödül büyür · çubuk: anahtar gücü</span></div>
          {s.canaries.length === 0 ? (
            <p className="empty">{s.ok ? 'Bu dağıtımda henüz kanarya yok.' : 'Yükleniyor…'}</p>
          ) : (
            <div className="ladder">
              {groupCanaries(s.canaries).map(([scheme, rows]) => (
                <div key={scheme}>
                  <div className="group-title">{SCHEMES[scheme]?.key}</div>
                  {rows.map((c) => {
                    const full = c.scheme === 4 ? 2048 : 256;
                    return (
                      <div className="rung" key={`${c.contract}-${c.id}`}>
                        <span className="bits"><b>{c.bits}</b>-bit {c.fullStrength ? <span className="faint">tam</span> : <span className="faint">kademeli</span>}</span>
                        <div className={`track ${c.claimed ? 'dead' : ''}`}><span style={{ width: `${Math.min(100, (c.bits / full) * 100)}%` }} /></div>
                        <span className="bounty">{c.claimed ? '—' : `${fmt(c.bounty, 3)} MON`}</span>
                        <span className="status">
                          {c.claimed ? <span className={`pill ${c.fullStrength ? 'red' : 'dead'}`}>ÇÖZÜLDÜ</span> : <span className="pill ok">YAŞIYOR</span>}
                        </span>
                      </div>
                    );
                  })}
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="card s4">
          <div className="card-head"><h2>Korunan kasa</h2><span className="hint">GuardedVault</span></div>
          {v ? (
            <div className="stack">
              <div className="row between">
                <span className={`pill ${v.frozen ? 'red' : worst === 1 ? 'warn' : 'ok'}`}>{v.frozen ? 'KİLİTLİ' : worst === 1 ? 'KISITLI' : 'AÇIK'}</span>
                <span className="mono" style={{ fontSize: 22, fontWeight: 750 }}>{fmt(v.tvl, 3)} <span className="muted" style={{ fontSize: 13 }}>MON</span></span>
              </div>
              <div className={`meter ${v.frozen ? 'red' : worst === 1 ? 'warn' : ''}`}>
                <div className="row between" style={{ fontSize: 12.5 }}><span className="muted">Blok başına çekim limiti</span><span className="mono">%{limitPct}</span></div>
                <div className="bar"><span style={{ width: `${limitPct}%` }} /></div>
              </div>
              <dl className="kv">
                <dt>Şu anki limit</dt><dd>{fmt(v.limit, 4)} MON</dd>
                <dt>Normal limit</dt><dd>{fmt(v.baseLimit, 4)} MON</dd>
              </dl>
              <p className="muted" style={{ fontSize: 13 }}>
                {v.frozen
                  ? 'ECDSA ile çekim kapalı. Sahipler önceden kayıtlı Lamport (post-kuantum) anahtarıyla çıkabilir; çalınan bir ECDSA anahtarı işe yaramaz.'
                  : 'Saldırgan tek blokta kasayı boşaltamaz: limit sonraki blokta alarmın kilitlemesine zaman kazandırır.'}
              </p>
            </div>
          ) : (
            <p className="empty">Kasa bulunamadı.</p>
          )}
        </section>

        <section className="card s7">
          <div className="card-head"><h2>Zincir olayları</h2><span className="hint">son olaylar en üstte</span></div>
          <div className="feed">
            {s.feed.length === 0 && <p className="empty">{s.feedSyncing || !s.ok ? 'Zincir geçmişi taranıyor…' : 'Henüz olay yok.'}</p>}
            {s.feed.map((f, i) => {
              const href = explorerTx(f.tx);
              const body = (
                <>
                  <span className="blk">#{f.block.toString()}</span>
                  <span className="kind">{f.kind}</span>
                  <span>{f.text}</span>
                </>
              );
              return href ? (
                <a key={i} className={`ev ${f.tone}`} href={href} target="_blank" rel="noreferrer">{body}</a>
              ) : (
                <div key={i} className={`ev ${f.tone}`}>{body}</div>
              );
            })}
          </div>
        </section>

        <section className="card s5">
          <div className="card-head"><h2>Kontratlar</h2><span className="hint">{NETWORK === 'testnet' ? 'Monad testnet · MonadVision' : 'yerel zincir'}</span></div>
          <div className="table-wrap">
            <table>
              <tbody>
                {contracts.filter((c) => addr(c)).map((c) => {
                  const a = addr(c)!;
                  const href = explorerAddress(a);
                  return (
                    <tr key={c}>
                      <td>{c}</td>
                      <td className="num">{href ? <a className="link" href={href} target="_blank" rel="noreferrer">{short(a)}</a> : short(a)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {deployment?.deployBlock && <p className="faint" style={{ fontSize: 12, marginTop: 10 }}>Dağıtım bloğu #{deployment.deployBlock}</p>}
        </section>
      </div>

      <section className="card">
        <div className="card-head"><h2>Nasıl çalışır</h2><span className="hint">KIRMIZI’yı sadece kriptografik kanıt sunan katmanlar verebilir</span></div>
        <div className="layers">
          {LAYERS.map((l) => (
            <div className="layer" key={l.n}>
              <span className="n">{l.n}</span>
              <span className="t">{l.t}</span>
              <span className="d">{l.d}</span>
              <span className="c"><span className="pill info">{l.c}</span></span>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}

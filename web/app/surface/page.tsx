import { exposure } from '@/lib/chain';

type Row = { address: string; balance: string; nonce: number };

export default function Surface() {
  const e = exposure as
    | { network: string; block: string; measuredAt: string; blocksScanned: number; txsScanned: number; sampled: number; exposedShare: number; exposedMON: string; totalSampledMON: string; top: Row[] }
    | null;

  return (
    <div className="stack">
      <section className="card">
        <h3 style={{ marginBottom: 10 }}>Saldırı yüzeyi</h3>
        <h1 style={{ marginBottom: 10 }}>Açık anahtarı zincirde duran para</h1>
        <p className="lead">
          Bir cüzdan tek bir işlem imzaladığı anda açık anahtarı zincire yazılır. secp256k1’i kırabilen biri için bu cüzdanlar
          “bekleyen bakiye” hedefidir: zaman sınırı yok, sessizce çalınabilir. Bu sayfa Monad mainnet’ten alınmış bir örneklemi gösterir.
        </p>
      </section>

      {!e ? (
        <div className="notice">Henüz ölçüm yok. <span className="mono">NETWORK=mainnet node scripts/exposure/exposure.mjs</span> ile üretilir.</div>
      ) : (
        <>
          <div className="grid">
            <section className="card s5">
              <span className="muted" style={{ fontSize: 13 }}>Örneklemdeki MON’un açık anahtarlı hesaplardaki payı</span>
              <div className="big" style={{ color: 'var(--red)', margin: '10px 0 6px' }}>%{(e.exposedShare * 100).toFixed(1)}</div>
              <p className="muted" style={{ fontSize: 13.5 }}>
                {Number(e.exposedMON).toLocaleString('tr-TR', { maximumFractionDigits: 0 })} / {Number(e.totalSampledMON).toLocaleString('tr-TR', { maximumFractionDigits: 0 })} MON
              </p>
            </section>
            <section className="card s7">
              <h2 style={{ marginBottom: 12 }}>Ölçüm</h2>
              <dl className="kv">
                <dt>Ağ</dt><dd>Monad {e.network}</dd>
                <dt>Blok</dt><dd>#{e.block}</dd>
                <dt>Tarih</dt><dd>{e.measuredAt?.slice(0, 10)}</dd>
                <dt>Taranan blok / işlem</dt><dd>{e.blocksScanned} / {e.txsScanned.toLocaleString('tr-TR')}</dd>
                <dt>Örneklem</dt><dd>en büyük {e.sampled} EOA</dd>
              </dl>
            </section>
          </div>

          <div className="notice warn">
            <b>Bu sayı nasıl okunmalı?</b> Örneklem, son bloklarda işlem yapan adreslerden oluşuyor; işlem gönderen her adresin açık anahtarı
            zaten görünür olduğu için oran yukarı yönlü taraflıdır. Doğru okuma: <b>Monad’da hareket eden paranın tamamına yakını açık anahtarların
            arkasında</b>. Zincir geneli bir sayım değildir. Karşılaştırma: “Quantum Horizon” çalışması (arXiv 2606.14484) Ethereum’da ether’ın
            %50–65’inin açık anahtarlı hesaplarda olduğunu tahmin ediyor.
          </div>

          <section className="card">
            <div className="card-head"><h2>En büyük hesaplar</h2><span className="hint">kontratlar, 7702 hesapları ve precompile’lar hariç</span></div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>#</th><th>Adres</th><th className="num">Bakiye (MON)</th><th className="num">Nonce</th><th>Açık anahtar</th></tr>
                </thead>
                <tbody>
                  {e.top.slice(0, 20).map((r, i) => (
                    <tr key={r.address}>
                      <td className="mono faint">{i + 1}</td>
                      <td className="mono">{r.address.slice(0, 10)}…{r.address.slice(-8)}</td>
                      <td className="num">{Number(r.balance).toLocaleString('tr-TR', { maximumFractionDigits: 0 })}</td>
                      <td className="num">{r.nonce}</td>
                      <td>{r.nonce > 0 ? <span className="pill red">AÇIKTA</span> : <span className="pill ok">GİZLİ</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="card">
            <h2 style={{ marginBottom: 8 }}>KANARYA’nın cevabı</h2>
            <p className="muted">
              Sessiz bir saldırganı yakalayamayız ama ona çalacak bir şey bırakmayabiliriz. <b style={{ color: 'var(--text)' }}>Dönen anahtarlı hesap</b> her
              işlemde imza anahtarını değiştirir: açığa çıkan anahtar aynı işlemde emekliye ayrılır, zincirde saldırılacak canlı bir açık anahtar kalmaz.
            </p>
          </section>
        </>
      )}
    </div>
  );
}

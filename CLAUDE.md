# KANARYA — Monad için Kriptografik Kırılma Alarmı

> Bu dosya Claude Code için proje özetidir. Kodlamaya başlamadan önce tamamını oku.
> Hackathon: Monad blokzincir hackathonu, 5 Aralık 2026. Takım: ArfDev.
> Dil: Bu doküman Türkçe; kod, yorumlar, commit mesajları ve README İngilizce olsun.

---

## 0. Tek cümlede proje

Zincire, ancak bir şifreleme **gerçekten kırılırsa** açılabilecek ödüller (kanaryalar) ve gerçek cüzdanlardan ayırt edilemeyen tuzaklar kuruyoruz. Biri kırarsa alarm aynı blokta çalıyor, bağlı protokoller kendini kilitliyor. Kimse kırmadıysa, kimsenin alamadığı ödül "kanıtlanmış kırılma yok" verisi olarak duruyor. Ayrıca her işlemde anahtar değiştiren bir hesapla, gizli saldırgana **çalacak bir şey bırakmıyoruz**.

**Pitch cümlesi:** "Kırıldı mı sorusunun cevabı artık bir tweet değil, Monad'daki bir kontrat."

---

## 1. Neden bu proje? (bağlam, pitch için)

- 2 Aralık 2026: NSA, CISA ve Beyaz Saray ONCD ortak açıklama yaptı. ABD'li AI şirketleri bazı kriptografik sistemleri etkileyen keşifleri **gizlice** bildirdi. Algoritma adı verilmedi. P-384/P-521 dışındaki eliptik eğrilerin envantere alınması istendi.
- 30 Kasım 2026: Anthropic, ML-KEM/ML-DSA'nın dayandığı yapılandırılmış lattice problemleri için quasi-polinom kuantum algoritması yayımladı. Pratik tehdit değil ("galactic" kaynak), ama lattice'lere uzun vadeli güveni düşürdü.
- 3 Aralık 2026: Justin Drake (Ethereum Foundation), secp256k1'in artık "koşulsuz güvenli" olmadığını; BLS12-381 ve BN254'ün pairing yapısı yüzünden "daha da açıkta" olduğunu yazdı (spekülatif tahmin). Coinbase'den Yehuda Lindell buna "çok kötü bir yorum" dedi, kırılma kanıtı yok.
- Kripto piyasası Perşembe günü ~200 milyar dolar kaybetti (Reuters). Ortada kanıt değil, söylenti vardı.
- **Monad'ın resmi post-kuantum yol haritası** (monad.xyz/blog/post-quantum-roadmap): P0 cüzdanlar (Flexible and Upgradeable Account Authentication MIP taslağı; secp256k1, P-256, Ed25519, ML-DSA), P1 konsensüs (BLS12-381 → Quantum Cadence), P2 staking, P3 EVM kriptografisi (ecrecover, P-256, BN254/BLS12-381, KZG), P4 ispat altyapısı, P5 şifreli mempool (BTX). **Yol haritasında acil durum önlemi, kanarya, kırılma tespiti ya da açıkta kalan hesapların dondurulması yok.** Biz bu boşluğu dolduruyoruz.
- Ether'ın %50–65'i anahtarı açığa çıkmış hesaplarda duruyor ("Quantum Horizon", arXiv 2606.14484). Monad aynı hesap modelini kullanıyor, yani durum benzer.
- Google (Mart 2026): Önceden hazırlanmış durumdan başlayan bir kuantum saldırısı, açık anahtar öğrenildikten ~9–12 dakika sonra özel anahtarı bulabilir. Monad'ın blok süresi 300 ms, kesinliği 600 ms. Harcama anı saldırısına karşı yaklaşık 1000 kat güvenlik payı var.

---

## 2. Sistem mimarisi — 5 katman

| # | Bileşen | Neyi yakalar / ne yapar | Kesinlik |
|---|---|---|---|
| 1 | **Kanaryalar** (ödüllü bulmacalar) | Keşfini kanıtlamak isteyen araştırmacılar, kademeli saldırı ilerlemesi | Matematiksel kanıt |
| 2 | **Gizli tuzaklar** (honeypot) | Sessizce çalmaya başlayan saldırgan | Zincirde doğrulanır |
| 3 | **Kurumsal nöbetçiler** | Büyük hazinelere saldırı ve klasik anahtar hırsızlığı (Bybit tipi) | Zincirde doğrulanır |
| 4 | **Anomali oracle'ı** | Uyuyan açık anahtarlı cüzdanlardan toplu boşaltma | Olasılık; teminat + itiraz |
| 5 | **Dönen anahtarlı hesap** | Gizli saldırgana hedef bırakmaz (bekleyen bakiye saldırısını imkânsız kılar) | Önleyici |

Merkezde **AlarmHub** var: her şema için seviye (NONE / YELLOW / RED). Kırmızı alarmı (RED) sadece 1. ve 2. katman verebilir, çünkü ikisi de kriptografik kanıt sunuyor. 4. katman yalnızca sarı alarm (YELLOW) verebilir; bu, sahte alarmla protokolleri durdurmaya (griefing) karşı koruma sağlar.

Abone kontratlar (ör. `GuardedVault`) alarmı okur. Ayrıca **blok başına çekim limiti** uygular; böylece saldırgan tek blokta her şeyi boşaltamaz ve bir sonraki blokta alarm kilitler.

---

## 3. Monad'a özgü teknik bilgiler (kodlamadan önce docs.monad.xyz'den DOĞRULA)

- **Precompile'lar** (docs.monad.xyz/developer-essentials/precompiles): Fusaka'ya kadar tüm Ethereum precompile'ları + Monad'a özgü olanlar:
  - `0x01` ecRecover (6000 gas, Ethereum'a göre yeniden fiyatlandırılmış)
  - `0x05` modexp
  - `0x06` BN254 ecAdd (300), `0x07` BN254 ecMul (30,000), `0x08` BN254 ecPairing (225,000)
  - `0x0b` bls12_g1_add, `0x0c` bls12_g1_msm, `0x0d` g2_add, `0x0e` g2_msm, `0x0f` bls12_pairing_check, `0x10` bls12_map_fp_to_g1, `0x11` map_fp2_to_g2 (EIP-2537)
  - `0x0100` P-256 verify (EIP-7951, arayüzü RIP-7212 ile aynı)
  - `0x1000` staking, `0x1001` reserve balance (Monad'a özgü)
- **Ağ bilgileri:** Testnet chain ID ve RPC'yi `docs.monad.xyz/developer-essentials/network-information` adresinden al. Muhtemelen testnet chain ID 10143, RPC `https://testnet-rpc.monad.xyz`. **Doğrula, varsayma.**
- **Gas:** Monad, kullanılan gas'ı değil **gas limitini** ücretlendirir. Script'lerde gas limitini mantıklı değerlerde açıkça belirle.
- **Diğer farklar:** Asenkron execution, reserve balance kuralları, kontrat boyutu limiti ve işlem boyutu limiti. Lamport imzaları büyük calldata gerektirdiği için limitleri dokümandan kontrol et.
- **Araç:** Foundry (forge/cast/anvil). Önce lokal anvil'de test et, sonra Monad testnet'e deploy et.


### 3.1 Doğrulanan bilgiler ve farklar (2026-12-05, Claude Code)

Ayrıntılar: `docs/monad-verification.md`.
- **Testnet doğrulandı:** chain ID **10143**, RPC `https://testnet-rpc.monad.xyz` (WSS aynı host, 20 istek/sn), faucet `https://faucet.monad.xyz`, explorer `testnet.monadvision.com` / `testnet.monadscan.com`. Testnet 2025-12-16'da genesis'ten sıfırlanmış. Mainnet chain ID 143.
- **Precompile'lar canlı testnet'te `eth_call` ile denendi:** 0x01, 0x05 (RSA-2048 boyutunda dahil), 0x06, 0x07, 0x0b ve 0x0100 beklenen sonucu verdi. P-256 (0x0100) girdi tam 160 bayt; geçerliyse `…01`, değilse **boş** döner; gas 6900.
- **Gas:** limit ücretlendirilir (doğru). Blok gas limiti 150M, işlem gas limiti 30M, min base fee 100 MON-gwei. Cold erişim Ethereum'dan pahalı (cold SLOAD 8100); `transfer`'ın 2300 stipend'i yetmez.
- **Δ Kontrat boyutu:** 128 KB (initcode 256 KB). Ethereum'un 24 KB limitinden çok büyük.
- **Δ İşlem boyutu limiti dokümanda YOK.** Lamport yollarımız ~16.6 KB calldata taşıyor (imza + açık anahtarın açılmayan yarısı; 24 KB yerine 16 KB).
- **Kesinlik:** 2 slot = 600 ms (spekülatif 1 slot). Blok 300 ms. `TIMESTAMP` 1 sn çözünürlüklü.
- **EIP-7702** destekleniyor (delegasyonlu EOA 10 MON altına inemez). Blob (tip 3) işlemleri yok. Global mempool yok.
- **0x1000 staking precompile'ı** tüm stake edilmiş MON'u tutar ve kodu yoktur; bakiye taramalarında hariç tutulmalı (exposure script'inde yapıldı).
- **Anvil (lokal):** prague hardfork'ta P-256 precompile'ı yok; `P256Canary` OZ `P256.verify` kullandığı için Solidity fallback ile çalışıyor.
- **Pitch kaynakları kontrol edildi** (`docs/pitch-notes.md`): Google "9–12 dk" rakamı kaynakta bulunamadı (Monad yol haritası Google'dan "18 veya 23 dakika" diye alıntılıyor); Lindell alıntısı bulunamadı; "galactic" ifadesi Anthropic'e değil CIRG'ye ait; Tree-BTE "LWE tabanlı" değil, LWE ile kurulabilir ama DDH ile uygulanmış.

---

## 4. Kontratlar — detaylı spesifikasyon

Klasör: `contracts/src/`. Solidity ^0.8.24. OpenZeppelin (MerkleProof, ReentrancyGuard, Ownable) kullanılabilir.

### 4.1 `AlarmHub.sol` (P0)

```solidity
enum Scheme { SECP256K1, P256, BN254, BLS12_381, RSA2048, ML_DSA }
enum Level  { NONE, YELLOW, RED }

event AlarmRaised(Scheme indexed scheme, Level level, address indexed source, bytes32 evidence);

function level(Scheme s) external view returns (Level);
function raise(Scheme s, Level l, bytes32 evidence) external; // sadece yetkili kaynaklar
function setSource(address src, bool allowedRed) external;   // onlyOwner (MVP); üretimde timelock'lu yönetim
function demoReset(Scheme s) external;                        // sadece demoMode==true iken; üretimde YOK
```

Kurallar:
- RED kalıcıdır (sticky). Seviye sadece yükselebilir, düşmez (demoReset hariç).
- `allowedRed == false` olan kaynak (anomali oracle'ı) en fazla YELLOW verebilir.
- Abone kontratlar için `IAlarmConsumer` yardımcıları ekle: `modifier whenNotRed(Scheme s)` ve `function limitFactor(Scheme s) view returns (uint)` (NONE → 1x, YELLOW → 1/4x, RED → 0).

### 4.2 Kanaryalar (P0: secp256k1; P1: BN254, RSA; P2: P-256, BLS)

Ortak taban `CanaryBase.sol`:
```solidity
struct Canary { Scheme scheme; uint16 bits; uint256 bounty; bool claimed; bytes pubKey; }
event CanaryCreated(uint256 indexed id, Scheme scheme, uint16 bits, uint256 bounty);
event CanaryDied(uint256 indexed id, Scheme scheme, uint16 bits, address claimer);
function fund(uint256 id) external payable; // herkes ödül havuzuna para ekleyebilir
```
- **Ödül talebi her zaman talep edenin adresine bağlıdır.** Böylece mempool'da çözümü kopyalayıp öne geçmek (front-run) imkânsız olur.
- **Tam güçteki (256-bit) kanarya ölürse** AlarmHub'a `RED` gönderilir.
- **Kademeli (zorluğu düşürülmüş) bir kanarya ölürse** sadece olay (event) yayımlanır ve barometre güncellenir. Bunlar ilerleme ölçümüdür, alarm değildir. Eşik değerleri yapılandırılabilir olsun (ör. ≥ 160-bit aralık ölürse YELLOW).

**a) `Secp256k1Canary` (P0)**
- Kanarya = `address canaryAddr = address(uint160(uint256(keccak256(P.x || P.y))))`.
- Talep: `claim(id, v, r, s)`. digest = `keccak256(abi.encode("KANARYA_CLAIM", block.chainid, address(this), id, msg.sender))`. Şart: `ecrecover(digest, v, r, s) == canaryAddr`. İmza talep edenin adresini içerdiği için front-run edilemez.
- **Anahtar üretimi (tam güç):** Açık bir tohumdan try-and-increment hash-to-curve: `x = keccak(seed, i) mod p` değerini, `x³+7` kare kalan olana kadar artır. Kimse k'yı bilmiyor. Off-chain script üretir; kontrat `P`'nin eğri üzerinde olduğunu ve `x`'in tohumdan türetildiğini mulmod ile doğrular.
- **Kademeli kanarya (demo için):** k ∈ [0, 2^n). Üretimde k'yı tek kişi bilmesin diye çok taraflı toplam kullanılır: her katılımcı k_i'yi küçük aralıktan seçer, P = ΣP_i. **MVP'de** deploy eden kişi k'yı bilir ve bu README'de açıkça "DEMO ONLY" olarak yazılır.
- **Canlı demo:** 36–44 bit arası bir kanarya, Pollard kangaroo ile laptopta 20 saniyenin altında çözülmeli. Bit sayısını benchmark ederek seç (`scripts/kangaroo/` — Python + coincurve ya da Rust).

**b) `Bn254Canary` (P1)** — Schnorr bilgi kanıtı
- G1 üreteci (1,2), grup mertebesi n = `21888242871839275222246405745257275088548364400416034343698204186575808495617`.
- Talep: `claim(id, R, s)`. c = `uint256(keccak256(R, P, msg.sender, chainid, id)) mod n`. Şart: `ecMul(G, s) == ecAdd(R, ecMul(P, c))` (0x07 ve 0x06 precompile'ları).
- Anahtar üretimi: hash-to-curve (try-and-increment, y² = x³ + 3).

**c) `Rsa2048Canary` (P1)**
- N = ünlü **RSA-2048 meydan okuma sayısı** (617 basamak). Wikipedia "RSA numbers" sayfasından al ve basamak sayısını doğrula. **Sayıyı uydurma.**
- İki adımlı commit-reveal:
  1. `commit(keccak256(p, msg.sender, salt))`
  2. En az 1 blok sonra `reveal(p, salt)`
- Doğrulama: `1 < p < N` ve `N mod p == 0`. modexp precompile (0x05) ile `modexp(N, 1, p)` çağrılır ve sonuç 0 olmalı. Tek bir çarpan yeter.

**d) `P256Canary` (P2)**: 0x0100 precompile. Girdi: hash‖r‖s‖x‖y. digest secp256k1'deki gibi msg.sender'a bağlı.

**e) `Bls12381Canary` (P2)**: Schnorr, 0x0b/0x0c ile. Anahtar zincir üstünde `map_fp_to_g1(hashToField(seed))` ile üretilebilir, böylece "kimse k'yı bilmiyor" tamamen zincirde doğrulanır. EIP-2537 kodlamasına dikkat: alan elemanı 64 bayt (soldan sıfır dolgulu), G1 noktası 128 bayt. Cofactor temizleme davranışını EIP-2537'den kontrol et.

### 4.3 `HoneypotRegistry.sol` (P0) — Gizli tuzaklar

```solidity
bytes32 public root; // tuzak listesinin Merkle kökü; adresler yayımlanmaz
// leaf = keccak256(bytes.concat(keccak256(abi.encode(addr, token, minBalance, salt))))  (OZ çift hash)
function trip(address addr, address token, uint256 minBalance, bytes32 salt, bytes32[] calldata proof) external;
event HoneypotTripped(address indexed addr, address token, uint256 balanceNow);
```
`trip` şunları kontrol eder:
1. Merkle kanıtı geçerli mi?
2. Tuzak tetiklendi mi? Aşağıdakilerden **biri** doğruysa tetiklenmiştir:
   - `token == address(0)` ise `addr.balance < minBalance`
   - Değilse `IERC20(token).balanceOf(addr) < minBalance`
   - `addr.code.length > 0` (EIP-7702 yetki devri yapılmış, bu da imza gerektirir)

Tetiklendiyse `AlarmHub.raise(SECP256K1, RED, keccak(leaf))` çağrılır. **`trip`'i herkes çağırabilir**; kontrat bildirene değil, kanıta güvenir.

- `salt` sayesinde saldırgan bildiği adresleri köke karşı deneyerek tuzakları tespit edemez.
- Kök güncellemesi: MVP'de onlyOwner. Üretimde timelock ve çoklu imza.
- **Tören (üretim tasarımı, README'de anlat):** Anahtar DKG ile üretilir. Tuzak cüzdan, threshold ECDSA (ör. tss-lib) ile birkaç gerçekçi işlem imzalar; böylece açık anahtarı görünür olur ve normal bir kullanıcı gibi görünür. Ardından **tüm katılımcılar anahtar parçalarını siler.** Tek bir dürüst silme yeterlidir ("N kişiden 1'i dürüst" modeli, Zcash/KZG törenleri gibi). Bundan sonra cüzdandan para çıkarmanın tek yolu kriptografiyi kırmaktır.
- **MVP töreni:** `scripts/ceremony/` — 3 parçalı toplamsal paylaşım simülasyonu. Anahtarı yeniden birleştir, 2 işlem imzala, parçaları sil. Demo için anahtar `demo-keys/` içinde **SIMULATION** etiketiyle tutulur (saldırgan script'i kullanacak). Bunu README'de dürüstçe yaz.
- Tuzaklar farklı kaynaklardan ve farklı zamanlarda fonlanır, böylece zincirde gruplanamazlar. Tuzak, bekletilen sermaye değer kazansın diye likit staking tokeni tutabilir.

### 4.4 `GuardedVault.sol` (P0) — Örnek abone protokol

- MON ve ERC20 yatırma/çekme.
- **Blok başına çekim limiti:** `perBlockLimit × hub.limitFactor(SECP256K1)`. Blok başına toplamı tutmak için `block.number` ile eşlenmiş bir mapping kullan.
- `RED` durumunda normal çekim **revert** eder. Sadece `withdrawPQ` çalışır (bkz. 4.5'teki Lamport modu; MVP'de ister basit bir "acil durum, sadece önceden kayıtlı PQ anahtarı" yolu ister Lamport doğrulaması).
- Olaylar: `Frozen(Scheme)`, `LimitApplied`.

### 4.5 `RotatingKeyAccount.sol` (P1) — Çalınacak bir şey bırakmayan hesap

```solidity
address public signer;     // şu anki imza adresi; adres = keccak(pubkey) olduğundan pubkey açığa çıkmaz
uint256 public nonce;
bytes32 public pqKeyHash;  // önceden kayıtlı Lamport açık anahtarının hash'i (PQ modu için)
mapping(address => bool) public usedSigner;

function execute(address target, uint256 value, bytes calldata data, address nextSigner, bytes calldata sig) external;
// digest = keccak256(abi.encode(block.chainid, address(this), nonce, target, value, keccak256(data), nextSigner))
// şart: ecrecover(digest, sig) == signer; !usedSigner[nextSigner]
// sonra: usedSigner[signer]=true; signer=nextSigner; nonce++; çağrıyı yap
// AlarmHub.level(SECP256K1)==RED ise: ek olarak executePQ yolu zorunlu (Lamport)
```
- Anahtarlar tek bir tohumdan HD türetilir (`m/44'/60'/0'/0/i`), kullanıcı hiçbir şey hissetmez.
- **Neden çalışıyor:** İmza açık anahtarı ancak işlem sırasında açığa çıkarır. Aynı işlemde imzalayıcı değişir, yani açığa çıkan anahtar artık işe yaramaz. Zincirde canlı bir açık anahtar hiç durmadığından **bekleyen bakiye saldırısı imkânsız** olur. Harcama anı saldırısı içinse saniyenin altında kırmak gerekir; Monad'ın BTX şifreli mempool'u açılınca bu süre neredeyse sıfıra iner.
- **Bilinen sınır:** Gas'ı ödeyen relayer EOA'nın anahtarı açıktadır, ama o EOA'da sadece gas parası olur. MVP'de herhangi bir relayer EOA kullanılır; üretimde 4337 bundler.
- **Lamport PQ modu (P2):** Lamport imzası Keccak üzerinedir: 256×2 gizli anahtar, açık anahtar = her birinin hash'i. Doğrulama 256 keccak gerektirir. Her kullanımda `pqKeyHash` yeni anahtarın hash'ine döner, çünkü Lamport tek kullanımlıktır. Calldata ~8 KB imza + ~16 KB açık anahtar tutar; Monad'ın işlem boyutu limitini kontrol et. Yer daralırsa WOTS+ kullan.

### 4.6 `AnomalyOracle.sol` (P2, ancak zaman kalırsa)
- Belirli aralıklarla "uyuyan, açık anahtarlı EOA'lar ve bakiyeleri" listesinin Merkle kökü yayımlanır. Yayımlayan teminat (bond) yatırır ve bir itiraz süresi işler (optimistic).
- Alarm: "Bu listedeki N adresin bakiyesi son K blokta düştü" + her biri için Merkle kanıtı. Kontrat bakiyeleri kendisi okur. Eşik aşılırsa **sadece YELLOW** verilir.

### 4.7 Kırılma tahmin piyasası (P2 / sadece tasarım slaydı)
"X eğrisi T tarihine kadar kırılır mı?" sorusu için ikili bir piyasa. **Sonuç kaynağı Kanarya kontratıdır.** Amaç, bu bilgiye sahip olanların bilgiyi açıklamadan fiyat sinyali üretmesi.

---

## 5. Off-chain bileşenler

```
/contracts        Foundry projesi (src/, test/, script/)
/scripts
  /keygen         hash-to-curve kanarya anahtar üretimi (secp256k1, BN254, P-256)
  /kangaroo       Pollard kangaroo çözücü (canlı demo için)
  /ceremony       tuzak töreni simülasyonu (3 parça → 2 işlem → silme)
  /attacker       DEMO saldırgan: 5 açık anahtarlı cüzdanı sırayla boşaltır (biri tuzak)
  /watcher        tuzak bakiyelerini izler, düşüşte trip() çağırır (Node.js + viem)
  /exposure       Monad'da açık anahtarlı EOA'lardaki MON oranını ölçer
/web              Next.js + viem + wagmi panel
/docs             MIP-taslağı.md, pitch-notları.md
```

**Watcher:** Tuzak listesini (gizli, `.env` veya şifreli dosya) bilir. Her blokta bakiyeleri okur ve düşüş görürse `trip` gönderir. Monad'ın 300 ms'lik bloklarına uygun olarak WebSocket ile `newHeads` aboneliği kullan.

**Exposure ölçümü:** Bir EOA'nın `nonce > 0` olması, en az bir işlem imzaladığı ve dolayısıyla açık anahtarının ortaya çıktığı anlamına gelir. En büyük N MON sahibi için `eth_getTransactionCount` ve `eth_getBalance` sorgulanır; "değerin %X'i açık anahtarlı hesaplarda" metriği hesaplanır. Yöntemin bir örneklem olduğunu panelde belirt.

**Panel (`/web`) sayfaları:**
1. **Barometre:** Her şema ve zorluk seviyesi için kanarya durumu (yaşıyor/öldü), ödül tutarı ve "kimsenin alamadığı toplam ödül".
2. **Alarm durumu:** AlarmHub seviyeleri ve son olaylar.
3. **Saldırı yüzeyi:** Açık anahtarlı değerin yüzdesi.
4. **Demo kontrolü:** Saldırganı başlat, kanaryayı canlı çöz, kasa durumunu göster.

---

## 6. Demo senaryosu (3 dakika)

1. **Sorun (30 sn):** 200 milyar dolarlık düşüş. Uzmanlar birbirleriyle çelişiyor, kimsenin elinde kanıt yok.
2. **Kanarya (45 sn):** Panelde barometre görünüyor. 40-bit'lik kademeli kanarya canlı olarak kangaroo ile çözülüyor. Ödül talep ediliyor ve `CanaryDied` olayı panele düşüyor. Tam güçteki kanarya hâlâ yaşıyor: "kanıtlanmış kırılma yok."
3. **Gizli saldırgan (60 sn):** Saldırgan script'i (SIMULATION etiketli) açık anahtarlı 5 cüzdanı sırayla boşaltıyor. 3. cüzdan bir tuzak çıkıyor. Watcher `trip` çağırıyor, AlarmHub RED oluyor ve GuardedVault aynı ya da bir sonraki blokta kilitleniyor. Saldırganın kasadan çekmeye çalıştığı işlem revert ediyor. Mesaj: "İki cüzdan aldı, kasayı alamadı."
4. **Önleme (30 sn):** RotatingKeyAccount ile bir işlem yapılıyor. Zincirde canlı bir açık anahtar olmadığı gösteriliyor.
5. **Kapanış (15 sn):** Monad'ın yol haritasındaki boşluk ve bir sonraki adım olarak MIP taslağı (alarm durumunda Flexible Auth'un ek bir PQ faktörü zorunlu kılması).

---

## 7. Öncelik sırası (zaman bitmeden demo çalışsın)

**P0 — demo için şart (önce bunlar):**
1. `AlarmHub` + testler
2. `Secp256k1Canary` (imza ile talep) + hash-to-curve keygen + kademeli demo kanaryası + kangaroo çözücü
3. `HoneypotRegistry` + tören simülasyonu + watcher
4. `GuardedVault` (blok başına limit + RED'de kilit)
5. Saldırgan script'i + uçtan uca demo script'i (`scripts/demo.sh`)
6. Minimal panel: barometre + alarm durumu + kasa durumu

**P1:** `RotatingKeyAccount`, `Bn254Canary`, `Rsa2048Canary`, exposure ölçümü ve paneldeki yüzey sayfası.

**P2:** `P256Canary`, `Bls12381Canary`, Lamport PQ modu, `AnomalyOracle`, tahmin piyasası, `docs/MIP-taslagi.md`.

**Takım dağılımı önerisi:** (1) Kontratlar ve testler, (2) script'ler (keygen/kangaroo/tören/watcher/saldırgan), (3) panel, (4) pitch, slaytlar ve MIP taslağı.

---

## 8. Güvenlik ve kalite kuralları

- Her kanarya talebi `msg.sender`, `chainid` ve kontrat adresine bağlı olmalı. Bağlanamayan durumlarda (RSA) commit-reveal kullan.
- Replay koruması: chainid, kontrat adresi ve nonce digest'e dahil edilmeli.
- Ödül ödemelerinde checks-effects-interactions sırası ve ReentrancyGuard kullan.
- RED kalıcıdır; `demoReset` sadece `demoMode` açıkken çalışır ve README'de büyük harflerle uyarı olarak yazılır.
- Her kontrat için Foundry testleri olmalı: geçerli ve geçersiz talep, front-run denemesi (başka bir msg.sender aynı imzayla), tuzak tetikleme/tetiklememe, limitler.
- Demo anahtarları sadece `demo-keys/` içinde ve `.gitignore` ile repoya girmeyecek şekilde tutulur. Gerçek bir özel anahtar asla commit edilmez.
- Bir sayıyı (RSA-2048 N'i, eğri parametreleri, chain ID) **uydurma**. Kaynağından al ve testte doğrula.

---

## 9. Dürüst sınırlar (jüri sorarsa — README'de de yaz)

1. **"Kırıldı" cevabı kesin, "kırılmadı" cevabı değil.** Alarm çalmaması kırılmanın olmadığını kanıtlamaz. Söylediğimiz şu: "Kanıtlanmış bir kırılma yok ve şu kadar dolarlık ödülü kimse alamadı."
2. **Yeteneğini hiç kullanmayan bir saldırgan tespit edilemez.** Bu bilgi-kuramsal bir sınır. Bu yüzden RotatingKeyAccount ile ona hedef bırakmıyoruz: "Gizli saldırganı yakalayamayız, ama ona çalacak bir şey bırakmayız."
3. **İlk kurbanlar kaybedilebilir.** Saldırganın hedef havuzunda tuzak oranı f ise, alarm çalana kadar beklenen kurban sayısı ≈ (1−f)/f. Kullanıcılar dönen anahtarlı hesaplara geçtikçe havuz küçülür ve f kendiliğinden yükselir.
4. **Saniyenin altında kırabilen bir saldırgana** karşı ECDSA'ya dayanan hiçbir şey dayanamaz. Bu durumda tek çare gerçek PQ imzalardır (Monad P0, Flexible Auth). Bizim hesabımız alarm çaldığında PQ moduna geçerek bu senaryoya köprü kurar.
5. **BTX şifreli mempool pairing tabanlıdır**, eğriler kırılırsa o da zayıflar. Category Labs'in LWE tabanlı Tree-BTE çalışması var.
6. **Tören güveni:** Tuzak törenine katılanlardan en az biri anahtar parçasını dürüstçe silmelidir. Hepsi anlaşırsa sahte alarm üretebilirler. Bunun zararı sınırlıdır; alarm sadece durdurur, para taşımaz.
7. **MVP'deki basitleştirmeler:** Tek parça demo anahtarları, onlyOwner yönetim, simüle edilmiş tören. Bunlar README'de açıkça "DEMO ONLY" olarak belirtilmeli.

---

## 10. Kaynaklar (pitch ve README için)

- Monad post-kuantum yol haritası: https://monad.xyz/blog/post-quantum-roadmap
- Monad precompile'ları: https://docs.monad.xyz/developer-essentials/precompiles
- Flexible Auth MIP taslağı: forum.monad.xyz/t/flexible-and-upgradeable-account-authentication/526
- Quantum Cadence (Category Labs): arXiv 2610.32803
- BTX şifreli mempool: https://monad.xyz/blog/btx-batch-threshold-encryption , ePrint 2026/754; Tree-BTE (LWE): ePrint 2026/2463
- Google kuantum kaynak tahmini (secp256k1): https://research.google/blog/safeguarding-cryptocurrency-by-disclosing-quantum-vulnerabilities-responsibly/ , ePrint 2026/625
- Anthropic lattice / NSA uyarısı özeti: https://www.blockhead.co/2026/12/04/bitcoin-dodged-the-anthropic-scare-but-lattice-crypto-may-not/
- Drake'in açıklaması ve zincirlerin PQ planları: https://www.theblock.co/news/ecosystems/2026-12-03-solana-ethereum-major-blockchains-advance-post-quantum-roadmaps-fresh-cryptography-scares-449707
- Piyasa düşüşü (Reuters): https://www.sowetan.co.za/news/world/2026-12-04-fear-ai-could-break-encryption-sends-investors-chasing-quantum-safe-assets/
- Bekleyen bakiye ve harcama anı saldırıları: https://cointelegraph.com/explained/dormant-bitcoin-wallets-quantum-risk
- Ether'ın açık anahtarlı hesaplardaki payı: https://arxiv.org/html/2606.14484v1
- Önceki örnek (BTX'i Monad'da uygulayan hackathon projesi, referans): https://github.com/Muhammed5500/Betex

---

## 11. Claude Code için çalışma talimatı

1. Önce bu dosyayı oku. Ardından `docs.monad.xyz`'den ağ bilgilerini, gas modelini ve limitleri doğrula. Bulduğun farkları bu dosyanın 3. bölümüne not et.
2. Repo iskeletini 5. bölümdeki yapıya göre kur.
3. **P0 sırasıyla** ilerle. Her kontratı testleriyle birlikte bitir; bitirmeden bir sonrakine geçme.
4. Her P0 adımı bitince lokal anvil'de uçtan uca demo script'ini çalıştır.
5. P0 bittikten sonra Monad testnet'e deploy et ve adresleri `deployments/testnet.json` dosyasına yaz.
6. Bir şeyden emin değilsen (eğri kodlaması, precompile girdi formatı, limitler) tahmin etme. Dokümana bak ya da küçük bir test yazarak dene.

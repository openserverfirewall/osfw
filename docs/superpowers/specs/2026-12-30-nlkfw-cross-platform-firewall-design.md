# nlkfw — Çapraz Platform (Linux & Windows), Açık Kaynak, Tedarik Zinciri Güvenli Yeni Nesil Güvenlik Duvarı & IPS Tasarım Belgesi

**Tarih:** 2026-12-30  
**Durum:** Onay bekliyor (Builder check tamamlandı ve bulgular işlendi)  
**Çalışma Adı / Konum:** `nlkfw` (`e:\nlkfw`) *(varsayılan çalışma adı; GitHub'a açılmadan önce değiştirilebilir)*  
**Lisans:** Apache-2.0 *(Kullanıcı onaylı)*  
**Dil / Teknoloji:** Go 1.26+ *(Öneri / bizim kararımız — kullanıcı onayına açık)*

---

## 1. Amaç ve Neden (Intent & Why)

ConfigServer Security & Firewall (CSF) yıllardır Linux sunucu dünyasının fiili standardı oldu; Ağustos 2025'te Way to the Web'in kapanmasının ardından [`Aetherinox/csf-firewall`](https://github.com/Aetherinox/csf-firewall) (v16.04, GPLv3) projeyi canlı tutmaya devam ediyor. Ancak CSF'nin çekirdek mimarisi hâlâ:

- Eski **Perl + CGI + kabuk komutu** yığınına dayanıyor,
- Yalnızca **Linux** odaklı (Windows Server desteği yok),
- Yerleşik **REST API, merkezi çoklu sunucu yönetimi, yapılandırılmış olay akışı ve çapraz katman korelasyon** sunmuyor,
- `csget` gibi tek kaynaktan `root` yetkisiyle çalıştırılabilir kod çeken güncelleme akışı **tedarik zinciri saldırılarına** (`xz utils`, ele geçirilmiş GitHub hesabı vb.) açık bir risk yüzeyi yaratıyor.

Ayrıca **`e:\firewall` (`nlkAi Security Auditor`)** projesinde edinilen gerçek saha deneyimi — sıfır toleranslı `WhitelistGuard`, çapraz katman korelasyon, `/24`/`/64` alt ağ takibi, `hosting`/`corporate`/`ecommerce`/`rancher_k8s` profilleri, `SO_PEERCRED` yerel soket köprüsü, opsiyonel katmanlı analiz ve IP kilitli MCP — tek, hızlı, bağımlılıksız bir çekirdekte birleştirilebilir.

**Hedef:** Sıfırdan (clean-room), Apache-2.0 lisanslı, hem **Linux** hem **Windows Server** üzerinde tek statik binary olarak çalışan, CSF'nin işlevsel olgunluğunu örnek alıp üzerine modern mimari ve **aktif ama kontrollü (tedarik zinciri güvenli) güncelleme** mekanizması ekleyen, topluluk tarafından sürekli geliştirilebilir yeni nesil bir güvenlik duvarı ve saldırı önleme (IPS) sistemi oluşturmak.

---

## 2. Hedefler, Kapsam Dışı Olanlar ve Anti-Hedefler

### Hedefler (Goals)
1. **Tek Çekirdek, İki Platform:** OS-bağımsız bir çekirdek ve ince platform sürücüleri (`linux`, `windows`) ile Linux ve Windows Server üzerinde aynı politika modeli, aynı CLI/API ve aynı korelasyon motoru.
2. **CSF'nin Birebir Yerini Alan Tam Stateful Güvenlik Duvarı + Profesyonel Özellikler:**
   - **Linux `native` modda:** `TCP_IN`, `TCP_OUT`, `UDP_IN`, `UDP_OUT`, IPv4/IPv6, `established/related` conntrack, ICMP/ICMPv6 (ND/PMTUD), DHCP, hız sınırı (`portflood`, `connlimit`, `synflood`), isteğe bağlı ülke kodu engelleme (`geoip`), blok listeleri ve **gelen + giden (inbound + outbound)** IP engelleme ile CSF'nin birebir yerini alır. İhtiyaç duyanlar için `block_only` IPS modu da mevcuttur.
   - **Windows Server'da:** Mevcut Windows Firewall/AD/RPC dinamik portlarına zarar vermeyen **gelen + giden IPS/block + opsiyonel açık port politikası** (AD/RPC güvenli şablonlarıyla default-deny'a kontrollü geçiş seçeneği).
3. **Anlaşılır, Katmanlı Yapılandırma Sistemi:** CSF'nin tek dosyadaki 300+ karmaşık değişkeni yerine **profil kalıtımlı (`extends: hosting`)**, mantıksal bölümlere ayrılmış, şema doğrulamalı YAML; ayrıca her etkin ayarın nereden geldiğini ve hangi firewall kuralını üreteceğini gösteren **`nlkfw config validate` / `explain` / `diff`** araçları.
4. **Sıfır Bağımlılıklı Tek Statik Binary:** Hedef sunucuda Perl, Python veya harici runtime gerektirmeden `linux/amd64`, `linux/arm64` ve `windows/amd64` için derlenen hızlı ve düşük bellekli binary (daemon + 50k dinamik ban için `< 30 MB` RSS hedefi; 100k+ harici feed CIDR'ları metadata'sız olarak doğrudan kernel set'lerinde tutulur).
5. **CSF Göç ve Birlikte Çalışma Desteği:** Mevcut Linux sunucularındaki `/etc/csf/csf.conf`, `csf.allow`, `csf.deny`, `csf.ignore` dosyalarını okuyup temiz YAML'a dönüştüren **`nlkfw import csf`** (eksik/elle incelenmesi gereken ayar raporuyla) ve geçiş döneminde mevcut CSF ile çakışmadan çalışabilen **`csf_coexist`** sürücüsü.
6. **Güvenli İlk Açılış (`TESTING` eşdeğeri):** İlk kurulum ve `nlkfw import csf` sonrasında varsayılan olarak **`dry_run: true` (gözlem modu)** başlar; yönetici `nlkfw apply --live` ile onaylayana kadar gerçek drop uygulanmaz.
7. **Çift Kanallı, Tedarik Zinciri Güvenli Güncelleme:**
   - **Veri/Kural kanalı** (yalnızca **deny-CIDR ve tespit imzaları** — *allowlist, muafiyet veya profil gevşetme gönderemez*): çalıştırılabilir kod içermez, M-of-N kök tarafından delege edilmiş imza ve şema doğrulamasıyla **aktif ve sık** güncellenir.
   - **Çekirdek binary kanalı**: tek bir GitHub hesabına güvenmez; **M-of-N çoklu Ed25519 eşik imzası**, **sürüm düşürme (rollback/freeze) koruması**, **istemci tarafında kalıcı `first_seen_at` ile bekleme süresi (soak period)**, **canary grubu** ve **ayrı yardımcı/supervisor ile çökme-güvenli atomik rollback**.
8. **Kilitlenmeye Karşı Sıfır Tolerans (`WhitelistGuard`):** Admin IP'leri, loopback, yerel arayüzler, ağ geçidi/DNS, Kubernetes Pod/Service/Node ağları, politika değişikliği sırasında doğrulanmış (authenticated) aktif SSH/RDP oturumları ve diske kalıcı kaydedilen **dead-man's switch** (60 sn içinde onaylanmazsa otomatik geri dönüş).
9. **Clean-Room Apache-2.0 Açık Kaynak:** `Aetherinox/csf-firewall` (GPLv3) kaynak kodundan veya `e:\firewall`'daki tescilli/ortama özel sabit değerlerden (`194.36.87.173`, iç yollar) hiçbir kopya içermeyen, topluluk katkısına hazır temiz kod tabanı.
10. **Ortam Profilleri & Güvenli Yönetim:** `hosting`, `corporate`, `ecommerce`, `rancher_k8s` ve `windows_server` profilleri; CLI (`nlkfw`), yerel ayrıcalıklı IPC (`SO_PEERCRED` Unix soket / DACL Named Pipe), opsiyonel TLS + IP kilitli + scope'lu token korumalı **REST JSON + Streamable HTTP MCP**.

### Kapsam Dışı (Non-Goals — v1)
- Özel Windows kernel sürücüsü (WFP callout `.sys`) yazmak ve EV/WHQL imza süreci.
- macOS veya FreeBSD desteği (arayüz buna engel olmayacak ama v1 hedefi değil).
- Tam teşekküllü WAF / ModSecurity motoru veya antivirüs dosya tarayıcısı yazmak (v1'de WAF ve zararlı yazılım **olaylarını loglardan tüketip korele eder**; `nlkAi Security Auditor` ve `EmailYZ` API/IPC üzerinden ban/sorgu gönderebilir).
- Merkezi çoklu sunucu SaaS kontrol paneli / web dashboard (v1 sadece ajan + REST/IPC/MCP API + JSON telemetri sunar; merkezi panel ayrı bir sonraki proje veya v2'dir).
- `Aetherinox/csf-firewall` Perl kodlarını doğrudan yamalamak veya paket içine gömmek.

### Anti-Hedefler (Başarısızlık Kriterleri)
- Tek bir geliştirici hesabının veya GitHub reposunun ele geçirilmesiyle sunuculara imzasız/tek imzalı `root`/`SYSTEM` binary'si indirip çalıştırılabilmesi.
- Kural/istihbarat beslemeleri üzerinden herhangi bir kabuk komutu, script veya dinamik eklenti kodunun çalıştırılabilmesi (`eval`, shell interpolation, `curl | sh`).
- Firewall kurallarının uygulanması sırasında SSH/RDP yönetim bağlantısının, loopback'in, Kubernetes CNI (`cni0`, `flannel.*`, `cali*`, `cilium_*`) veya `kube-proxy` zincirlerinin silinmesi/bozulması.
- Hatalı veya bozuk bir güncellemenin/kural paketinin sunucuyu erişilemez bırakıp kendini geri alamaması.
- Linux'ta müşteri web kullanıcılarının (PHP-FPM/CGI) veya Windows'ta standart kullanıcıların yerel IPC soketine/pipe'ına erişebilmesi.
- Kod tabanında sabitlenmiş (hardcoded) şirket IP'si, lisans anahtarı veya parola bulunması.

---

## 3. Değerlendirilen Yaklaşımlar ve Seçim

| Yaklaşım | Özet | Ödünleşim (Trade-off) | Karar |
|---|---|---|---|
| **A. Mevcut `e:\firewall` (Python) içine Safe-Updater eklemek** | Mevcut Python servisini genişletmek. | Hızlı başlanır ama Perl/Python bağımlılığı, GIL/RAM maliyeti ve Windows Server uyumsuzluğu devam eder; "sıfırdan, daha düzenli, hızlı" hedefini karşılamaz. | Elendi |
| **B. Bağımsız minimal CSF Safe-Updater (yalnızca Linux)** | Sadece `csf` güncelleme & blok listesi aracı yazmak. | Çok küçük kod yüzeyi, ama Windows ve yeni nesil çekirdek hedefini karşılamaz. | Elendi |
| **C. `Aetherinox/csf-firewall` Fork (Perl, GPLv3)** | Aetherinox v16.04'ü doğrudan geliştirmek. | Mevcut cPanel/DA kullanıcıları hemen geçer ama Perl/CGI kısıtları, Windows yokluğu ve GPLv3 zorunluluğu sürer. | Elendi |
| **D. Sıfırdan Saf Rust (`nftnl`/`aya` + `windows-rs`)** | En düşük bellek (~5–15 MB) ve derleyici garantili bellek güvenliği. | Geliştirme ve Linux `musl` / Windows cross-compile süreci daha ağır; açık kaynak katkı havuzu Go'ya göre daha dar. | Elendi |
| **E. Sıfırdan Saf Go + OS Sürücüleri (v2'de opsiyonel eBPF/XDP)** | Tek kod tabanı, `google/nftables` netlink (Linux) + WFP/NetFw user-mode (Windows), Apache-2.0. | Küçük GC maliyeti vardır (~15–30 MB RSS); karşılığında Windows+Linux cross-compile saniyeler sürer, TUF/Ed25519 ekosistemi olgundur, açık kaynak katkı hızı çok yüksektir. | **SEÇİLDİ** |

---

## 4. Kısıtlar (Constraints)

- **Minimum İşletim Sistemi & Çekirdek:** Linux kernel ≥ **5.4** (`nftables` native — AlmaLinux 8/9, Debian 11/12, Ubuntu 22.04/24.04) ve **Windows Server 2019 / 2022 / 2025**. v1'de özel `iptables-legacy` sürücüsü yazılmayacak; eski sistemler `csf_coexist` modunu kullanır.
- **Windows Sürücü Kısıtı:** v1'de kernel-mode `.sys` sürücüsü kullanılmayacak. Tüm kurallar kullanıcı alanından (Windows Filtering Platform user-mode API `Fwpm*`; opsiyonel/açık yapılandırılan veya WFP başarısız olduğunda devreye giren `INetFwPolicy2` COM fallback) uygulanacak.
- **Linux Kernel & Container Güvenliği:** `iptables -F` veya `nft flush ruleset` kesinlikle yasaktır. Tüm kurallar yalnızca **`nlkfw` adına ayrılmış özel tablo/zincire** (`inet nlkfw` / `SECURITY_NLKFW_BAN`) yazılır ve atomik transaction ile güncellenir.
- **Privilege & Lisans Temizliği:** `Aetherinox/csf-firewall` GPLv3 olduğundan yalnızca *işlevsel kavram ve dosya biçimi uyumluluğu* (clean-room) örnek alınır; kaynak kod kopyalanmaz. `e:\firewall` içindeki ortama özel sabit IP (`194.36.87.173`) vb. değerler asla çekirdeğe gömülmez.
- **Cross-Compile:** Proje Windows geliştirme ortamından hem `GOOS=linux GOARCH=amd64`, `GOOS=linux GOARCH=arm64` hem de `GOOS=windows GOARCH=amd64` için `CGO_ENABLED=0` ile derlenebilir olmalıdır *(WFP/Event Log çağrıları saf Go `syscall`/`golang.org/x/sys/windows` ile yapılır)*.

---

## 5. Mimari Tasarım

### 5.1. Katman Diyagramı

```text
+-------------------------------------------------------------------------+
|                    KULLANICI & ENTEGRASYON YÜZEYİ                       |
|  CLI (nlkfw)  |  Local IPC (SO_PEERCRED / Named Pipe)  |  Remote API/MCP|
+-------------------------------------------------------------------------+
                                    |
                                    v
+-------------------------------------------------------------------------+
|                         ORTAK ÇEKİRDEK (internal/)                      |
|                                                                         |
|  [policy]        YAML politika, profil presetleri, csf.conf importer    |
|  [whitelist]     O(1) radix/hash Guard + dead-man's switch + korumalı   |
|                  admin/loopback/K8s/AD kuralları                        |
|  [event]         Normalleştirilmiş SecurityEvent modeli & ring buffer   |
|  [detect]        Kaba kuvvet, hız sınırı, stealth, GeoIP/ASN, imza eşl. |
|  [correlate]     Çapraz katman puanlama, yarı ömür (decay), /24 & /64   |
|                  alt ağ takibi, tekrar suç (recidivism)                 |
|  [advisor]       Opsiyonel 3-katman analiz arayüzü (Heuristik ->        |
|                  Yerel ML -> Opsiyonel Bulut/MCP webhook)               |
|  [firewall]      Serileştirilmiş FIFO aksiyon kuyruğu, debounce,        |
|                  lock backoff, transaction rollback, state store        |
|  [updater]       Çift kanallı TUF-benzeri M-of-N imzalı güncelleyici    |
|                  (rule-feed kanalı + binary kanalı + canary + rollback) |
|  [audit]         Değişmez (append-only hash-chained) denetim günlüğü    |
+-------------------------------------------------------------------------+
                       |                             |
                       v                             v
+----------------------------------+   +----------------------------------+
|     LINUX SÜRÜCÜSÜ (build linux) |   |   WINDOWS SÜRÜCÜSÜ (build win)   |
| - firewall/nftables (netlink)    |   | - firewall/windows (WFP user-mode|
| - firewall/csf_coexist (CLI köpr)|   |   veya NetFw COM fallback)       |
| - firewall/k8s_chain (izole set) |   | - logs/eventlog (wevtapi.dll:    |
| - logs/filetail (inode/rotasyon) |   |   RDP 4625, SMB, WinRM, AD)      |
| - logs/journald (opsiyonel okuy.)|   | - logs/iis (W3SVC access/err)    |
| - ipc/unix (SO_PEERCRED, 0660)   |   | - ipc/pipe (SDDL DACL)           |
| - service/systemd                |   | - service/scm (Windows Service)  |
+----------------------------------+   +----------------------------------+
```

### 5.2. Önerilen Dizin Yapısı

```text
nlkfw/
├── cmd/
│   ├── nlkfw/               # Daemon + CLI tek binary giriş noktası
│   ├── nlkfw-swap/          # Küçük supervisor/swap helper (çökme-güvenli binary değişimi & rollback)
│   └── nlkfw-sign/          # Bakımcı/release aracı: air-gapped M-of-N imza üretme, birleştirme & doğrulama
├── internal/
│   ├── core/                # Daemon yaşam döngüsü, sinyal/SCM, config reload
│   ├── policy/              # YAML şema, doğrulama, profiller, csf.conf importer
│   ├── whitelist/           # O(1) radix/hash WhitelistGuard & interface discovery
│   ├── event/               # SecurityEvent, bounded ring buffer
│   ├── detect/              # Kural/regex/Aho-Corasick tarama, rate limit, stealth
│   ├── correlate/           # Çapraz katman skor, decay, /24 & /64 subnet tracker
│   ├── firewall/            # Driver interface, FIFO kuyruk, debounce, reconciliation
│   │   ├── linux/           # nftables (netlink), csf_coexist, k8s_chain
│   │   └── windows/         # WFP user-mode (Fwpm*) & NetFw COM fallback
│   ├── logs/                # LogSource interface
│   │   ├── linux/           # inode/copytruncate tailer, modsec, mail, da, k8s json
│   │   └── windows/         # wevtapi Event Log subscription, IIS log tailer
│   ├── ipc/                 # Local IPC server/client (Unix SO_PEERCRED / Named Pipe)
│   ├── api/                 # Opsiyonel TLS + IP kilitli + Bearer token REST/MCP API
│   ├── updater/             # Çift kanallı TUF-benzeri güvenli güncelleyici
│   ├── store/               # Atomik state checkpoint (bbolt veya atomik JSON)
│   ├── audit/               # Hash zincirli append-only güvenlik/güncelleme günlüğü
│   └── advisor/             # Opsiyonel yerel ML / harici AI hook (fail-open değil safe-fallback)
├── pkg/
│   └── protocol/            # Dış tüketiciler (nlkAi Security Auditor, EmailYZ, panel) için paylaşılan tipler
├── configs/
│   ├── nlkfw.example.yaml   # Tam yorumlu örnek yapılandırma
│   └── profiles/            # hosting.yaml, corporate.yaml, ecommerce.yaml, rancher_k8s.yaml, windows_server.yaml
├── packaging/
│   ├── linux/               # systemd unit, tmpfiles, logrotate, AlmaLinux/Debian kurulum
│   └── windows/             # Windows Service kurulum PowerShell betiği & örnek config
├── docs/
│   ├── superpowers/specs/   # Tasarım belgeleri
│   ├── threat-model.md      # Tedarik zinciri & ayrıcalık yükseltme tehdit modeli
│   └── migration-from-csf.md
├── LICENSE                  # Apache-2.0
├── go.mod
└── Makefile                 # Cross-compile, test, reproducible build (-trimpath)
```

### 5.3. Anlaşılır Yapılandırma Katmanı (`internal/policy`)

CSF'nin tek dosyadaki 300+ karmaşık değişkenini (`LF_SSHD`, `CT_LIMIT`, `PORTFLOOD`, `CC_DENY_PORTS_TCP`...) ortadan kaldırmak için **`nlkfw.yaml`** şu ilkelerle tasarlanır:

- **Profil Kalıtımı:** Kullanıcı yalnızca değiştirmek istediği alanları yazar:
  ```yaml
  schema: nlkfw.config.v1
  extends: hosting          # hosting | corporate | ecommerce | rancher_k8s | windows_server
  mode: native              # native | block_only | csf_coexist | k8s_safe
  dry_run: true             # ilk kurulum & import sonrası güvenli varsayılan

  ports:
    inbound:
      tcp: [22, 80, 443, 2222]
      udp: [443]
    outbound:
      tcp: [53, 80, 443, 587]
      udp: [53, 123]

  bans:
    direction: both         # both (inbound+outbound) | inbound
    default_ttl: 1h
    subnet_auto_ban: false  # varsayılan: /24 & /64 yalnızca skor yükseltir

  limits:
    portflood:
      - { port: 443, proto: tcp, max: 40, window: 5s, action: temp_ban }
    connlimit:
      - { port: 80, max: 100 }
    synflood: { enabled: true, rate: 100, burst: 30 }

  geoip:
    enabled: false          # isteğe bağlı DB-IP Lite (CC BY 4.0)
    deny_countries: []
  ```
- **Şeffaf Denetim Araçları:**
  - `nlkfw config validate` — şema, port/CIDR çakışmaları ve tehlikeli konfigürasyon hatalarını yakalar.
  - `nlkfw config explain` — her etkin değerin kaynağını (`default` → `profile:hosting` → `nlkfw.yaml`) gösterir.
  - `nlkfw config diff` — uygulanmadan önce üretilecek gerçek `nftables`/WFP kural farklarını önizler.
- **Kural Politikası & `WhitelistGuard` Davranışı:**
  - **Aktif oturum koruması:** Politika/port değişiklikleri sırasında yalnızca **doğrulanmış (authenticated)** aktif SSH/RDP oturumlarının IP'leri geçici olarak korunur (kimlik doğrulanmamış kaba kuvvet soketleri engellenebilir).
  - **Dinamik allowlist hatası:** DNS/K8s API yenilemesi başarısız olursa **son bilinen geçerli (last-known-good)** liste korunur ve kritik uyarı üretilir. Başlangıçta hiç yüklenemezse **fail-closed** (yalnızca gözlem, 0 ban) çalışır.
  - **Dead-Man's Switch:** Uzaktan veya CLI'dan gelen gelen-port/politika değişiklikleri `confirm_deadline` zamanını **diske kalıcı** yazar (`state store`); daemon çöküp yeniden başlasa bile 60 sn içinde `nlkfw confirm` gelmezse önceki snapshot'a döner.
  - **Override yok:** `WhitelistGuard`'daki loopback, admin ve altyapı IP'leri config değiştirilmeden CLI/API üzerinden banlanamaz.

### 5.4. Temel Arayüz Sözleşmeleri (Platform Sınırı)

```go
// internal/firewall/driver.go
type Direction string // "both" | "inbound"

type BanRequest struct {
    Target    netip.Prefix  // Tek IP (/32, /128) veya CIDR
    Direction Direction     // Varsayılan: "both" (inbound + outbound)
    Duration  time.Duration // 0 = kalıcı
    Reason    string
    Source    string        // "correlate", "cli", "ipc", "api"
    CreatedAt time.Time
}

type Driver interface {
    Name() string
    EnsureReady(ctx context.Context) error
    ApplyBatch(ctx context.Context, add []BanRequest, remove []netip.Prefix) error
    SyncFeedSet(ctx context.Context, feedName string, cidrs []netip.Prefix) error // metadata'sız kompakt kernel set
    SyncPolicy(ctx context.Context, policy CompiledPolicy) error                  // default-deny port/limit/geoip politikası
    ListActive(ctx context.Context) ([]BanRequest, error)
    HealthCheck(ctx context.Context) error
    Rollback(ctx context.Context, snapshot []byte) error
}
```

- **Atomik `ApplyBatch` ve `SyncPolicy`:** Linux `native` modda `inet nlkfw` tablosunda `input` ve `output` zincirleri (`ct state established,related accept`, loopback, ICMP/ICMPv6 ND/PMTUD, DHCP, `block_v4`/`block_v6`, `feed_*` interval set'leri, `portflood`/`connlimit`/`synflood` meter'ları, allowlist ve `policy drop`) atomik netlink transaction ile güncellenir.
- **Feed vs. Dynamic Bellek Ayrımı:** 100k+ harici blok listesi CIDR'ları `SyncFeedSet` ile **yalnızca kernel set'lerinde** (ve kullanıcı alanında kompakt prefix/bloom özetinde) tutulur; `Reason`/`Source` gibi metaverili Go kayıtları sadece dinamik banlar (≤ 50k hedef) için saklanır.
- **Sıfır Toleranslı `WhitelistGuard` Çift Kontrolü:** Hem `correlate`/`api`/`cli` katmanında hem de **sürücüye gitmeden hemen önceki son kapıda (`SafeDriver` wrapper)** zorunlu olarak çalışır. `WhitelistGuard` geçilmeden hiçbir `Driver.ApplyBatch` veya `SyncFeedSet` çağrısı yapılamaz.

### 5.5. Tedarik Zinciri Güvenli, Aktif Ama Kontrollü Güncelleme (`internal/updater`)

Bu modül projenin en ayırt edici güvenlik direğidir. **Tehdit modeli:** tek bir GitHub hesabının ele geçirilmesi, kötü amaçlı PR/release, DNS/CDN zehirlenmesi, MITM, sürüm düşürme (rollback/freeze) saldırısı, **release zamanı geri tarihleme (backdating `not_before`)** ve kötü biçimlendirilmiş blok listesiyle kendi kendini kilitleme.

#### Kanal Ayrımı (Kesin İzolasyon)

| Özellik | Kanal 1: Veri / Kural / İstihbarat Beslemesi | Kanal 2: Çekirdek Binary Güncellemesi |
|---|---|---|
| İçerik | **Yalnızca deny-CIDR blok listeleri, GeoIP/ASN ve tespit imzaları** (*allowlist, muafiyet veya profil gevşetme YASAK*) | `nlkfw` çalıştırılabilir binary'si |
| Çalıştırılabilir kod? | **ASLA** (saf JSON/CIDR/imza; shell/script/eval yasak) | Evet (yüksek risk) |
| Güncelleme sıklığı | Aktif ve sık (örn. 15 dk – 6 saat arası ayarlanabilir) | Kontrollü, nadir |
| İmza politikası | M-of-N `root.json` tarafından **delege edilmiş** besleme anahtarı (TUF stili `targets/feeds` delegasyonu) | **M-of-N çoklu imza** (varsayılan üretim: **2-of-3** veya **3-of-5** ayrı çevrimdışı anahtar) |
| Sürüm & zaman koruması | `version` monoton artışı + `expires_at` + `max_delta_ratio` | Monoton `seq` + `expires_at` + SHA-256 + **istemcide kalıcı `first_seen_at`** *(manifest `not_before` alanına tek başına güvenilmez!)* |
| Doğrulama kapısı | JSON şema + ReDoS-güvenli (Go RE2) + `WhitelistGuard` çakışma kontrolü + ani büyüme (`> %50`) reddi | `soak_period` (varsayılan **72 saat**, `now - first_seen_at >= 72h`). Acil güvenlik bypass varsayılan **kapalı** (`allow_emergency_bypass: false`); açılırsa bile **daha yüksek eşik (`N-of-N`)** ister |
| Varsayılan davranış | Açık (`auto_apply: true`, onaylı kaynaklardan) | Varsayılan **`mode: notify_and_stage`** (`auto_after_soak` opt-in) |
| Çökme-güvenli swap & geri alma | Önceki kernel feed snapshot'ı geri yüklenir | **Ayrı küçük supervisor/helper** (`nlkfw-swap` / detached handoff): çalışan `.exe`/binary kilitlerini yönetir, PID kapanışını bekler, yeni binary'yi yerine koyar ve 60 sn `HealthCheck` geçmezse otomatik `nlkfw.prev`'e döner |

#### Güncelleme Manifest Şeması (TUF-benzeri, Kısa Özet)

```json
{
  "schema": "nlkfw.update.v1",
  "channel": "binary",
  "track": "stable",
  "seq": 42,
  "version": "1.2.0",
  "published_at": "2026-12-30T10:00:00Z",
  "expires_at": "2027-01-30T10:00:00Z",
  "min_compatible_seq": 40,
  "emergency_bypass": false,
  "artifacts": [
    {
      "os": "linux",
      "arch": "amd64",
      "url": "https://mirror.example.org/nlkfw/v1.2.0/nlkfw-linux-amd64",
      "sha256": "<64-hex>",
      "size": 18432000,
      "repro_checksum_ref": "<attestation-uri>"
    }
  ],
  "signatures": [
    { "key_id": "maintainer-a", "alg": "ed25519", "sig": "<base64>" },
    { "key_id": "maintainer-b", "alg": "ed25519", "sig": "<base64>" }
  ]
}
```

- **İlk Kök Bootstrap & Döndürme:** Başlangıç `trust_roots.json` binary içine gömülür (ve `--trust-roots` / config ile tamamen değiştirilebilir). Kök anahtarlar yalnızca önceki M-of-N kök tarafından imzalanmış yeni `root.json` ile döndürülür.
- **Air-Gapped Çoklu İmza (`nlkfw-sign`):** M1'de canonical JSON üzerinde çevrimdışı kısmi imza üretme ve birleştirme (`init`, `sign`, `merge`, `verify`) komutlarını destekler (donanım anahtar/YubiKey/KMS eklentileri v2'ye bırakılır).
- **ReDoS ve Kural Kalkanı:** Go `regexp` (RE2 doğrusal zaman) + uzunluk/sayı sınırı + `> %50` ani büyüme veya `WhitelistGuard` çakışmasında otomatik red.
- **Upstream CSF `csget` Kontrolü:** Linux `csf_coexist` modunda `csget` durumu denetlenip raporlanır; CSF dosyalarına habersiz müdahale edilmez.

### 5.6. CSF Uyumluluk, Eşdeğerlik Matrisi ve Göç (`internal/policy` + `linux/csf_coexist`)

- **`nlkfw import csf` Eşdeğerlik Kapsamı (v1):**
  - *Tam işlevsel aktarım:* `TCP_IN`, `TCP_OUT`, `UDP_IN`, `UDP_OUT`, `TCP6_IN/OUT`, `UDP6_IN/OUT`, `csf.allow`, `csf.deny`, `csf.ignore` (pipe `tcp|in|d=22|s=...` sözdizimi dahil), `LF_*` eşikleri, `PORTFLOOD`, `CONNLIMIT`, `SYNFLOOD`.
  - *Opsiyonel (feed etkinleştirildiğinde):* `CC_DENY` / `CC_ALLOW` (hesap gerektirmeyen **DB-IP Lite CC BY 4.0** beslemesiyle).
  - *Göç raporunda elle incelenmek üzere işaretlenenler:* `csf.redirect`, `csf.pignore`, `PT_*` süreç izleme ve özel `csfpre.sh`/`csfpost.sh` betikleri.
- **Çalışma Modları (Linux):**
  - `native` *(varsayılan)*: `nftables` netlink üzerinden tam stateful `inet nlkfw` tablosu (CSF'nin birebir yerini alır).
  - `block_only`: OS'in/`firewalld`/`ufw`'nin port kurallarına dokunmadan yalnızca yasaklı IP/CIDR'ları düşürür.
  - `csf_coexist`: Mevcut CSF'nin yanında koordineli çalışır (geçiş dönemi).
  - `k8s_safe`: Varsayılan olarak `input` hook'una bağlanır (`k8s.filter_prerouting: true` ile NodePort/Ingress koruması opsiyoneldir ve CNI/masquerade muafiyetleri zorunlu uygulanır). Pod/Service/Node CIDR'ları ve CNI arayüzleri otomatik korunur.
- **Mevcut Araçlarla Entegrasyon (`pkg/protocol`):**
  - Yerel IPC ve API **iki işlemi de** destekler:
    1. `SubmitEvent(event)` — ham güvenlik olayı gönderip `nlkfw` korelasyon motoruna beslemek.
    2. `ApplyBan(req)` / `RemoveBan(target)` — idempotent (istek anahtarlı/TTL'li) doğrudan ban/unban (her zaman `WhitelistGuard` kontrolünden geçer).
  - `EmailYZ` (`maildir_handler.py`) ve `nlkAi Security Auditor` (`AbstractFirewallRunner`) bu sözleşmeyle ince bir `NlkfwRunner` adaptörü üzerinden tek denetim günlüğüne ve tek rollback katmanına bağlanır.

### 5.7. Log Kaynakları & Windows Server Sürücüsü

- **Linux Log Kaynakları (v1):** `sshd`, DirectAdmin/cPanel, Exim/Dovecot/Postfix, Apache/Nginx, ModSecurity, `journald` (opsiyonel), Kubernetes container JSON logları (real client IP yalnızca `trusted_proxies` içinden çıkarılır).
- **Windows Server Firewall Backend (v1):**
  - **Öncelikli:** **WFP User-Mode API (`Fwpm*`)** — kernel driver gerektirmez; geçici banlar **dynamic filter** + userspace TTL reconciler ile, kalıcı temel politika/sublayer ise **persistent** oturumla (`nlkfw recover --flush-own` acil temizleme komutuyla) yönetilir. Explicit ban sublayer'ı normal allow kurallarından yüksek ağırlığa sahiptir (ancak `WhitelistGuard` her zaman eklemeden önce korur).
  - **Fallback:** Yalnızca WFP başarısız olursa veya config'de açıkça seçilirse **`INetFwPolicy2` COM** sürücüsü (`nlkfw-*` kural grubu altında).
  - **Varsayılan Windows politikası:** Mevcut Windows Firewall/AD/RPC dinamik portlarına dokunmadan **gelen + giden IPS/block + opsiyonel açık port kuralları** (default-deny şablonu opt-in).
- **Windows Log Kaynakları (v1):**
  - Security Event Log (`wevtapi.dll` `EvtSubscribe`): **`4625`** (SMB/WinRM/NTLM/RDP), **`4740`** (AD kilitleme), **`4771`** (Kerberos pre-auth hatası).
  - **`TerminalServices-RemoteConnectionManager/Operational` (`1149`)**: NLA/gateway akışlarında `4625`'in IP göstermediği durumlarda gerçek RDP istemci IP'sini yakalamak için zorunlu.
  - **IIS (`W3SVC`)** erişim/hata logları (`trusted_proxies` kontrollü `X-Forwarded-For`).
- **Windows Servis & Yerel IPC:** Windows Service (SCM, `LocalSystem`) + **Named Pipe (`\\.\pipe\nlkfw-admin`)** SDDL DACL (`SYSTEM` ve `BUILTIN\Administrators`).

### 5.8. Uzaktan Yönetim API & MCP Kısıtlamaları

- Varsayılan olarak **uzaktan API/MCP KAPALIDIR** (`api.enabled: false`).
- Açıldığında **REST JSON + Streamable HTTP MCP** aynı yetkilendirme katmanından sunulur:
  - Operatör tarafından sağlanan **TLS 1.3+** sertifikaları (ACME/self-signed üretici v1'de yok).
  - Doğrudan TCP soket peer IP'sine bakan `allowed_ips` listesi (`X-Forwarded-For` körlemesine güvenilmez).
  - Sabit zamanlı karşılaştırılan **scope'lu Bearer token'lar**: `read` (durum/log/config explain), `ban` (ban/unban), `admin` (politika/update; dead-man's switch zorunlu).

---

## 6. Test ve Doğrulama Stratejisi

1. **Birim Testleri (Core):** `WhitelistGuard` (IPv4/IPv6, IPv4-mapped IPv6 `::ffff:0:0/96`, CIDR çakışması), `correlate` decay & cross-layer multiplier matematiği, `policy` YAML doğrulama & `csf.conf` parser (gerçek CSF örnekleriyle), `detect` ReDoS ve burst limitleri.
2. **Tedarik Zinciri & Updater Saldırı Testleri (Zorunlu):**
   - Tek imzalı (M-of-N altında kalan) binary manifest **reddedilmeli**.
   - Geçersiz/bilinmeyen anahtar, süresi dolmuş (`expires_at`), istemci `first_seen_at` bazlı `soak_period` dolmamış (backdated manifest dahil), `seq` düşürülmüş (rollback saldırısı) veya SHA-256 uyuşmayan artefakt **reddedilmeli**.
   - Kural beslemesi (Kanal 1) içinde `allowlist`, muafiyet veya profil gevşetme alanı gelirse **reddedilmeli**.
   - Kötü amaçlı / `%50+` ani büyümüş veya `WhitelistGuard` ile çakışan kural beslemesi **reddedilmeli**.
   - `HealthCheck` başarısız olan yeni binary, `nlkfw-swap` tarafından **otomatik olarak `nlkfw.prev` sürümüne dönmeli** (Windows dosya kilidi simülasyonu dahil).
   - Kök anahtar döndürme (`root.json` v1 → v2) ve `nlkfw-sign` air-gapped kısmi imza birleştirme doğrulaması.
3. **Sözleşme & Mock Driver Testleri:** `SafeDriver` wrapper'ın her koşulda korumalı IP/CIDR'lar için 0 sürücü komutu çalıştırdığını doğrulama; FIFO/debounce/lock retry ve dead-man's switch rollback testleri.
4. **Çapraz Platform Build & Smoke Test:** CI/yerel Makefile üzerinde `linux/amd64`, `linux/arm64` ve `windows/amd64` için `CGO_ENABLED=0` derleme; Windows üzerinde canlı `Named Pipe` + `Event Log` mock/entegrasyon testleri; Linux hedefinde (veya AlmaLinux VM/CI'da) `nftables` `inet nlkfw` atomik set testi.
5. **Performans & Bellek Hedefleri (Benchmark):** `go test -bench` ile ≥ 10.000 olay/sn korelasyon/tespit işleme, `< 30 MB` RSS hedefi (50.000 aktif ban kaydı altında).

---

## 7. Açık Kaynak Yönetişimi ve Aşamalı Yol Haritası

| Aşama | Kapsam | Çıkış Kriteri |
|---|---|---|
| **M1 — Çekirdek & Güvenli Güncelleyici Temeli** | Repo iskeleti (`Apache-2.0`), `policy`, `whitelist` (`SafeDriver`), `event`, `audit` hash zinciri, `updater` (M-of-N Ed25519 + `nlkfw-sign` + rollback testleri), `store` | Tüm çekirdek ve updater saldırı testleri geçer; 3 hedef için static build alınır |
| **M2 — Korelasyon & Linux `nftables` + CSF Importer** | `detect`, `correlate` (`/24`/`/64`, decay, profiller), `firewall/linux` (`nftables` + `csf_coexist` + `k8s_safe`), `logs/linux`, `ipc/unix`, `systemd`, `nlkfw import csf` | AlmaLinux 8/9 üzerinde `csf.conf` import + `nftables` atomik ban/unban + zero-lockout doğrulanır |
| **M3 — Windows Server MVP Sürücüsü** | `firewall/windows` (WFP user-mode veya `NetFw` fallback), `logs/windows` (RDP `4625`, SMB, WinRM, AD, IIS), `ipc/pipe` (SDDL), Windows Service (SCM) | Windows Server / yerel Windows üzerinde RDP/Event Log tespiti + kural ekleme/kaldırma + Named Pipe izolasyonu doğrulanır |
| **M4 — Uzak API/MCP, Entegrasyon & Paketleme** | TLS + IP kilitli API/MCP (`api.enabled: false` varsayılan), `pkg/protocol` istemci adaptörü (`EmailYZ` ve `nlkAi Security Auditor` örnek köprüsü), reproducible release pipeline + dokümantasyon | Reproducible build hash doğrulaması, `threat-model.md`, `migration-from-csf.md`, ilk açık kaynak `v0.1.0` |
| **M5 (v2 Yol Haritası)** | Linux opsiyonel eBPF/XDP veri yolu (`cilium/ebpf`), merkezi çoklu sunucu yönetim paneli, opsiyonel yerel ML/LLM `advisor` eklentisi | Ayrı tasarım belgesiyle planlanır |

---

## 8. Yapıcıya (Builder) Bırakılan Ayrıntılar

- State saklama formatı için `bbolt` (pure Go, `CGO_ENABLED=0`) veya atomik yeniden adlandırılan JSON snapshot seçimi (tek süreçli daemon için sade ve güvenilir olan tercih edilebilir).
- `nlkfw` CLI alt komutlarının bayrak isimlendirmesi ve renkli/JSON çıktı biçimleri (`--json` mutlaka desteklenmeli).
- Windows WFP `syscall` bağlamaları için doğrudan `golang.org/x/sys/windows` veya hafif, Apache-2.0/MIT uyumlu, denetlenmiş bir Go sarmalayıcısı seçimi.
- Logrotate ve Windows Event Log bookmark/offset saklama ayrıntıları.

---

## 9. Bizim Aldığımız Varsayılan Kararlar (Kullanıcı Kontrolü İçin)

Aşağıdaki noktalar konuşmada açıkça belirtilmediği için önerilen varsayılan olarak bu belgeye işlendi — farklı bir tercih varsa değiştirebilirsiniz:

| Karar | Seçilen Varsayılan | Gerekçe |
|---|---|---|
| Programlama dili | **Go 1.26+** (`CGO_ENABLED=0`) | Sistemde kurulu; Linux `nftables` netlink + Windows Service/Event Log/WFP cross-compile olgun, açık kaynak katkı havuzu geniş |
| Çalışma adı ve klasör | **`nlkfw`**, `e:\nlkfw` | `e:\firewall` (`nlkAi Security Auditor`) ve `e:\emailyz` dosyalarına dokunmadan temiz açık kaynak repo |
| v1 platform & firewall kapsamı | **Linux tam stateful default-deny + `block_only` + Windows IPS/block & opsiyonel port kuralı** | CSF'nin Linux'ta birebir yerini alırken Windows AD/RPC dinamik portlarında kilitlenme riskini önler |
| Ban yönü & ilk açılış | **`both` (inbound + outbound)** & **`dry_run: true`** | C2/exfiltration koruması + CSF `TESTING=1` benzeri güvenli kurulum/göç deneyimi |
| Binary güncelleme varsayılan modu | **`notify_and_stage`** (`auto_after_soak` opt-in) | Tedarik zinciri riskinde en güvenli varsayılan; yalnızca deny-CIDR/imza beslemesi aktif güncellenir |
| Binary imza eşiği & soak | **2-of-3 Ed25519** + **`first_seen_at` ile 72 saat** (acil bypass varsayılan kapalı, açılırsa `N-of-N`) | Tek anahtar ele geçirilmesi ve `not_before` geri tarihleme saldırısını engeller |
| Binary swap & rollback | **Ayrı küçük supervisor/swap helper** (`nlkfw-swap`) | Windows `.exe` dosya kilidi ve Linux startup çökmelerinde güvenilir `nlkfw.prev` geri dönüşü |
| GeoIP kaynağı | **DB-IP Lite (CC BY 4.0)** (opsiyonel) | Hesap/anahtar gerektirmeden açık kaynak uyumlu `CC_DENY`/`CC_ALLOW` desteği |
| Subnet `/24`/`/64` davranışı | **Varsayılan: skor yükseltme** (`subnet_auto_ban: false`) | CGNAT ve paylaşımlı hosting'de yanlış pozitif blok patlamasını önler |
| Lisans | **Apache-2.0** | Kullanıcı tarafından onaylandı |

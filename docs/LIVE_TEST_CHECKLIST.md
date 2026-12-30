# Open Server Firewall (OSFW) — Live Server Test Checklist

Bu kontrol listesi, gerçek **Linux** (Ubuntu/Debian, AlmaLinux/Rocky/CentOS) ve **Windows Server** (2019/2022/2025) sunucularında güvenli geçiş (`dry_run: true` → canlı koruma) için hazırlanmıştır.

## 1. İndirme ve Bütünlük Doğrulaması

### Linux (`amd64` / `arm64`)
```bash
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
VER=$(curl -s https://openserverfirewall.com/api/latest-release | grep -oE '"tag_name":"[^"]+"' | cut -d'"' -f4)
curl -fsSL -O "https://github.com/openserverfirewall/osfw/releases/download/${VER}/osfw-linux-${ARCH}"
curl -fsSL -O "https://github.com/openserverfirewall/osfw/releases/download/${VER}/SHA256SUMS"
grep "osfw-linux-${ARCH}" SHA256SUMS | sha256sum -c -
```

### Windows Server (`amd64`, PowerShell)
```powershell
$ver = (Invoke-RestMethod "https://openserverfirewall.com/api/latest-release").tag_name
Invoke-WebRequest "https://github.com/openserverfirewall/osfw/releases/download/$ver/osfw-windows-amd64.exe" -OutFile osfw.exe
Invoke-WebRequest "https://github.com/openserverfirewall/osfw/releases/download/$ver/SHA256SUMS" -OutFile SHA256SUMS
(Get-FileHash .\osfw.exe -Algorithm SHA256).Hash.ToLower()
```

## 2. Salt-Okunur Keşif & Güvenlik Puanı (Sıfır Risk)
- [ ] `osfw discover` — OS, çekirdek sürümü, aktif firewall (`ufw`/`firewalld`/`csf`), Docker köprüleri, web/PHP sürümleri doğru listeleniyor mu?
- [ ] `osfw audit check` — 0–100 güvenlik puanı ve öneriler üretiliyor mu?
- [ ] `osfw advisory check` — kurulu yazılım sürümlerine göre CVE / `verify_backport` eşleşmeleri doğru mu?
- [ ] `osfw sysctl check --dropin` — Linux kernel önerileri üretiliyor mu?
- [ ] `osfw render-nft --config /etc/nlkfw/nlkfw.yaml | sudo nft -c -f -` — sözdizimi ve kural kontrolü hatasız mı?

## 3. Shadow-Mode Replay & Docker Doğrulaması
- [ ] `osfw replay --log /var/log/nginx/access.log --service httpd` — mevcut meşru trafikte yanlış pozitif (false positive) var mı?
- [ ] Docker çalışıyorsa `docker run --rm alpine wget -qO- https://1.1.1.1` (veya DNS sorgusu) kesintisiz çalışıyor mu?
- [ ] `DOCKER-USER` zincirinin değiştirilmediği `sudo iptables -S DOCKER-USER` ile doğrulandı mı?

## 4. WhitelistGuard & Dead-Man's Switch Testi
- [ ] `osfw self-check --config /etc/nlkfw/nlkfw.yaml` hatasız geçti mi?
- [ ] Aktif SSH oturum IP'sine test amaçlı ban denendiğinde `WhitelistGuard` tarafından reddediliyor mu?
- [ ] `dry_run: false` geçişi öncesi ikinci bir konsol (VNC / IPMI / bulut seri konsol) hazır mı?

## 5. Panel, TUI & SaaS API Testi
- [ ] `osfw top` SSH oturumunda canlı veri gösteriyor mu?
- [ ] `osfw ui --listen 127.0.0.1:9444` (SSH tüneliyle) dashboard, firewall, WAAP, audit sekmelerini açıyor mu?
- [ ] `https://openserverfirewall.com/openapi.yaml` şeması üzerinden `/v1/status`, `/v1/bans`, `/v1/explain` ve `/metrics` doğrulandı mı?

## 6. Windows Server Native Doğrulaması
- [ ] `packaging/windows/install_windows.ps1` `C:\ProgramData\nlkfw` ACL izinlerini `SYSTEM` + `Administrators` ile sınırlıyor mu?
- [ ] Windows Event Log (`wevtapi.dll`) bağlantısı RDP/WinRM başarısız oturum olaylarını okuyor mu?
- [ ] SDDL kilitli Named Pipe IPC yetkisiz kullanıcı bağlantılarını reddediyor mu?

# cmsBrutePass Go

Rebuild **CMSBrutePass 1.14** ke **Go** sebagai executable mandiri — tanpa lisensi dan tanpa server autentikasi eksternal. Mendukung mode **GUI** (Windows) dan **CLI/headless**.

- **GUI**: `dist/cmsBrutePass.exe` (Windows, manifest Common Controls 6 + DPI aware)
- **CLI**: `dist/cmsbrute-cli.exe`
- **Versi**: `cmsBrutePass Go 2.0.0` (`--version`)
- **Modul**: WordPress, Joomla, Drupal, MODX, Bitrix, OpenCart, Magento, DLE, ISPmanager, FTP/FTPS

---

## Fitur Utama

- **Tanpa lisensi** — berjalan sepenuhnya mandiri tanpa koneksi ke server lisensi eksternal.
- **Performa tinggi** — `net/http` dengan connection pooling, goroutine per host/sesi, cookie jar terpisah, dan rate limiter global (`--rate`).
- **Auto-detect CMS** — deteksi otomatis berdasarkan hint URL dan fallback urutan modul, atau paksa via `--cms` / opsi per host `cms=...`.
- **Token refresh otomatis** — WordPress (`_wpnonce` + math captcha Jetpack), Joomla (`invalid token`), Magento (`form_key`).
- **Rate limit & WAF handling** — deteksi HTTP 429/503 (`Retry-After`) dan 403 WAF/captcha dengan backoff bertingkat dan batas blokir per host (`--block-threshold`).
- **Browser fallback (CDP)** — integrasi Chrome/Edge/Chromium headless lewat Chrome DevTools Protocol (`--browser auto|always`) untuk menangani JS challenge tanpa library berat.
- **Solver CAPTCHA** — dukungan 2Captcha dan Anti-Captcha (reCAPTCHA v2, hCaptcha, Turnstile, dan captcha gambar).
- **2FA / TOTP** — dukungan HOTP/TOTP (RFC 4226/6238, base32 & `otpauth://`) serta kode OTP statis, baik global maupun per host.
- **Proxy pool** — rotasi proxy HTTP/HTTPS/SOCKS4/SOCKS5, auto-update dari URL, dan health check.
- **Wordlist & makro** — mendukung makro inline dan blok untuk generasi password dinamis.
- **Output & reporting** — `goods.txt`, `bads.txt`, `log.log`, `res.jsonl`, `WPLogins.txt`, resume state (`state.json`), API JSON (`--report-url`), dan mode legacy `brute.php` (`--db-check`).
- **Kompatibel `options.ini`** — membaca konfigurasi `[Main]` dari versi asli secara otomatis.

---

## Mulai Cepat

### GUI (Windows)

Jalankan `dist\cmsBrutePass.exe`. Pastikan berada satu folder dengan `options.ini`, `hosts.txt`, `logins.txt`, `passwords.txt`, dan `proxy.txt` (semua file contoh sudah tersedia di `dist\`).

1. Isi target di `hosts.txt`.
2. Pilih modul CMS yang ingin diuji.
3. Klik **Run** (gunakan **Pause** / **Stop** untuk mengontrol proses).

### CLI

```powershell
cd dist

# Jalankan brute force
.\cmsbrute-cli.exe --links hosts.txt --logins logins.txt --passwords passwords.txt `
  --host-concurrency 8 --concurrency 200 --cms wordpress

# Dry-run (tanpa mengirim request)
.\cmsbrute-cli.exe --dry-run

# Bantuan & versi
.\cmsbrute-cli.exe --help
.\cmsbrute-cli.exe --version
```

---

## Build dari Source

Prasyarat: **Go 1.27+** di `PATH`.

```powershell
# Otomatis: go vet + go test + build GUI & CLI ke dist\
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Atau manual:

```powershell
go vet ./...
go test ./...
go build -ldflags "-H=windowsgui -s -w" -o dist/cmsBrutePass.exe ./cmd/cmsbrute
go build -ldflags "-s -w" -o dist/cmsbrute-cli.exe ./cmd/cmsbrute
```

> `cmd/cmsbrute/rsrc.syso` (manifest Windows Common Controls 6.0 + DPI aware) otomatis ditautkan oleh `go build`. Jika `cmd/cmsbrute/cmsbrute.manifest` diubah, regenerate dengan:
>
> ```powershell
> go install github.com/akavel/rsrc@latest
> cd cmd/cmsbrute
> rsrc -manifest cmsbrute.manifest -arch amd64 -o rsrc.syso
> ```

---

## Struktur Repositori

```text
gocmsbrute/
├── build.ps1                 # Script vet + test + build GUI & CLI
├── go.mod / go.sum           # Dependensi Go (module cmsbrute)
├── cmd/
│   └── cmsbrute/             # Source code utama (package main)
│       ├── main.go           # Entry point (GUI tanpa argumen, CLI dengan argumen)
│       ├── cli.go            # Flag CLI, progress, ringkasan, dry-run
│       ├── gui.go            # Antarmuka Windows (walk)
│       ├── config.go         # Config, default, dan parser options.ini
│       ├── engine.go         # Scheduler host/sesi, retry, token refresh, backoff
│       ├── modules.go        # Modul 9 CMS + auto-detect
│       ├── ftp.go            # Modul FTP/FTPS
│       ├── httpclient.go     # HTTP client, cookie jar, form parser, math evaluator
│       ├── proxy.go          # ProxyPool (rotasi, backoff, health check)
│       ├── browser*.go       # Fallback browser via Chrome DevTools Protocol
│       ├── captcha.go        # Solver 2Captcha & Anti-Captcha
│       ├── totp.go           # HOTP/TOTP RFC 4226/6238 & parser otpauth://
│       ├── twofactor.go      # Deteksi & submit form OTP 2FA
│       ├── wordlist.go       # Parser hosts.txt & makro wordlist
│       ├── store.go          # Output (goods/bads/log/jsonl/wp) & resume state
│       ├── reporting.go      # Reporting API JSON & legacy brute.php
│       ├── models.go         # Tipe data utama
│       ├── cmsbrute_test.go  # Unit test
│       ├── cmsbrute.manifest # Manifest Windows (Common Controls 6 + dpiAware)
│       └── rsrc.syso         # Manifest terkompilasi
└── dist/                     # Hasil build & file konfigurasi siap pakai
    ├── cmsBrutePass.exe
    ├── cmsbrute-cli.exe
    ├── options.ini
    ├── hosts.txt
    ├── logins.txt
    ├── passwords.txt
    ├── proxy.txt
    └── README.md
```

---

## Format File

### `hosts.txt`

```text
URL [login1 login2 ...] [cms=...] [totp=...] [otp=...]
```

- URL tanpa skema otomatis diberi `http://`; untuk FTP gunakan `ftp://host[:port]`.
- Login inline menimpa file `logins.txt` khusus untuk host tersebut.

Contoh:

```text
http://site.test/wp-login.php
http://site2.test/ admin editor cms=wordpress
http://site3.test/administrator/index.php cms=joomla totp=JBSWY3DPEHPK3PXP
ftp://ftp.site.test cms=ftp
site4.test cms=modx otp=123456
```

### Wordlist (`logins.txt` / `passwords.txt`)

Satu entri per baris. Baris kosong dan komentar `#` diabaikan; BOM UTF-8 dibersihkan otomatis.

- **Makro inline**: `{sitename}`, `{domain}`, `{domain1}`, `{tld}`, `{login}`, `{year}`, `{year2}`, `{month}`, `{day}`
- **Makro blok**: `{UPPERALL}...{/UPPERALL}`, `{LOWERALL}...{/LOWERALL}`, `{UPPERONE}...{/UPPERONE}`, `{LOWERONE}...{/LOWERONE}`

### `proxy.txt`

Satu proxy per baris:

```text
1.2.3.4:8080
user:pass@1.2.3.4:8080
1.2.3.4:8080;user;pass
socks5://user:pass@1.2.3.4:1080
http://1.2.3.4:8080
```

> Catatan: `golang.org/x/net/proxy` hanya mendukung SOCKS5, sehingga tipe SOCKS4 diperlakukan sebagai SOCKS5.

### Output

| File | Format |
|---|---|
| `goods.txt` | `url<TAB>login<TAB>password<TAB>cms<TAB>YYYY-MM-DD HH:MM:SS` |
| `bads.txt` | `url<TAB>login<TAB>password<TAB>cms<TAB>detail<TAB>timestamp` |
| `log.log` | Baris ber-timestamp (`GOOD`, `ERROR`, `BLOCKED`, `WP-AUTHOR`) |
| `res.jsonl` | Satu objek JSON per event (`good`, `bad`, `error`, `blocked`) |
| `WPLogins.txt` | `url<TAB>author` hasil enumerasi WordPress |
| `state.json` | Daftar URL yang sudah selesai (untuk `--resume`) |

---

## Modul CMS yang Didukung

| Modul | Path Default | Field Login / Password |
|---|---|---|
| WordPress | `/wp-login.php` | `log` / `pwd` |
| Joomla | `/administrator/index.php` | `username` / `passwd` |
| Drupal | `/user/login` | `name` / `pass` |
| MODX | `/manager/` | `username` / `password` |
| Bitrix | `/bitrix/admin/index.php?login=yes` | `USER_LOGIN` / `USER_PASSWORD` |
| OpenCart | `/admin/index.php` | `login[username]` / `login[password]` |
| Magento | `/admin/` | `username` / `password` |
| DLE | `/admin.php` | `username` / `password` |
| ISPmanager | `/ispmgr` | Deteksi otomatis |
| FTP / FTPS | `ftp://host[:port]` | `USER` / `PASS` |

---

## Referensi Flag CLI

| Flag | Default | Keterangan |
|---|---|---|
| `--links FILE` | `hosts.txt` | Daftar target |
| `--logins FILE` | `logins.txt` | Wordlist login |
| `--passwords FILE` | `passwords.txt` | Wordlist password |
| `--proxies FILE` | `proxy.txt` | Daftar proxy |
| `--goods FILE` | `goods.txt` | Output kredensial valid |
| `--bads FILE` | `bads.txt` | Output percobaan gagal |
| `--wp-logins FILE` | `WPLogins.txt` | Output enumerasi author WordPress |
| `--log-file FILE` | `log.log` | File log |
| `--jsonl FILE` | `res.jsonl` | Output JSONL |
| `--state FILE` | `state.json` | File state untuk `--resume` |
| `--cms NAME` | auto | Paksa modul (`wordpress`, `joomla`, `drupal`, `modx`, `bitrix`, `opencart`, `magento`, `dle`, `isp`, `ftp`, `browser`) |
| `--enable a,b,c` | semua | Batasi modul aktif |
| `--concurrency N` | `100` | Batas request paralel global |
| `--host-concurrency N` / `--threads N` | `4` | Sesi paralel per host |
| `--rate N` | `0` | Batas percobaan/detik (`0` = tanpa batas) |
| `--timeout S` | `5` | Timeout koneksi (detik) |
| `--read-timeout S` | `12` | Timeout baca (detik) |
| `--retries N` | `2` | Jumlah retry error jaringan |
| `--max-per-host N` | `0` | Batas percobaan per host (`0` = semua) |
| `--brute-method N` | `0` | `0` / `2`: login-major, `1`: password-major |
| `--ftp-tls` | off | Aktifkan FTPS explicit (`AUTH TLS`) |
| `--wp-author` | off | Aktifkan enumerasi author WordPress |
| `--wp-author-max N` | `10` | Jumlah ID author maksimum yang diuji |
| `--proxy` | off | Aktifkan rotasi proxy |
| `--proxy-check` | off | Health check proxy sebelum mulai |
| `--proxy-link URL` | SOCKS5 publik | URL sumber update daftar proxy |
| `--proxy-update` | off | Unduh ulang daftar proxy dari `--proxy-link` |
| `--proxy-checker URL` | `https://api.ipify.org` | URL health check proxy |
| `--no-stop-after-good` | off | Lanjutkan walau kredensial valid sudah ditemukan |
| `--bad-on-error` | on | Tulis error jaringan ke `bads.txt` (`options.ini` dapat menimpa) |
| `--read-from-line N` | `1` | Mulai membaca wordlist password dari baris ke-N |
| `--no-bads` / `--no-log` | off | Nonaktifkan penulisan `bads.txt` / `log.log` |
| `--resume` | off | Lewati host yang sudah tercatat di `--state` |
| `--db-check` | off | Kirim hasil ke `brute.php` (legacy) |
| `--db-link URL` | – | URL endpoint `brute.php` |
| `--db-key KEY` | – | `secret_key` untuk `brute.php` |
| `--report-url URL` | – | Endpoint API JSON |
| `--report-token TOKEN` | – | Bearer token API |
| `--browser off\|auto\|always` | `auto` | Mode fallback browser (CDP) |
| `--browser-headed` | off | Tampilkan jendela browser |
| `--browser-timeout S` | `25` | Timeout operasi browser (detik) |
| `--captcha-provider none\|2captcha\|anticaptcha` | `none` | Provider solver CAPTCHA |
| `--captcha-api-key KEY` | – | API key solver CAPTCHA |
| `--captcha-api-url URL` | default provider | Override base URL solver |
| `--totp-secret SECRET` | – | Secret TOTP global (base32 / `otpauth://`) |
| `--otp-code CODE` | – | Kode OTP statis global |
| `--totp-file FILE` | – | File TOTP per host (`URL<TAB>SECRET`, `*` untuk global) |
| `--options FILE` | `options.ini` | Path file `options.ini` |
| `--no-options` | off | Abaikan `options.ini` |
| `--dry-run` | off | Tampilkan rencana tanpa mengirim request |
| `--quiet` | off | Kurangi output progress |
| `--insecure` | off | Nonaktifkan verifikasi sertifikat TLS |

---

## Mode Browser, CAPTCHA, & 2FA

- Browser dicari secara berurutan dari env `CMSBRUTE_BROWSER`, instalasi Chrome/Edge standar, cache Playwright (`%LOCALAPPDATA%\ms-playwright\...`), lalu `PATH`.
- `--browser auto` hanya meluncurkan browser ketika HTML respons mengandung penanda JS challenge (Cloudflare, DDoS-Guard, Sucuri, Imperva, PerimeterX) atau saat target memakai `cms=browser`.
- Sesi browser diserialisasi satu host pada satu waktu agar stabil; host lain tetap berjalan lewat HTTP client biasa.
- Form OTP dideteksi otomatis dan mencoba kode statis (`otp=`) maupun TOTP dengan toleransi pergeseran ±1 step.

Contoh penggunaan 2FA:

```text
http://site.test/wp-login.php admin totp=JBSWY3DPEHPK3PXP
```

```powershell
.\cmsbrute-cli.exe --links hosts.txt --logins logins.txt --passwords passwords.txt --totp-secret JBSWY3DPEHPK3PXP
```

---

## Reporting API

Flag `--report-url` mengirim permintaan HTTP POST JSON:

```http
POST /api/report HTTP/1.1
Authorization: Bearer <token>
Content-Type: application/json

{"url":"http://site.test","login":"admin","password":"...","cms":"wordpress","found_at":"2026-12-26T14:00:00"}
```

Mode legacy `brute.php` tetap tersedia lewat `--db-check --db-link URL --db-key SECRET`.

---

## Catatan & Batasan

- Dependensi utama: `github.com/lxn/walk`, `github.com/lxn/win`, `github.com/gorilla/websocket`, dan `golang.org/x/net`.
- `regexp` Go tidak mendukung backreference, sehingga makro blok `{UPPERALL}...{/UPPERALL}` diproses secara manual.
- Modul FTP hanya aktif untuk URL `ftp://` atau opsi `cms=ftp`.
- Mode browser jauh lebih lambat dibanding HTTP client langsung dan ditujukan sebagai fallback untuk target dengan JS challenge.
- Tombol **Test inet** di GUI saat ini masih berupa placeholder.
- **Penggunaan**: Gunakan hanya pada sistem yang Anda miliki atau yang telah memberikan izin eksplisit untuk pengujian keamanan.

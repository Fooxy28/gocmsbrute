# cmsBrutePass Go 2.0.0 — paket siap jalan

Jalankan `cmsBrutePass.exe` (GUI seperti program asli) atau `cmsbrute-cli.exe` (CLI/server).
Semua file konfigurasi dibaca dari folder ini (tempat exe dijalankan):

- `hosts.txt` — daftar target (format: `URL [login ...] [cms=...] [totp=...] [otp=...]`)
- `logins.txt`, `passwords.txt` — wordlist (mendukung makro `{sitename}`, `{domain}`, `{login}`, dll.)
- `options.ini` — konfigurasi kompatibel versi asli (dibaca otomatis)
- `proxy.txt` — daftar proxy (opsional)
- output: `goods.txt`, `bads.txt`, `log.log`, `res.jsonl`, `WPLogins.txt`, `state.json`

Contoh CLI:

```
cmsbrute-cli.exe --links hosts.txt --logins logins.txt --passwords passwords.txt
cmsbrute-cli.exe --links hosts.txt --logins logins.txt --passwords passwords.txt --host-concurrency 16 --concurrency 300 --cms wordpress
cmsbrute-cli.exe --dry-run
cmsbrute-cli.exe --help
```

Mode modern: `--browser auto|always`, `--captcha-provider 2captcha|anticaptcha --captcha-api-key KEY`,
`--totp-secret SECRET`, `--totp-file FILE`, `--rate N`, `--resume --state state.json`,
`--report-url URL --report-token TOKEN`, `--db-check --db-link URL --db-key KEY`.

Dokumentasi lengkap: `../gocmsbrute/README.md`.

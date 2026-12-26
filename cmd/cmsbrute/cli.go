package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const version = "2.0.0"

func printBanner() {
	fmt.Println(`  ___ _  _ ___ ___ ___ ___ ___ ___ ___   ___
 / __| || / __| _ ) _ ) __/ __| _ \ __| / _ \  Go
| (__| __ \__ \ _ \ _ \ _| (_ |  _/ _| | (_) |
 \___|_||_|___/___/___/___\___|_| |___|  \___/  v` + version)
}

func runCLI(argv []string) int {
	// pre-scan --options / --no-options
	optPath := ""
	noOptions := false
	explicitOptions := false
	for i := 0; i < len(argv); i++ {
		switch argv[i] {
		case "--options":
			if i+1 < len(argv) {
				optPath = argv[i+1]
				explicitOptions = true
			}
		case "--no-options":
			noOptions = true
		}
	}
	cfg := DefaultConfig()
	if !explicitOptions && !noOptions {
		if _, err := os.Stat("options.ini"); err == nil {
			optPath = "options.ini"
		}
	}
	if optPath != "" && !noOptions {
		if _, err := os.Stat(optPath); err != nil {
			fmt.Fprintf(os.Stderr, "[!] options.ini tidak ditemukan: %s\n", optPath)
			return 2
		}
		if err := applyOptionsINI(cfg, optPath); err != nil {
			fmt.Fprintf(os.Stderr, "[!] gagal membaca options.ini: %v\n", err)
			return 2
		}
	}

	fs := flag.NewFlagSet("cmsbrute", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	var (
		showVersion                            bool
		noBads, noLog, headed, insecure, noOpt bool
		noStopAfterGood                        bool
		showHelp                               bool
	)
	fs.BoolVar(&showVersion, "version", false, "cetak versi lalu keluar")
	fs.BoolVar(&showHelp, "help", false, "bantuan")
	fs.StringVar(&optPath, "options", optPath, "file options.ini lama")
	fs.BoolVar(&noOpt, "no-options", noOptions, "abaikan options.ini otomatis")
	fs.StringVar(&cfg.LinksFile, "links", cfg.LinksFile, "file daftar target")
	fs.StringVar(&cfg.LoginsFile, "logins", cfg.LoginsFile, "file wordlist login")
	fs.StringVar(&cfg.PasswordsFile, "passwords", cfg.PasswordsFile, "file wordlist password")
	fs.StringVar(&cfg.ProxiesFile, "proxies", cfg.ProxiesFile, "file daftar proxy")
	fs.StringVar(&cfg.GoodsFile, "goods", cfg.GoodsFile, "file hasil sukses")
	fs.StringVar(&cfg.BadsFile, "bads", cfg.BadsFile, "file hasil gagal")
	fs.StringVar(&cfg.WPLoginsFile, "wp-logins", cfg.WPLoginsFile, "file author WordPress")
	fs.StringVar(&cfg.LogFile, "log-file", cfg.LogFile, "file log")
	fs.StringVar(&cfg.JSONLFile, "jsonl", cfg.JSONLFile, "file hasil JSONL")
	fs.StringVar(&cfg.StateFile, "state", cfg.StateFile, "file state resume")
	fs.StringVar(&cfg.ForcedCMS, "cms", cfg.ForcedCMS, "paksa CMS: wordpress|joomla|drupal|modx|bitrix|opencart|magento|dle|isp|ftp|browser")
	var enable string
	fs.StringVar(&enable, "enable", "", "daftar CMS aktif dipisah koma")
	fs.IntVar(&cfg.GlobalConcurrency, "concurrency", cfg.GlobalConcurrency, "koneksi/permintaan paralel global")
	fs.IntVar(&cfg.HostConcurrency, "host-concurrency", cfg.HostConcurrency, "sesi paralel per host")
	threads := -1
	fs.IntVar(&threads, "threads", -1, "alias --host-concurrency")
	fs.Float64Var(&cfg.Rate, "rate", cfg.Rate, "batas percobaan/detik global (0 = unlimited)")
	fs.Float64Var(&cfg.ConnectTimeout, "timeout", cfg.ConnectTimeout, "timeout koneksi (detik)")
	fs.Float64Var(&cfg.ReadTimeout, "read-timeout", cfg.ReadTimeout, "timeout baca (detik)")
	fs.IntVar(&cfg.MaxRetries, "retries", cfg.MaxRetries, "retry error jaringan")
	fs.IntVar(&cfg.MaxPerHost, "max-per-host", cfg.MaxPerHost, "batas percobaan per host (0 = semua)")
	fs.IntVar(&cfg.BruteMethod, "brute-method", cfg.BruteMethod, "0 login-dulu, 1 password-dulu")
	fs.BoolVar(&cfg.FTPTLS, "ftp-tls", cfg.FTPTLS, "coba FTPS (explicit TLS)")
	fs.BoolVar(&cfg.WPAuthor, "wp-author", cfg.WPAuthor, "aktifkan WordPress author enumeration")
	fs.IntVar(&cfg.WPAuthorMax, "wp-author-max", cfg.WPAuthorMax, "maksimal id author WordPress")
	fs.BoolVar(&cfg.UseProxies, "proxy", cfg.UseProxies, "aktifkan rotasi proxy")
	fs.BoolVar(&cfg.ProxyCheck, "proxy-check", cfg.ProxyCheck, "health-check proxy sebelum mulai")
	fs.StringVar(&cfg.ProxyLink, "proxy-link", cfg.ProxyLink, "URL daftar proxy untuk diunduh")
	fs.BoolVar(&cfg.ProxyUpdate, "proxy-update", cfg.ProxyUpdate, "unduh ulang proxy dari proxyLink")
	fs.StringVar(&cfg.ProxyCheckerURL, "proxy-checker", cfg.ProxyCheckerURL, "URL health-check proxy")
	fs.BoolVar(&noStopAfterGood, "no-stop-after-good", false, "lanjut walau kredensial sudah ketemu")
	fs.BoolVar(&cfg.BadOnError, "bad-on-error", cfg.BadOnError, "perlakukan error sebagai bad")
	fs.IntVar(&cfg.ReadFromLine, "read-from-line", cfg.ReadFromLine, "mulai dari baris ke-N di file password")
	fs.BoolVar(&noBads, "no-bads", false, "jangan tulis file bads.txt")
	fs.BoolVar(&noLog, "no-log", false, "matikan log.log")
	fs.BoolVar(&cfg.Resume, "resume", cfg.Resume, "lewati host yang sudah selesai di state file")
	fs.BoolVar(&cfg.DBCheck, "db-check", cfg.DBCheck, "kirim good ke brute.php (MySQL)")
	fs.StringVar(&cfg.DBLink, "db-link", cfg.DBLink, "URL brute.php")
	fs.StringVar(&cfg.DBKey, "db-key", cfg.DBKey, "secret_key brute.php")
	fs.StringVar(&cfg.ReportURL, "report-url", cfg.ReportURL, "URL API server baru untuk reporting JSON")
	fs.StringVar(&cfg.ReportToken, "report-token", cfg.ReportToken, "Bearer token API reporting")
	fs.StringVar(&cfg.Browser, "browser", cfg.Browser, "mode browser: off | auto | always")
	fs.BoolVar(&headed, "browser-headed", false, "jalankan browser dengan jendela terlihat")
	fs.Float64Var(&cfg.BrowserTimeout, "browser-timeout", cfg.BrowserTimeout, "timeout mode browser (detik)")
	fs.StringVar(&cfg.CaptchaProvider, "captcha-provider", cfg.CaptchaProvider, "solver captcha: none | 2captcha | anticaptcha")
	fs.StringVar(&cfg.CaptchaAPIKey, "captcha-api-key", cfg.CaptchaAPIKey, "API key solver captcha")
	fs.StringVar(&cfg.CaptchaAPIURL, "captcha-api-url", cfg.CaptchaAPIURL, "override base URL API captcha")
	fs.StringVar(&cfg.TOTPSecret, "totp-secret", cfg.TOTPSecret, "secret TOTP base32 atau URI otpauth://")
	fs.StringVar(&cfg.OTPCode, "otp-code", cfg.OTPCode, "kode OTP statis")
	fs.StringVar(&cfg.TOTPFile, "totp-file", cfg.TOTPFile, "file URL<TAB>SECRET untuk TOTP per host")
	fs.BoolVar(&cfg.DryRun, "dry-run", cfg.DryRun, "tampilkan rencana tanpa menembak target")
	fs.BoolVar(&cfg.Quiet, "quiet", cfg.Quiet, "kurangi output progress")
	fs.BoolVar(&insecure, "insecure", false, "jangan verifikasi sertifikat TLS")
	fs.Usage = func() {
		fmt.Println("cmsBrutePass Go — async CMS credential audit (rebuild CMSBrutePass 1.14)")
		fmt.Println("Pemakaian: cmsBrutePass.exe            (GUI)")
		fmt.Println("           cmsbrute-cli.exe [opsi]     (CLI)")
		fmt.Println()
		fs.PrintDefaults()
	}
	if err := fs.Parse(argv); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if showHelp {
		fs.Usage()
		return 0
	}
	if showVersion {
		fmt.Println("cmsBrutePass Go " + version)
		return 0
	}
	if noOpt {
		_ = noOpt
	}
	if optPath != "" && !explicitOptions && !noOptions && optPath != "options.ini" {
		// already applied above
	}
	if threads > 0 {
		cfg.HostConcurrency = threads
	}
	if enable != "" {
		parts := strings.Split(enable, ",")
		cfg.EnabledCMS = nil
		for _, p := range parts {
			p = strings.TrimSpace(strings.ToLower(p))
			if p != "" {
				cfg.EnabledCMS = append(cfg.EnabledCMS, p)
			}
		}
	}
	if cfg.ForcedCMS != "" {
		cfg.ForcedCMS = canonicalCMS(cfg.ForcedCMS)
	}
	if noStopAfterGood {
		cfg.StopOnFirstGood = false
	}
	if noBads {
		cfg.WriteBads = false
	}
	if noLog {
		cfg.LogEnabled = false
	}
	if headed {
		cfg.BrowserHeadless = false
	}
	if insecure {
		cfg.VerifyTLS = false
	}
	if cfg.ReadFromLine < 1 {
		cfg.ReadFromLine = 1
	}
	if cfg.BrowserTimeout <= 0 {
		cfg.BrowserTimeout = 25
	}

	if errs := validateConfig(cfg); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintln(os.Stderr, "[!] "+e)
		}
		return 2
	}

	if cfg.DryRun {
		return dryRun(cfg)
	}

	if !cfg.Quiet {
		printBanner()
	}
	eng := NewEngine(cfg)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	done := make(chan int, 1)
	go func() {
		if err := eng.Run(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "[!] "+err.Error())
			done <- 2
			return
		}
		if eng.Stats().Good > 0 || eng.Stats().Errors == 0 {
			done <- 0
		} else {
			done <- 1
		}
	}()

	progressDone := make(chan struct{})
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-progressDone:
				return
			case <-t.C:
				s := eng.Stats()
				if cfg.Quiet {
					continue
				}
				el := time.Since(s.Started).Seconds()
				rps := 0.0
				if el > 0 {
					rps = float64(s.Attempts) / el
				}
				fmt.Printf("\r[%6.1fs] att=%d good=%d bad=%d err=%d blk=%d tok=%d rps=%7.1f hosts=%d/%d active=%d   ",
					el, s.Attempts, s.Good, s.Bad, s.Errors, s.Blocked, s.TokenRefresh, rps,
					s.HostsDone, s.HostsTotal, s.HostsActive)
			}
		}
	}()

	rc := <-done
	close(progressDone)
	if !cfg.Quiet {
		fmt.Println()
	}
	s := eng.Stats()
	el := time.Since(s.Started).Seconds()
	rps := 0.0
	if el > 0 {
		rps = float64(s.Attempts) / el
	}
	fmt.Println("=== RINGKASAN ===")
	fmt.Printf("durasi       : %.2f s\n", el)
	fmt.Printf("percobaan    : %d\n", s.Attempts)
	fmt.Printf("kecepatan    : %.1f percobaan/s\n", rps)
	fmt.Printf("good / bad   : %d / %d\n", s.Good, s.Bad)
	fmt.Printf("error / blok : %d / %d\n", s.Errors, s.Blocked)
	fmt.Printf("token refresh: %d\n", s.TokenRefresh)
	fmt.Printf("host         : %d selesai, %d diblokir, total %d\n", s.HostsDone, s.HostsBlocked, s.HostsTotal)
	fmt.Printf("goods        : %s\n", cfg.GoodsFile)
	return rc
}

func dryRun(cfg *Config) int {
	targets := loadTargetsExt(cfg.LinksFile)
	logins := readLines(cfg.LoginsFile)
	pws := readLines(cfg.PasswordsFile)
	fmt.Printf("[dry-run] targets=%d cms=%s\n", len(targets), cmsList(cfg))
	fmt.Printf("[dry-run] logins~%d passwords~%d kombinasi/target~%d\n", len(logins), len(pws), len(logins)*len(pws))
	fmt.Printf("[dry-run] concurrency global=%d per-host=%d rate=%v/s browser=%s\n",
		cfg.GlobalConcurrency, cfg.HostConcurrency, cfg.Rate, cfg.Browser)
	lim := len(targets)
	if lim > 10 {
		lim = 10
	}
	for _, t := range targets[:lim] {
		opts := ""
		if len(t.Opts) > 0 {
			opts = " opts=" + mustJSON(t.Opts)
		}
		fmt.Printf("  - %s logins_override=%v%s\n", t.URL, t.Logins, opts)
	}
	return 0
}

func splitList(s string) []string {
	out := []string{}
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

var _ = filepath.Join
var _ = strconv.Itoa

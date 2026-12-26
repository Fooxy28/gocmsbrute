package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type Config struct {
	LinksFile     string
	LoginsFile    string
	PasswordsFile string
	ProxiesFile   string
	GoodsFile     string
	BadsFile      string
	WPLoginsFile  string
	LogFile       string
	JSONLFile     string
	StateFile     string

	EnabledCMS  []string
	ForcedCMS   string
	BruteMethod int
	FTPTLS      bool
	WPAuthor    bool
	WPAuthorMax int

	GlobalConcurrency int
	HostConcurrency   int
	Rate              float64
	ConnectTimeout    float64
	ReadTimeout       float64
	MaxRetries        int
	MaxBlockRetries   int
	BlockThreshold    int
	MaxPerHost        int

	StopOnFirstGood bool
	BadOnError      bool
	ReadFromLine    int
	LogEnabled      bool
	WriteBads       bool
	Resume          bool
	Quiet           bool
	DryRun          bool
	VerifyTLS       bool

	Browser         string // off | auto | always
	BrowserHeadless bool
	BrowserTimeout  float64
	CaptchaProvider string
	CaptchaAPIKey   string
	CaptchaAPIURL   string
	TOTPSecret      string
	OTPCode         string
	TOTPFile        string

	UseProxies      bool
	ProxyCheck      bool
	ProxyCheckerURL string
	ProxyLink       string
	ProxyUpdate     bool
	ProxyType       string // "" | http | socks4 | socks5

	DBCheck     bool
	DBLink      string
	DBKey       string
	ReportURL   string
	ReportToken string
}

func DefaultConfig() *Config {
	return &Config{
		LinksFile:         "hosts.txt",
		LoginsFile:        "logins.txt",
		PasswordsFile:     "passwords.txt",
		ProxiesFile:       "proxy.txt",
		GoodsFile:         "goods.txt",
		BadsFile:          "bads.txt",
		WPLoginsFile:      "WPLogins.txt",
		LogFile:           "log.log",
		EnabledCMS:        []string{"wordpress", "joomla", "drupal", "modx", "bitrix", "opencart", "magento", "dle", "isp", "ftp"},
		BruteMethod:       0,
		WPAuthorMax:       10,
		GlobalConcurrency: 100,
		HostConcurrency:   4,
		ConnectTimeout:    5,
		ReadTimeout:       12,
		MaxRetries:        2,
		MaxBlockRetries:   2,
		BlockThreshold:    6,
		StopOnFirstGood:   true,
		ReadFromLine:      1,
		LogEnabled:        true,
		WriteBads:         true,
		VerifyTLS:         true,
		Browser:           "auto",
		BrowserHeadless:   true,
		BrowserTimeout:    25,
		ProxyCheckerURL:   "https://api.ipify.org",
	}
}

func resolvePath(p, base string) string {
	if p == "" {
		return ""
	}
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Clean(filepath.Join(base, p))
}

func parseINI(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	section := ""
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		i := strings.Index(line, "=")
		if i < 0 {
			continue
		}
		k := strings.TrimSpace(line[:i])
		v := strings.TrimSpace(line[i+1:])
		if section == "" || section == "main" {
			out[strings.ToLower(k)] = v
		}
	}
	return out, nil
}

func applyOptionsINI(cfg *Config, path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	m, err := parseINI(abs)
	if err != nil {
		return err
	}
	base := filepath.Dir(abs)
	get := func(k string) string { return m[strings.ToLower(k)] }
	getInt := func(k string, def int) int {
		s := get(k)
		if s == "" {
			return def
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		if err != nil {
			return def
		}
		return int(f)
	}
	pathKeys := [][3]string{
		{"LinksFilePath", "hosts.txt", ""},
		{"LoginsFilePath", "logins.txt", ""},
		{"PasswordsFilePath", "passwords.txt", ""},
		{"ProxysFilePath", "proxy.txt", ""},
		{"GoodsFilePath", "goods.txt", ""},
		{"BadsFilePath", "bads.txt", ""},
	}
	for _, pk := range pathKeys {
		v := get(pk[0])
		def := pk[1]
		var resolved string
		if v != "" {
			resolved = resolvePath(v, base)
		} else {
			resolved = filepath.Join(base, def)
		}
		switch pk[0] {
		case "LinksFilePath":
			cfg.LinksFile = resolved
		case "LoginsFilePath":
			cfg.LoginsFile = resolved
		case "PasswordsFilePath":
			cfg.PasswordsFile = resolved
		case "ProxysFilePath":
			cfg.ProxiesFile = resolved
		case "GoodsFilePath":
			cfg.GoodsFile = resolved
		case "BadsFilePath":
			cfg.BadsFile = resolved
		}
	}
	// CMS checkboxes
	enabled := []string{}
	cmsMap := [][2]string{
		{"joomla", "joomla"}, {"drupal", "drupal"}, {"wordpress", "wordpress"},
		{"modx", "modx"}, {"opencart", "opencart"}, {"bitrix", "bitrix"},
		{"ftp", "ftp"}, {"isp", "isp"}, {"dle", "dle"}, {"magento", "magento"},
	}
	anyKey := false
	for _, cm := range cmsMap {
		if _, ok := m[cm[0]]; ok {
			anyKey = true
			if getInt(cm[0], 0) == 1 {
				enabled = append(enabled, cm[1])
			}
		}
	}
	if anyKey {
		cfg.EnabledCMS = enabled
	}
	cfg.WPAuthor = getInt("wordpressAuthor", 0) == 1
	cfg.UseProxies = getInt("proxys", 0) == 1
	cfg.ProxyCheck = getInt("checkProxys", 0) == 1
	if v := get("proxyLink"); v != "" {
		cfg.ProxyLink = v
	}
	cfg.ProxyUpdate = getInt("proxyUpdate", 0) == 1
	cfg.ProxyType = get("proxyType")
	cfg.BruteMethod = getInt("bruteMethod", 0)
	if n := getInt("readFromLine", 1); n > 0 {
		cfg.ReadFromLine = n
	}
	cfg.LogEnabled = getInt("log", 0) == 1
	cfg.BadOnError = getInt("badOnError", 0) == 1
	if tc := getInt("threadCount", 4); tc > 0 {
		cfg.HostConcurrency = tc
	}
	cfg.DBCheck = getInt("DBCheck", 0) == 1
	cfg.DBLink = get("DBLink")
	cfg.DBKey = get("DBKey")
	return nil
}

func validateConfig(cfg *Config) []string {
	errs := []string{}
	checkFile := func(path, label string) {
		if path == "" {
			errs = append(errs, fmt.Sprintf("%s belum diisi", label))
			return
		}
		if _, err := os.Stat(path); err != nil {
			errs = append(errs, fmt.Sprintf("%s tidak ada: %s", label, path))
		}
	}
	checkFile(cfg.LinksFile, "links file")
	checkFile(cfg.LoginsFile, "logins file")
	checkFile(cfg.PasswordsFile, "passwords file")
	validCMS := map[string]bool{"wordpress": true, "joomla": true, "drupal": true, "modx": true,
		"bitrix": true, "opencart": true, "magento": true, "dle": true, "isp": true, "ftp": true, "browser": true}
	if cfg.ForcedCMS != "" && !validCMS[strings.ToLower(cfg.ForcedCMS)] {
		errs = append(errs, "CMS tidak dikenal: "+cfg.ForcedCMS)
	}
	return errs
}

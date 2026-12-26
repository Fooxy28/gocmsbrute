package main

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"time"
)

func proxyDefaultScheme(proxyType string) string {
	switch strings.ToLower(strings.TrimSpace(proxyType)) {
	case "1", "socks4":
		return "socks4"
	case "2", "socks5", "socks5h":
		return "socks5"
	case "0", "http", "http/https", "https":
		return "http"
	default:
		return "http"
	}
}

// parseProxyLine menerima format: ip:port, scheme://u:p@host:port, u:p@host:port, host:port;user;pass.
func parseProxyLine(raw, proxyType string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "#") {
		return ""
	}
	scheme := proxyDefaultScheme(proxyType)
	if i := strings.Index(s, "://"); i > 0 {
		sc := strings.ToLower(s[:i])
		if sc == "http" || sc == "https" || sc == "socks4" || sc == "socks5" || sc == "socks5h" {
			return s
		}
		s = s[i+3:]
	}
	if strings.Contains(s, ";") {
		parts := strings.Split(s, ";")
		hostport := strings.TrimSpace(parts[0])
		if !strings.Contains(hostport, ":") {
			return ""
		}
		if len(parts) >= 3 {
			return scheme + "://" + url.QueryEscape(strings.TrimSpace(parts[1])) + ":" +
				url.QueryEscape(strings.TrimSpace(parts[2])) + "@" + hostport
		}
		return scheme + "://" + hostport
	}
	if strings.Contains(s, "@") {
		return scheme + "://" + s
	}
	return scheme + "://" + s
}

func loadProxyLines(path string) []string {
	lines := readLines(path)
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		out = append(out, l)
	}
	return out
}

type ProxyEntry struct {
	URL           string
	Alive         bool
	Fails         int
	OK            int
	CooldownUntil time.Time
	Latency       time.Duration
}

type ProxyPool struct {
	mu      sync.Mutex
	entries []*ProxyEntry
	idx     int
}

func newProxyPool(urls []string) *ProxyPool {
	p := &ProxyPool{}
	for _, u := range urls {
		p.entries = append(p.entries, &ProxyEntry{URL: u, Alive: true})
	}
	return p
}

func (p *ProxyPool) Len() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.entries)
}

func (p *ProxyPool) AliveCount() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, e := range p.entries {
		if e.Alive {
			n++
		}
	}
	return n
}

func (p *ProxyPool) Acquire() string {
	if p == nil {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.entries) == 0 {
		return ""
	}
	now := time.Now()
	n := len(p.entries)
	for i := 0; i < n; i++ {
		e := p.entries[p.idx%n]
		p.idx++
		if e.Alive && e.CooldownUntil.Before(now) {
			return e.URL
		}
	}
	var best *ProxyEntry
	for _, e := range p.entries {
		if !e.Alive {
			continue
		}
		if best == nil || e.CooldownUntil.Before(best.CooldownUntil) {
			best = e
		}
	}
	if best != nil {
		return best.URL
	}
	return ""
}

func (p *ProxyPool) Report(proxyURL string, ok bool, latency time.Duration) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.entries {
		if e.URL == proxyURL {
			if ok {
				e.OK++
				e.Fails = 0
				e.Latency = latency
				e.Alive = true
			} else {
				e.Fails++
				backoff := time.Duration(1<<uint(minInt(e.Fails, 5))) * time.Second
				if backoff > 60*time.Second {
					backoff = 60 * time.Second
				}
				e.CooldownUntil = time.Now().Add(backoff)
				if e.Fails >= 5 {
					e.Alive = false
				}
			}
			return
		}
	}
}

func checkProxies(ctx context.Context, pool *ProxyPool, cfg *Config, checkerURL string, concurrency int) (int, int) {
	if pool == nil || len(pool.entries) == 0 {
		return 0, 0
	}
	if concurrency < 1 {
		concurrency = 10
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for _, e := range pool.entries {
		wg.Add(1)
		go func(entry *ProxyEntry) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			t0 := time.Now()
			cl, err := newHTTPClient(cfg, entry.URL)
			ok := false
			if err == nil {
				r, err := cl.Get(ctx, checkerURL, nil)
				if err == nil && r.StatusCode < 400 {
					ok = true
				}
			}
			pool.mu.Lock()
			entry.Alive = ok
			entry.Latency = time.Since(t0)
			if !ok {
				entry.Fails++
				entry.CooldownUntil = time.Now().Add(30 * time.Second)
			}
			pool.mu.Unlock()
		}(e)
	}
	wg.Wait()
	return pool.AliveCount(), len(pool.entries)
}

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// reportGood sends a found credential to the legacy brute.php handler and/or the JSON report API.
func reportGood(ctx context.Context, cfg *Config, rawURL, login, password, cms string) {
	if !cfg.DBCheck && cfg.ReportURL == "" {
		return
	}
	client := &http.Client{Timeout: 12 * time.Second}
	if cfg.DBCheck && cfg.DBLink != "" {
		form := url.Values{}
		form.Set("url", rawURL)
		form.Set("login", login)
		form.Set("password", password)
		form.Set("secret_key", cfg.DBKey)
		req, err := http.NewRequestWithContext(ctx, "POST", cfg.DBLink, strings.NewReader(form.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if resp, err := client.Do(req); err == nil {
				resp.Body.Close()
			}
		}
	}
	if cfg.ReportURL != "" {
		payload, _ := json.Marshal(map[string]string{
			"url": rawURL, "login": login, "password": password, "cms": cms,
			"found_at": time.Now().Format("2006-01-02T15:04:05"),
		})
		req, err := http.NewRequestWithContext(ctx, "POST", cfg.ReportURL, strings.NewReader(string(payload)))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			if cfg.ReportToken != "" {
				req.Header.Set("Authorization", "Bearer "+cfg.ReportToken)
			}
			if resp, err := client.Do(req); err == nil {
				resp.Body.Close()
			}
		}
	}
}

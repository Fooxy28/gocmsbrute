package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type captchaSolver interface {
	SolveRecaptcha(ctx context.Context, sitekey, pageURL, kind string) (string, error)
	SolveImage(ctx context.Context, imageBase64 string) (string, error)
}

func plainHTTP() *http.Client { return &http.Client{Timeout: 20 * time.Second} }

type TwoCaptchaSolver struct {
	Key     string
	BaseURL string
	Poll    time.Duration
	Timeout time.Duration
}

func (s *TwoCaptchaSolver) submit(ctx context.Context, params map[string]string) (string, error) {
	form := url.Values{}
	form.Set("key", s.Key)
	form.Set("json", "1")
	for k, v := range params {
		form.Set(k, v)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(s.BaseURL, "/")+"/in.php", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := plainHTTP().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var j struct {
		Status  any    `json:"status"`
		Request string `json:"request"`
	}
	if err := json.Unmarshal(data, &j); err != nil {
		return "", fmt.Errorf("2captcha in.php bukan JSON (http %d)", resp.StatusCode)
	}
	if fmt.Sprint(j.Status) != "1" {
		return "", fmt.Errorf("2captcha submit gagal: %s", j.Request)
	}
	return j.Request, nil
}

func (s *TwoCaptchaSolver) poll(ctx context.Context, taskID string) (string, error) {
	deadline := time.Now().Add(s.Timeout)
	for time.Now().Before(deadline) {
		q := url.Values{}
		q.Set("key", s.Key)
		q.Set("action", "get")
		q.Set("id", taskID)
		q.Set("json", "1")
		req, _ := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(s.BaseURL, "/")+"/res.php?"+q.Encode(), nil)
		resp, err := plainHTTP().Do(req)
		if err != nil {
			return "", err
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		var j struct {
			Status  any    `json:"status"`
			Request string `json:"request"`
		}
		if err := json.Unmarshal(data, &j); err != nil {
			return "", fmt.Errorf("2captcha res.php bukan JSON (http %d)", resp.StatusCode)
		}
		if fmt.Sprint(j.Status) == "1" {
			return j.Request, nil
		}
		if strings.Contains(j.Request, "CAPCHA_NOT_READY") || strings.Contains(j.Request, "CAPTCHA_NOT_READY") {
			select {
			case <-time.After(s.Poll):
				continue
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		return "", fmt.Errorf("2captcha solve gagal: %s", j.Request)
	}
	return "", fmt.Errorf("2captcha timeout")
}

func (s *TwoCaptchaSolver) SolveRecaptcha(ctx context.Context, sitekey, pageURL, kind string) (string, error) {
	params := map[string]string{"pageurl": pageURL}
	switch strings.ToLower(kind) {
	case "hcaptcha":
		params["method"] = "hcaptcha"
		params["sitekey"] = sitekey
	case "turnstile":
		params["method"] = "turnstile"
		params["sitekey"] = sitekey
	default:
		params["method"] = "userrecaptcha"
		params["googlekey"] = sitekey
	}
	id, err := s.submit(ctx, params)
	if err != nil {
		return "", err
	}
	return s.poll(ctx, id)
}

func (s *TwoCaptchaSolver) SolveImage(ctx context.Context, b64 string) (string, error) {
	id, err := s.submit(ctx, map[string]string{"method": "base64", "body": b64})
	if err != nil {
		return "", err
	}
	return s.poll(ctx, id)
}

type AntiCaptchaSolver struct {
	Key     string
	BaseURL string
	Poll    time.Duration
	Timeout time.Duration
}

var antiTaskTypes = map[string]string{
	"recaptcha": "RecaptchaV2TaskProxyless",
	"hcaptcha":  "HCaptchaTaskProxyless",
	"turnstile": "TurnstileTaskProxyless",
}

func (s *AntiCaptchaSolver) postJSON(ctx context.Context, path string, payload any, out any) error {
	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(s.BaseURL, "/")+path, strings.NewReader(string(b)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := plainHTTP().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("anticaptcha %s bukan JSON (http %d)", path, resp.StatusCode)
	}
	return nil
}

func (s *AntiCaptchaSolver) createTask(ctx context.Context, task map[string]any) (string, error) {
	var j struct {
		ErrorID   int    `json:"errorId"`
		ErrorCode string `json:"errorCode"`
		ErrorDesc string `json:"errorDescription"`
		TaskID    any    `json:"taskId"`
	}
	if err := s.postJSON(ctx, "/createTask", map[string]any{"clientKey": s.Key, "task": task}, &j); err != nil {
		return "", err
	}
	if j.ErrorID != 0 {
		return "", fmt.Errorf("anticaptcha error: %s %s", j.ErrorCode, j.ErrorDesc)
	}
	return fmt.Sprint(j.TaskID), nil
}

func (s *AntiCaptchaSolver) waitResult(ctx context.Context, taskID string) (string, error) {
	deadline := time.Now().Add(s.Timeout)
	for time.Now().Before(deadline) {
		var j struct {
			ErrorID   int    `json:"errorId"`
			ErrorCode string `json:"errorCode"`
			ErrorDesc string `json:"errorDescription"`
			Status    string `json:"status"`
			Solution  struct {
				GR    string `json:"gRecaptchaResponse"`
				Token string `json:"token"`
				Text  string `json:"text"`
			} `json:"solution"`
		}
		if err := s.postJSON(ctx, "/getTaskResult", map[string]any{"clientKey": s.Key, "taskId": taskID}, &j); err != nil {
			return "", err
		}
		if j.ErrorID != 0 {
			return "", fmt.Errorf("anticaptcha error: %s %s", j.ErrorCode, j.ErrorDesc)
		}
		if j.Status == "ready" {
			if j.Solution.GR != "" {
				return j.Solution.GR, nil
			}
			if j.Solution.Token != "" {
				return j.Solution.Token, nil
			}
			return j.Solution.Text, nil
		}
		select {
		case <-time.After(s.Poll):
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	return "", fmt.Errorf("anticaptcha timeout")
}

func (s *AntiCaptchaSolver) SolveRecaptcha(ctx context.Context, sitekey, pageURL, kind string) (string, error) {
	t, ok := antiTaskTypes[strings.ToLower(kind)]
	if !ok {
		t = "RecaptchaV2TaskProxyless"
	}
	id, err := s.createTask(ctx, map[string]any{"type": t, "websiteURL": pageURL, "websiteKey": sitekey})
	if err != nil {
		return "", err
	}
	return s.waitResult(ctx, id)
}

func (s *AntiCaptchaSolver) SolveImage(ctx context.Context, b64 string) (string, error) {
	id, err := s.createTask(ctx, map[string]any{"type": "ImageToTextTask", "body": b64})
	if err != nil {
		return "", err
	}
	return s.waitResult(ctx, id)
}

func makeSolver(provider, apiKey, apiURL string) captchaSolver {
	p := strings.ToLower(strings.TrimSpace(provider))
	if p == "" || p == "none" || p == "off" || apiKey == "" {
		return nil
	}
	poll := 2 * time.Second
	switch p {
	case "2captcha", "twocaptcha":
		base := apiURL
		if base == "" {
			base = "https://2captcha.com"
		}
		return &TwoCaptchaSolver{Key: apiKey, BaseURL: base, Poll: poll, Timeout: 120 * time.Second}
	case "anticaptcha", "anti-captcha":
		base := apiURL
		if base == "" {
			base = "https://api.anticaptcha.com"
		}
		return &AntiCaptchaSolver{Key: apiKey, BaseURL: base, Poll: poll, Timeout: 120 * time.Second}
	}
	return nil
}

package main

import (
	"context"
	"regexp"
	"strings"
)

var (
	otpFieldRe    = regexp.MustCompile(`(?i)(otp|2fa|two[-_ ]?factor|twofactor|auth[-_]?code|verification|verify[-_]?code|security[-_]?code|mfa|authenticator|one[-_]?time|^code$|[-_\[\.]code$|^token$|authcode|login[-_]?code)`)
	otpBadMarkers = []string{"invalid code", "incorrect code", "wrong code", "invalid otp", "incorrect otp",
		"code is invalid", "code expired", "expired code", "try again", "kode salah", "kode tidak valid",
		"verification failed", "invalid verification code"}
)

type otpForm struct {
	Action   string
	Method   string
	Inputs   []Input
	OTPField string
}

func isOTPInput(in Input) bool {
	switch in.Type {
	case "hidden", "submit", "button", "image", "reset", "file", "password":
		return false
	}
	return otpFieldRe.MatchString(in.Name) || (in.ID != "" && otpFieldRe.MatchString(in.ID))
}

func detectOTPForm(doc string) *otpForm {
	for _, m := range formRe.FindAllStringSubmatch(doc, -1) {
		fa := parseAttrs(m[1])
		inputs := parseInputs(m[2])
		hasPass := false
		for _, in := range inputs {
			if in.Type == "password" {
				hasPass = true
				break
			}
		}
		if hasPass {
			continue
		}
		for _, in := range inputs {
			if isOTPInput(in) {
				method := strings.ToLower(fa["method"])
				if method == "" {
					method = "post"
				}
				return &otpForm{Action: fa["action"], Method: method, Inputs: inputs, OTPField: in.Name}
			}
		}
	}
	low := strings.ToLower(doc)
	if !strings.Contains(low, `type="password"`) && !strings.Contains(low, `type='password'`) {
		inputs := parseInputs(doc)
		for _, in := range inputs {
			if isOTPInput(in) {
				return &otpForm{Action: "", Method: "post", Inputs: inputs, OTPField: in.Name}
			}
		}
	}
	return nil
}

// handlesOTPStep is called after login POST. Returns nil if not an OTP page.
func handleOTPStep(ctx context.Context, codes []string, client *Client, resp *Response, body string, prep *Prepared) *Outcome {
	otp := detectOTPForm(body)
	if otp == nil {
		return nil
	}
	if len(codes) == 0 {
		o := OTPRequired("2FA required (set --totp-secret / --otp-code or totp= di hosts)")
		o.Status = resp.StatusCode
		return &o
	}
	baseData := collectFields(otp.Inputs, nil, nil)
	action := strings.TrimSpace(otp.Action)
	if action == "" {
		action = resp.URL
	}
	actionURL := joinURL(resp.URL, action)
	headers := postHeaders(prep)
	headers["Referer"] = resp.URL
	lastRejected := false
	for _, code := range codes {
		data := map[string]string{}
		for k, v := range baseData {
			data[k] = v
		}
		data[otp.OTPField] = code
		r2, err := client.PostForm(ctx, actionURL, data, headers)
		if err != nil {
			o := Err("2fa http error")
			return &o
		}
		if r2.StatusCode == 429 || r2.StatusCode == 503 || r2.StatusCode == 403 {
			o := Blocked("http "+itoa(r2.StatusCode), 3.0)
			o.Status = r2.StatusCode
			return &o
		}
		if detectOTPForm(r2.Body) != nil {
			lastRejected = true
			continue
		}
		if containsAny(r2.Body, otpBadMarkers) != "" {
			lastRejected = true
			continue
		}
		if isLoginFormPresent(r2.Body, []string{prep.FieldUser, prep.FieldPass}) {
			o := Bad("2FA ditolak / kembali ke login")
			o.Status = r2.StatusCode
			return &o
		}
		if r2.StatusCode >= 400 {
			o := Err("2fa http " + itoa(r2.StatusCode))
			o.Status = r2.StatusCode
			return &o
		}
		o := Good("2FA ok")
		o.Status = r2.StatusCode
		return &o
	}
	if lastRejected {
		o := Bad("2fa code rejected")
		o.Status = resp.StatusCode
		return &o
	}
	o := Bad("2fa tidak selesai")
	o.Status = resp.StatusCode
	return &o
}

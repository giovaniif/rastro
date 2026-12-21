package sdk

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// Reference lets an application correlate opaque IDs within a namespace.
// Use a server-only key. Rotating it breaks links to earlier references.
func Reference(key []byte, namespace, value string) string {
	if len(key) < 32 || !keyName.MatchString(namespace) || value == "" {
		return Mask
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("rastro/reference/v1\x00" + namespace + "\x00" + value))
	return namespace + "#" + hex.EncodeToString(mac.Sum(nil)[:6])
}

const language = `(?:[a-z]{1,3}(?:-[a-z0-9]{2,8})*|\*)(?:;q=[01](?:\.[0-9]{1,3})?)?`

var (
	addressRef = regexp.MustCompile(`^ipv[46]#[a-f0-9]{12}$`)
	product    = regexp.MustCompile(`(?:^|[ (;])((?:Chrome|HeadlessChrome|Chromium|CriOS|Firefox|FxiOS|Edg|EdgA|EdgiOS|Safari|Version|Opera|OPR|SamsungBrowser|okhttp|CFNetwork|Darwin|Go-http-client|curl|Dalvik|Android|Windows NT|Mac OS X|CPU iPhone OS|CPU OS|iOS)[/ ][0-9]{1,6}(?:[._][0-9]{1,6}){0,4})\b`)
	technical  = map[string]*regexp.Regexp{
		"accept-language":    regexp.MustCompile("(?i)^" + language + "(?:, *" + language + ")*$"),
		"cf-ipcountry":       regexp.MustCompile(`^[A-Z]{2}$`),
		"cf-ray":             regexp.MustCompile(`^[a-fA-F0-9]{16,20}(-[A-Z]{3})?$`),
		"cf-visitor":         regexp.MustCompile(`^[{]"scheme": *"https?"[}]$`),
		"cdn-loop":           regexp.MustCompile(`^cloudflare(; *loops=[0-9]{1,3})?$`),
		"connection":         regexp.MustCompile(`(?i)^(keep-alive|close|upgrade)$`),
		"priority":           regexp.MustCompile(`^(u=[0-7](, *i)?|i)$`),
		"x-forwarded-proto":  regexp.MustCompile(`^https?$`),
		"sec-ch-ua-mobile":   regexp.MustCompile(`^\?[01]$`),
		"sec-ch-ua-platform": regexp.MustCompile(`^"(Android|iOS|Linux|Windows|macOS|Chrome OS|Unknown)"$`),
	}
	brand = regexp.MustCompile(`"(?:Chromium|Google Chrome|Microsoft Edge|Opera|Brave|Samsung Internet|Android WebView|HeadlessChrome)";v="[0-9]{1,4}"`)
)

func addresses(raw string, key []byte) string {
	parts := strings.Split(raw, ",")
	if len(parts) > 8 {
		return Mask
	}
	for i, part := range parts {
		part = strings.TrimSpace(part)
		if addressRef.MatchString(part) && len(key) == 0 {
			parts[i] = part
			continue
		}
		addr, err := netip.ParseAddr(part)
		if err != nil {
			ap, err := netip.ParseAddrPort(part)
			if err != nil {
				return Mask
			}
			addr = ap.Addr()
		}
		if len(key) < 32 || addr.Zone() != "" {
			return Mask
		}
		addr = addr.Unmap()
		family := "ipv6"
		if addr.Is4() {
			family = "ipv4"
		}
		parts[i] = Reference(key, family, addr.String())
	}
	return strings.Join(parts, ", ")
}

func headerValue(name, v, host string, key []byte) string {
	if v == Mask || len(v) > 1024 {
		return Mask
	}
	k := strings.ToLower(name)
	switch k {
	case "x-forwarded-for", "cf-connecting-ip", "x-real-ip":
		return addresses(v, key)
	case "user-agent", "sec-ch-ua":
		// Extract known versions only. Device names and arbitrary tokens stay out.
		pattern, sep := product, " "
		if k == "sec-ch-ua" {
			pattern, sep = brand, ", "
		}
		var tokens []string
		for _, m := range pattern.FindAllStringSubmatch(v, 8) {
			if k == "sec-ch-ua" {
				tokens = append(tokens, m[0])
			} else {
				tokens = append(tokens, m[1])
			}
		}
		if len(tokens) > 0 {
			return strings.Join(tokens, sep)
		}
		return Mask
	case "origin", "referer":
		u, err := url.Parse(v)
		if err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.User == nil && u.Host != "" && strings.EqualFold(u.Host, host) && len(host) <= 256 && !unsafe.MatchString(host) {
			return u.Scheme + "://" + u.Host
		}
		return Mask
	}
	if len(v) > 256 || unsafe.MatchString(v) {
		return Mask
	}
	if safeHeader.MatchString(k) {
		return v
	}
	if pattern := technical[k]; pattern != nil && pattern.MatchString(v) {
		return v
	}
	return Mask
}

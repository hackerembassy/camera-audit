package gateway

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const (
	haJWTSubject   = "home-assistant"
	haJWTAudience  = "camera-audit-home-assistant"
	haJWTIssuer    = "camera-audit"
	haJWTHeader    = `{"alg":"HS256","typ":"JWT"}`
	maxHALoginBody = 16 << 10
	maxClockSkew   = time.Minute
)

type haJWTClaims struct {
	Subject  string `json:"sub"`
	Audience string `json:"aud"`
	Issuer   string `json:"iss"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
}

type haLoginBody struct {
	User     string `json:"user"`
	Password string `json:"password"`
}

func (g *Gateway) isHomeAssistantHost(requestHost string) bool {
	configured := normalizeHost(g.cfg.HomeAssistantIngress.Host)
	return configured != "" && normalizeHost(requestHost) == configured
}

func normalizeHost(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	return strings.Trim(strings.TrimSuffix(value, "."), "[]")
}

func (g *Gateway) serveHomeAssistant(w http.ResponseWriter, r *http.Request) {
	clientIP, ok := g.homeAssistantClientIP(r)
	if !ok {
		g.log.Warn("Home Assistant ingress rejected client", "remote_addr", directRemoteIP(r))
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.URL.Path == "/api/login" {
		g.serveHomeAssistantLogin(w, r, clientIP)
		return
	}
	if !g.validateHomeAssistantAuthorization(r.Header.Get("Authorization"), time.Now().UTC()) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="camera-audit-home-assistant"`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodGet && isEmptyHomeAssistantHistory(r.URL.Path) {
		writeHAJSON(w, http.StatusOK, []any{})
		return
	}
	if isHiddenHomeAssistantMedia(r.URL.Path) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			http.NotFound(w, r)
		} else {
			http.Error(w, "forbidden", http.StatusForbidden)
		}
		return
	}
	if !isAllowedHomeAssistantRoute(r) {
		g.log.Warn("Home Assistant ingress denied route", "method", r.Method, "path", r.URL.Path, "remote_addr", clientIP)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	g.prepareHomeAssistantUpstream(r, clientIP)
	g.serveFrigate(w, r, "", false, "Home Assistant", clientIP)
}

func (g *Gateway) serveHomeAssistantLogin(w http.ResponseWriter, r *http.Request, clientIP string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if retryAfter, limited := g.homeAssistantLoginLimited(clientIP, time.Now().UTC()); limited {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
		http.Error(w, "too many login attempts", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxHALoginBody)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var body haLoginBody
	if err := decoder.Decode(&body); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "invalid login request", http.StatusBadRequest)
		return
	}
	cfg := g.cfg.HomeAssistantIngress
	validUser := subtle.ConstantTimeCompare([]byte(body.User), []byte(cfg.Username)) == 1
	validPassword := subtle.ConstantTimeCompare([]byte(body.Password), []byte(cfg.Password)) == 1
	if !validUser || !validPassword {
		g.recordHomeAssistantLoginFailure(clientIP, time.Now().UTC())
		http.Error(w, "login failed", http.StatusUnauthorized)
		return
	}
	now := time.Now().UTC()
	token, err := g.signHomeAssistantToken(now)
	if err != nil {
		g.log.Error("sign Home Assistant token", "error", err)
		http.Error(w, "authentication unavailable", http.StatusInternalServerError)
		return
	}
	maxAge := int(cfg.SessionLength.Value().Seconds())
	http.SetCookie(w, &http.Cookie{
		Name: "frigate_token", Value: token, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

func (g *Gateway) signHomeAssistantToken(now time.Time) (string, error) {
	payload, err := json.Marshal(haJWTClaims{
		Subject: haJWTSubject, Audience: haJWTAudience, Issuer: haJWTIssuer,
		IssuedAt: now.Unix(), Expires: now.Add(g.cfg.HomeAssistantIngress.SessionLength.Value()).Unix(),
	})
	if err != nil {
		return "", err
	}
	encode := base64.RawURLEncoding.EncodeToString
	unsigned := encode([]byte(haJWTHeader)) + "." + encode(payload)
	mac := hmac.New(sha256.New, []byte(g.cfg.HomeAssistantIngress.JWTSecret))
	_, _ = mac.Write([]byte(unsigned))
	return unsigned + "." + encode(mac.Sum(nil)), nil
}

func (g *Gateway) validateHomeAssistantAuthorization(value string, now time.Time) bool {
	const prefix = "Bearer "
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	parts := strings.Split(strings.TrimSpace(strings.TrimPrefix(value, prefix)), ".")
	if len(parts) != 3 {
		return false
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var metadata struct {
		Algorithm string `json:"alg"`
		Type      string `json:"typ"`
	}
	if json.Unmarshal(header, &metadata) != nil || metadata.Algorithm != "HS256" || metadata.Type != "JWT" {
		return false
	}
	unsigned := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, []byte(g.cfg.HomeAssistantIngress.JWTSecret))
	_, _ = mac.Write([]byte(unsigned))
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !hmac.Equal(signature, mac.Sum(nil)) {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var claims haJWTClaims
	if json.Unmarshal(payload, &claims) != nil {
		return false
	}
	return claims.Subject == haJWTSubject && claims.Audience == haJWTAudience && claims.Issuer == haJWTIssuer &&
		claims.Expires > now.Unix() && claims.IssuedAt <= now.Add(maxClockSkew).Unix()
}

func (g *Gateway) homeAssistantLoginLimited(clientIP string, now time.Time) (int, bool) {
	g.haLoginMu.Lock()
	defer g.haLoginMu.Unlock()
	failures := pruneLoginFailures(g.haLoginFailures[clientIP], now)
	g.haLoginFailures[clientIP] = failures
	perSecond, perMinute, perHour := 0, 0, len(failures)
	for _, failure := range failures {
		if now.Sub(failure) < time.Second {
			perSecond++
		}
		if now.Sub(failure) < time.Minute {
			perMinute++
		}
	}
	return 1, perSecond >= 1 || perMinute >= 5 || perHour >= 20
}

func (g *Gateway) recordHomeAssistantLoginFailure(clientIP string, now time.Time) {
	g.haLoginMu.Lock()
	defer g.haLoginMu.Unlock()
	g.haLoginFailures[clientIP] = append(pruneLoginFailures(g.haLoginFailures[clientIP], now), now)
}

func pruneLoginFailures(failures []time.Time, now time.Time) []time.Time {
	cutoff := now.Add(-time.Hour)
	kept := failures[:0]
	for _, failure := range failures {
		if failure.After(cutoff) {
			kept = append(kept, failure)
		}
	}
	return kept
}

func (g *Gateway) homeAssistantClientIP(r *http.Request) (string, bool) {
	direct := directRemoteIP(r)
	addr, err := netip.ParseAddr(direct)
	if err != nil {
		return "", false
	}
	client := addr
	if containsPrefix(g.haTrusted, addr) {
		forwarded := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-For"), ",")[0])
		client, err = netip.ParseAddr(forwarded)
		if err != nil {
			return "", false
		}
	}
	return client.String(), containsPrefix(g.haAllowed, client)
}

func directRemoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(r.RemoteAddr, "[]")
}

func containsPrefix(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func (g *Gateway) prepareHomeAssistantUpstream(r *http.Request, clientIP string) {
	cfg := g.cfg.HomeAssistantIngress
	stripProxyIdentity(r.Header, g.cfg.IdentityHeader)
	r.Header.Del("Authorization")
	r.Header.Del("Proxy-Authorization")
	r.Header.Del("Cookie")
	r.Header.Set(cfg.UpstreamUserHeader, cfg.UpstreamUser)
	r.Header.Set(cfg.UpstreamRoleHeader, cfg.UpstreamRole)
	r.Header.Set("X-Forwarded-For", clientIP)
	r.Header.Set("X-Real-IP", clientIP)
}

func isEmptyHomeAssistantHistory(requestPath string) bool {
	if requestPath == "/api/events" || requestPath == "/api/events/summary" || requestPath == "/api/review" {
		return true
	}
	parts := strings.Split(strings.Trim(requestPath, "/"), "/")
	return (len(parts) == 3 && parts[0] == "api" && parts[2] == "recordings") ||
		(len(parts) == 4 && parts[0] == "api" && parts[2] == "recordings" && parts[3] == "summary")
}

func isHiddenHomeAssistantMedia(requestPath string) bool {
	for _, prefix := range []string{
		"/api/events/", "/api/review/", "/api/vod/", "/vod/", "/recordings/", "/clips/", "/exports/",
		"/api/export/", "/api/exports", "/api/cases/",
	} {
		if strings.HasPrefix(requestPath, prefix) {
			return true
		}
	}
	return false
}

func isAllowedHomeAssistantRoute(r *http.Request) bool {
	switch r.URL.Path {
	case "/api/version", "/api/stats", "/api/config":
		return r.Method == http.MethodGet
	case "/api/go2rtc/webrtc":
		return r.Method == http.MethodPost && singleQueryToken(r, "src")
	case "/live/mse/api/ws", "/live/webrtc/api/ws", "/api/go2rtc/api/ws":
		return r.Method == http.MethodGet && singleQueryToken(r, "src")
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) == 3 && parts[0] == "api" && parts[1] != "" && parts[2] == "latest.jpg" {
		return r.Method == http.MethodGet || r.Method == http.MethodHead
	}
	if len(parts) == 4 && parts[0] == "api" && parts[1] != "" && parts[2] == "ptz" && parts[3] == "info" {
		return r.Method == http.MethodGet
	}
	return len(parts) == 3 && parts[0] == "live" && parts[1] == "jsmpeg" && parts[2] != "" &&
		r.Method == http.MethodGet
}

func singleQueryToken(r *http.Request, key string) bool {
	values := r.URL.Query()[key]
	return len(values) == 1 && values[0] != "" && !strings.Contains(values[0], "/")
}

func writeHAJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

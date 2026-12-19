package gateway

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"xkem.am/camera-audit/internal/audit"
	"xkem.am/camera-audit/internal/config"
	"xkem.am/camera-audit/internal/store"
)

const testHAJWTSecret = "0123456789abcdef0123456789abcdef"

func TestHomeAssistantLoginAndConstrainedProxy(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		if r.Header.Get("X-Forwarded-User") != "home-assistant" || r.Header.Get("X-Forwarded-Groups") != "home_assistant" {
			http.Error(w, "missing fixed identity", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("X-Proxy-Secret") != "gateway-secret" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			http.Error(w, "credentials crossed upstream boundary", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"service":"frigate"}`))
	}))
	defer upstream.Close()

	gateway, _, cleanup := newHomeAssistantTestGateway(t, upstream.URL)
	defer cleanup()
	server := httptest.NewServer(gateway)
	defer server.Close()

	token := homeAssistantLogin(t, server.URL, "ha.example.test", "192.0.2.10")
	request := newHARequest(t, http.MethodGet, server.URL+"/api/config", token)
	request.Host = "ha.example.test"
	request.Header.Set("X-Forwarded-For", "192.0.2.10")
	request.Header.Set("X-Forwarded-User", "mallory")
	request.Header.Set("X-Forwarded-Groups", "admin")
	request.Header.Set("Cookie", "frigate_token=must-not-reach-upstream")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		payload, _ := io.ReadAll(response.Body)
		t.Fatalf("status=%s body=%s", response.Status, payload)
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("upstream calls=%d, want one", upstreamCalls.Load())
	}
}

func TestHomeAssistantHistoryIsEmptyAndMediaIsHidden(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		upstreamCalls.Add(1)
	}))
	defer upstream.Close()
	gateway, _, cleanup := newHomeAssistantTestGateway(t, upstream.URL)
	defer cleanup()
	server := httptest.NewServer(gateway)
	defer server.Close()
	token := homeAssistantLogin(t, server.URL, "ha.example.test", "192.0.2.10")

	for _, requestPath := range []string{
		"/api/events?limit=50", "/api/events/summary", "/api/review", "/api/workshop/recordings", "/api/workshop/recordings/summary",
	} {
		response := doHARequest(t, server.URL+requestPath, token)
		payload, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || strings.TrimSpace(string(payload)) != "[]" {
			t.Errorf("%s: status=%s body=%q", requestPath, response.Status, payload)
		}
	}
	for _, requestPath := range []string{
		"/api/events/event-id", "/api/events/event-id/snapshot.jpg", "/api/review/review-id/clip.mp4", "/vod/workshop/start/1/end/2/index.m3u8", "/recordings/2026/08/28/workshop/clip.mp4",
	} {
		response := doHARequest(t, server.URL+requestPath, token)
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status=%s, want 404", requestPath, response.Status)
		}
	}
	request := newHARequest(t, http.MethodPost, server.URL+"/api/events/workshop/person/create", token)
	request.Host = "ha.example.test"
	request.Header.Set("X-Forwarded-For", "192.0.2.10")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("mutation status=%s, want 403", response.Status)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("constrained requests reached Frigate %d times", upstreamCalls.Load())
	}
}

func TestHomeAssistantAuthenticationAndSourceRestrictions(t *testing.T) {
	upstream := httptest.NewServer(http.NotFoundHandler())
	defer upstream.Close()
	gateway, _, cleanup := newHomeAssistantTestGateway(t, upstream.URL)
	defer cleanup()
	server := httptest.NewServer(gateway)
	defer server.Close()

	login := httptest.NewRequest(http.MethodPost, server.URL+"/api/login", strings.NewReader(`{"user":"homeassistant","password":"password"}`))
	login.Host = "ha.example.test"
	login.RemoteAddr = "127.0.0.1:1234"
	recorder := httptest.NewRecorder()
	gateway.ServeHTTP(recorder, login)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("missing forwarded client status=%d, want 403", recorder.Code)
	}

	request := httptest.NewRequest(http.MethodGet, server.URL+"/api/config", nil)
	request.Host = "ha.example.test"
	request.RemoteAddr = "127.0.0.1:1234"
	request.Header.Set("X-Forwarded-For", "192.0.2.10")
	recorder = httptest.NewRecorder()
	gateway.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("missing bearer status=%d, want 401", recorder.Code)
	}

	now := time.Now().UTC()
	token, err := gateway.signHomeAssistantToken(now)
	if err != nil {
		t.Fatal(err)
	}
	if !gateway.validateHomeAssistantAuthorization("Bearer "+token, now) {
		t.Fatal("fresh token was rejected")
	}
	if gateway.validateHomeAssistantAuthorization("Bearer "+token+"x", now) {
		t.Fatal("tampered token was accepted")
	}
	if gateway.validateHomeAssistantAuthorization("Bearer "+token, now.Add(25*time.Hour)) {
		t.Fatal("expired token was accepted")
	}
}

func TestHomeAssistantRoutePolicy(t *testing.T) {
	for _, tt := range []struct {
		method, target string
		allowed        bool
	}{
		{http.MethodGet, "http://ha/api/version", true},
		{http.MethodGet, "http://ha/api/stats", true},
		{http.MethodGet, "http://ha/api/config", true},
		{http.MethodGet, "http://ha/api/workshop/latest.jpg?h=720", true},
		{http.MethodHead, "http://ha/api/workshop/latest.jpg", true},
		{http.MethodGet, "http://ha/api/workshop/ptz/info", true},
		{http.MethodPost, "http://ha/api/go2rtc/webrtc?src=workshop", true},
		{http.MethodGet, "http://ha/live/mse/api/ws?src=workshop", true},
		{http.MethodGet, "http://ha/live/webrtc/api/ws?src=workshop", true},
		{http.MethodGet, "http://ha/live/webrtc/api/ws", false},
		{http.MethodGet, "http://ha/live/webrtc/api/ws?src=one&src=two", false},
		{http.MethodPost, "http://ha/live/webrtc/api/ws?src=workshop", false},
		{http.MethodGet, "http://ha/api/go2rtc/api/ws?src=workshop", true},
		{http.MethodGet, "http://ha/live/jsmpeg/workshop", true},
		{http.MethodPost, "http://ha/api/config", false},
		{http.MethodPost, "http://ha/api/go2rtc/webrtc", false},
		{http.MethodGet, "http://ha/api/go2rtc/streams", false},
		{http.MethodGet, "http://ha/api/events", false},
		{http.MethodGet, "http://ha/api/workshop/latest.jpg/extra", false},
	} {
		r := httptest.NewRequest(tt.method, tt.target, nil)
		if got := isAllowedHomeAssistantRoute(r); got != tt.allowed {
			t.Errorf("%s %s allowed=%v, want %v", tt.method, tt.target, got, tt.allowed)
		}
	}
}

func TestHomeAssistantLoginRateLimit(t *testing.T) {
	upstream := httptest.NewServer(http.NotFoundHandler())
	defer upstream.Close()
	gateway, _, cleanup := newHomeAssistantTestGateway(t, upstream.URL)
	defer cleanup()
	server := httptest.NewServer(gateway)
	defer server.Close()

	badLogin := func() *http.Response {
		request, err := http.NewRequest(http.MethodPost, server.URL+"/api/login", strings.NewReader(`{"user":"homeassistant","password":"wrong"}`))
		if err != nil {
			t.Fatal(err)
		}
		request.Host = "ha.example.test"
		request.Header.Set("X-Forwarded-For", "192.0.2.10")
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	first := badLogin()
	first.Body.Close()
	if first.StatusCode != http.StatusUnauthorized {
		t.Fatalf("first failure status=%s", first.Status)
	}
	second := badLogin()
	second.Body.Close()
	if second.StatusCode != http.StatusTooManyRequests || second.Header.Get("Retry-After") == "" {
		t.Fatalf("limited failure status=%s retry-after=%q", second.Status, second.Header.Get("Retry-After"))
	}
}

func TestHomeAssistantLatestSnapshotIsAuditedAsService(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("jpeg"))
	}))
	defer upstream.Close()
	gateway, auditStore, cleanup := newHomeAssistantTestGateway(t, upstream.URL)
	defer cleanup()
	server := httptest.NewServer(gateway)
	defer server.Close()
	token := homeAssistantLogin(t, server.URL, "ha.example.test", "192.0.2.10")

	response := doHARequest(t, server.URL+"/api/workshop/latest.jpg", token)
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("snapshot status=%s", response.Status)
	}
	events, err := auditStore.RecentFrigate(context.Background(), 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Kind != "snapshot_live" || events[0].Actor != "Home Assistant" || events[0].RemoteAddr != "192.0.2.10" {
		t.Fatalf("events=%#v", events)
	}
}

func newHomeAssistantTestGateway(t *testing.T, upstreamURL string) (*Gateway, *store.Store, func()) {
	t.Helper()
	auditStore, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{
		FrigateURL: upstreamURL, FrigateProxySecret: "gateway-secret",
		IdentityHeader: "X-authentik-username", ActivityWindow: config.Duration(time.Minute),
		HomeAssistantIngress: config.HomeAssistantIngress{
			Enabled: true, Host: "ha.example.test", TrustedProxies: []string{"127.0.0.0/8"}, AllowedClients: []string{"192.0.2.10/32"},
			Username: "homeassistant", Password: "password", JWTSecret: testHAJWTSecret, SessionLength: config.Duration(24 * time.Hour),
			UpstreamUserHeader: "X-Forwarded-User", UpstreamRoleHeader: "X-Forwarded-Groups", UpstreamUser: "home-assistant", UpstreamRole: "home_assistant",
		},
	}
	manager, err := audit.New(cfg, auditStore, log)
	if err != nil {
		auditStore.Close()
		t.Fatal(err)
	}
	gateway, err := New(cfg, manager, auditStore, log)
	if err != nil {
		auditStore.Close()
		t.Fatal(err)
	}
	return gateway, auditStore, func() { _ = auditStore.Close() }
}

func homeAssistantLogin(t *testing.T, baseURL, host, clientIP string) string {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, baseURL+"/api/login", strings.NewReader(`{"user":"homeassistant","password":"password"}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Host = host
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Forwarded-For", clientIP)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		payload, _ := io.ReadAll(response.Body)
		t.Fatalf("login status=%s body=%s", response.Status, payload)
	}
	for _, cookie := range response.Cookies() {
		if cookie.Name == "frigate_token" {
			return cookie.Value
		}
	}
	t.Fatal("login response did not include frigate_token")
	return ""
}

func newHARequest(t *testing.T, method, rawURL, token string) *http.Request {
	t.Helper()
	request, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	return request
}

func doHARequest(t *testing.T, rawURL, token string) *http.Response {
	t.Helper()
	request := newHARequest(t, http.MethodGet, rawURL, token)
	request.Host = "ha.example.test"
	request.Header.Set("X-Forwarded-For", "192.0.2.10")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

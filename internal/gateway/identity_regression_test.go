package gateway

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"xkem.am/camera-audit/internal/audit"
	"xkem.am/camera-audit/internal/config"
)

func TestAuditUntrustedCustomIdentity(t *testing.T) {
	var received http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received = r.Header.Clone(); w.WriteHeader(204) }))
	defer upstream.Close()
	cfg := config.Config{FrigateURL: upstream.URL, IdentityHeader: "X-authentik-username", FrigateProxySecret: "daemon-secret", TrustedProxies: []string{"10.0.0.0/8"}, HomeAssistantIngress: config.HomeAssistantIngress{Enabled: true, Host: "ha.example", UpstreamUserHeader: "X-HA-User", UpstreamRoleHeader: "X-HA-Role"}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager, _ := audit.New(cfg, nil, log)
	g, err := New(cfg, manager, nil, log)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "http://browser.example/api/config", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("X-HA-User", "admin")
	r.Header.Set("X-HA-Role", "admin")
	g.ServeHTTP(httptest.NewRecorder(), r)
	if received.Get("X-HA-User") != "" || received.Get("X-HA-Role") != "" {
		t.Fatalf("untrusted identity forwarded: user=%q role=%q daemon secret=%q", received.Get("X-HA-User"), received.Get("X-HA-Role"), received.Get("X-Proxy-Secret"))
	}
}

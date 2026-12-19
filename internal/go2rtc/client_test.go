package go2rtc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSanitizedDOTRemovesConnectionTitles(t *testing.T) {
	graph := `digraph {
"192.0.2.1" [group=host];
1 [group=producer, label="rtsp", title="format_name=rtsp\nurl=rtsp://user:secret@camera/user=admin_password=path-secret?token=query-secret\nsource=ffmpeg:rtsp://user:other-secret@cam/path\nuser_agent=agent-secret"];
"192.0.2.1" -> 1 [label="1.69 GB"];
1 -> 2 [label="123 B"];
2 [group=node, label="h264", title="codec_name=h264\nwidth=1920"];
3 [group=consumer, label="", title="source=ffmpeg:camera#password=empty-format-secret"];
4 [group=consumer, label="mse/fmp4", title="url=rtsp://user:secret@camera/live"];
5 [group=producer, label="webrtc/creality", title="source=secret"];
}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(graph)) }))
	defer server.Close()
	got, err := New(server.URL, "", "").SanitizedDOT(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"secret", "user=admin", "rtsp://", "title="} {
		if strings.Contains(got, secret) {
			t.Fatalf("sanitized graph retained %q: %s", secret, got)
		}
	}
	for _, expected := range []string{`1 [group=producer, label="rtsp"]`, `"192.0.2.1" -> 1`, `2 [group=node, label="h264"]`, `4 [group=consumer, label="mse/fmp4"]`, `5 [group=producer, label="webrtc/creality"]`} {
		if !strings.Contains(got, expected) {
			t.Fatalf("sanitized graph lost topology %q: %s", expected, got)
		}
	}
}

func TestSanitizedDOTRejectsUnknownStatements(t *testing.T) {
	for _, graph := range []string{
		"digraph {\n1 [group=producer, label=\"rtsp\", title=\"incomplete-secret];\n}",
		"digraph {\nsecret_attribute=\"secret\";\n}",
		"digraph {\n1 [group=producer, label=\"rtsp://user:secret@host\", title=\"value\"];\n}",
	} {
		if got, err := sanitizeDOT(graph); err == nil || got != "" {
			t.Fatalf("unknown graph was accepted: %q, %v", got, err)
		}
	}
}

func TestEndpoints(t *testing.T) {
	tests := []struct {
		base, streams, dot string
	}{
		{"http://frigate:1984", "http://frigate:1984/api/streams", "http://frigate:1984/api/streams.dot"},
		{"http://frigate:1984/api", "http://frigate:1984/api/streams", "http://frigate:1984/api/streams.dot"},
		{"http://frigate:5000/api/go2rtc", "http://frigate:5000/api/go2rtc/streams", "http://frigate:5000/api/go2rtc/streams.dot"},
	}
	for _, tt := range tests {
		streams, dot := endpoints(tt.base)
		if streams != tt.streams || dot != tt.dot {
			t.Errorf("endpoints(%q)=(%q,%q), want (%q,%q)", tt.base, streams, dot, tt.streams, tt.dot)
		}
	}
}

func TestBasicAuthIsSentToBothEndpoints(t *testing.T) {
	seen := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok || username != "audit" || password != "secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		seen[r.URL.Path] = true
		switch r.URL.Path {
		case "/api/streams":
			_, _ = w.Write([]byte(`{}`))
		case "/api/streams.dot":
			_, _ = w.Write([]byte(`digraph {}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := New(server.URL, "audit", "secret")
	if _, err := client.Streams(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SanitizedDOT(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !seen["/api/streams"] || !seen["/api/streams.dot"] {
		t.Fatalf("authenticated requests not seen on both endpoints: %#v", seen)
	}
}

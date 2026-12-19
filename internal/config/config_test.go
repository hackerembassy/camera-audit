package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadDefaultsAndEnvironment(t *testing.T) {
	t.Setenv("TEST_DB", filepath.Join(t.TempDir(), "audit.db"))
	p := filepath.Join(t.TempDir(), "config.yaml")
	data := []byte("frigate_url: https://frigate:8971\ngo2rtc_url: http://frigate:1984\ndatabase: ${TEST_DB}\ntrusted_proxies: [127.0.0.0/8]\n")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":8080" || c.Timezone != "UTC" || c.SnapshotLease.Value().Seconds() != 75 || c.Telegram.BatchWindow.Value().Minutes() != 5 ||
		c.HomeAssistantIngress.SessionLength.Value() != 24*time.Hour || c.HomeAssistantIngress.UpstreamRole != "home_assistant" || c.Database == "${TEST_DB}" {
		t.Fatalf("defaults or expansion missing: %#v", c)
	}
}

func TestLoadStreamCameraMappings(t *testing.T) {
	for _, tt := range []struct {
		name, mapping string
		valid         bool
	}{
		{"Frigate main and sub streams", "  front: [front]\n  front_sub: [front]\n  shared: [front, driveway]\n", true},
		{"empty targets", "  front_sub: []\n", false},
		{"empty stream", "  '': [front]\n", false},
		{"reserved birdseye stream", "  birdseye: [front]\n", false},
		{"reserved camera", "  front_sub: [birdseye]\n", false},
		{"duplicate camera", "  shared: [front, front]\n", false},
		{"invalid camera topic", "  front_sub: ['front/room']\n", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.yaml")
			data := "frigate_url: https://frigate:8971\ngo2rtc_url: http://frigate:1984\ndatabase: audit.db\ntrusted_proxies: [127.0.0.0/8]\nstream_cameras:\n" + tt.mapping
			if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(p)
			if (err == nil) != tt.valid {
				t.Fatalf("Load() error=%v, valid=%v", err, tt.valid)
			}
			if tt.valid && (len(cfg.StreamCameras["shared"]) != 2 || cfg.StreamCameras["front_sub"][0] != "front") {
				t.Fatalf("mappings lost: %#v", cfg.StreamCameras)
			}
		})
	}
}

func TestLoadValidatesHomeAssistantIngress(t *testing.T) {
	valid := `
home_assistant_ingress:
  enabled: true
  host: frigate-ha.example.test
  trusted_proxies: [127.0.0.0/8]
  allowed_clients: [192.0.2.10/32]
  username: homeassistant
  password: long-password
  jwt_secret: 0123456789abcdef0123456789abcdef
`
	for _, tt := range []struct {
		name, ingress, want string
	}{
		{name: "valid", ingress: valid},
		{name: "missing clients", ingress: strings.Replace(valid, "  allowed_clients: [192.0.2.10/32]\n", "", 1), want: "allowed_clients"},
		{name: "bad client", ingress: strings.Replace(valid, "192.0.2.10/32", "bad-network", 1), want: "allowed client"},
		{name: "short secret", ingress: strings.Replace(valid, "0123456789abcdef0123456789abcdef", "short", 1), want: "jwt_secret"},
		{name: "invalid header", ingress: valid + "  upstream_user_header: Bad Header\n", want: "invalid upstream header"},
		{name: "reserved header", ingress: valid + "  upstream_user_header: Authorization\n", want: "reserved"},
		{name: "invalid duration", ingress: valid + "  session_length: 0s\n", want: "session_length"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.yaml")
			data := "frigate_url: https://frigate:8971\ngo2rtc_url: http://frigate:1984\ndatabase: audit.db\ntrusted_proxies: [127.0.0.0/8]\n" + tt.ingress
			if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(p)
			if tt.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if !cfg.HomeAssistantIngress.Enabled || cfg.HomeAssistantIngress.UpstreamUserHeader != "X-authentik-username" {
					t.Fatalf("home assistant defaults missing: %#v", cfg.HomeAssistantIngress)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Load() error=%v, want %q", err, tt.want)
			}
		})
	}
}

func TestLoadAcceptsIANAAndRejectsInvalidTimezone(t *testing.T) {
	for _, tt := range []struct {
		name     string
		timezone string
		wantErr  bool
	}{
		{name: "IANA", timezone: "Asia/Yerevan"},
		{name: "invalid", timezone: "Asia/Yerevn", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.yaml")
			data := []byte("frigate_url: https://frigate:8971\ngo2rtc_url: http://frigate:1984\ndatabase: audit.db\ntrusted_proxies: [127.0.0.0/8]\ntimezone: " + tt.timezone + "\n")
			if err := os.WriteFile(p, data, 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(p)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Load() error=%v, wantErr=%v", err, tt.wantErr)
			}
			if err == nil {
				location, err := cfg.Location()
				if err != nil || location.String() != tt.timezone {
					t.Fatalf("location=%v err=%v", location, err)
				}
			}
		})
	}
}

func TestLoadRejectsPartialGo2RTCAuthentication(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	data := []byte("frigate_url: https://frigate:8971\ngo2rtc_url: http://frigate:1984\ngo2rtc_username: audit\ndatabase: audit.db\ntrusted_proxies: [127.0.0.0/8]\n")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("expected partial go2rtc credentials to be rejected")
	}
}

func TestLoadRejectsConflictingFrigateTLSOptions(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	data := []byte("frigate_url: https://frigate:8971\nfrigate_tls_ca_file: ca.pem\nfrigate_tls_insecure_skip_verify: true\ngo2rtc_url: http://frigate:1984\ndatabase: audit.db\ntrusted_proxies: [127.0.0.0/8]\n")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("expected conflicting Frigate TLS settings to be rejected")
	}
}

func TestLoadRejectsNonPositiveDurations(t *testing.T) {
	for _, field := range []string{"poll_interval", "activity_window", "snapshot_lease", "privacy_clear_delay", "retention"} {
		t.Run(field, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.yaml")
			data := []byte("frigate_url: https://frigate:8971\ngo2rtc_url: http://frigate:1984\ndatabase: audit.db\ntrusted_proxies: [127.0.0.0/8]\n" + field + ": 0s\n")
			if err := os.WriteFile(p, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(p); err == nil || !strings.Contains(err.Error(), field) {
				t.Fatalf("Load() error=%v, want error for %s", err, field)
			}
		})
	}
}

func TestLoadRejectsInvalidUpstreamURLs(t *testing.T) {
	for _, tt := range []struct {
		name, frigateURL, go2rtcURL string
	}{
		{name: "relative Frigate URL", frigateURL: "frigate:8971", go2rtcURL: "http://frigate:1984"},
		{name: "unsupported go2rtc scheme", frigateURL: "https://frigate:8971", go2rtcURL: "ftp://frigate/streams"},
		{name: "embedded credentials", frigateURL: "https://admin:secret@frigate:8971", go2rtcURL: "http://frigate:1984"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.yaml")
			data := []byte("frigate_url: " + tt.frigateURL + "\ngo2rtc_url: " + tt.go2rtcURL + "\ndatabase: audit.db\ntrusted_proxies: [127.0.0.0/8]\n")
			if err := os.WriteFile(p, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(p); err == nil {
				t.Fatal("expected invalid upstream URL to be rejected")
			}
		})
	}
}

func TestLoadRejectsIncompleteEnabledMQTT(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	data := []byte("frigate_url: https://frigate:8971\ngo2rtc_url: http://frigate:1984\ndatabase: audit.db\ntrusted_proxies: [127.0.0.0/8]\nmqtt:\n  enabled: true\n")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("expected incomplete enabled MQTT configuration to be rejected")
	}
}

func TestLoadValidatesEnabledTelegram(t *testing.T) {
	for _, telegram := range []string{
		"telegram:\n  enabled: true\n",
		"telegram:\n  enabled: true\n  bot_token: token\n  chat_id: chat\n  batch_window: 0s\n",
	} {
		p := filepath.Join(t.TempDir(), "config.yaml")
		data := []byte("frigate_url: https://frigate:8971\ngo2rtc_url: http://frigate:1984\ndatabase: audit.db\ntrusted_proxies: [127.0.0.0/8]\n" + telegram)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "Telegram") && !strings.Contains(err.Error(), "telegram") {
			t.Fatalf("Load() error=%v, want Telegram validation error", err)
		}
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	data := []byte("frigate_url: https://frigate:8971\ngo2rtc_url: http://frigate:1984\ndatabase: audit.db\ntrusted_proxies: [127.0.0.0/8]\npoll_intervall: 2s\n")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "poll_intervall") {
		t.Fatalf("Load() error=%v, want unknown-field error", err)
	}
}

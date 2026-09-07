package audit

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
	"xkem.am/camera-audit/internal/config"
	"xkem.am/camera-audit/internal/model"
	"xkem.am/camera-audit/internal/store"
)

func TestAuditPrivacySurvivesWriteFailure(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"room":{"consumers":[{"id":1,"protocol":"rtsp","remote_addr":"192.0.2.1:1234"}]}}`)
	}))
	defer upstream.Close()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, _ := New(config.Config{Go2RTCURL: upstream.URL}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.Close()
	m.poll(context.Background())
	m.tick(time.Now())
	c := m.Current()
	if c.Fresh && !c.Privacy["room"] {
		t.Fatalf("successful inventory with viewer reports fresh=%v, sessions=%d, privacy=%v after persistence failure", c.Fresh, len(c.Sessions), c.Privacy)
	}
}

func TestAuditIdleCameraGetsInitialState(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"room":{"consumers":[]}}`) }))
	defer upstream.Close()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, _ := New(config.Config{Go2RTCURL: upstream.URL}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	states := map[string]bool{}
	m.SetObserver(func(camera string, active bool) { states[camera] = active })
	m.poll(context.Background())
	m.tick(time.Now())
	if _, exists := states["room"]; !exists {
		t.Fatalf("idle camera never sent to MQTT discovery: observer states=%v, dashboard privacy=%v", states, m.Current().Privacy)
	}
}

func TestAuditStrongerSignalCorrectsActor(t *testing.T) {
	now := time.Now()
	const ua = "Mozilla/5.0 AppleWebKit/605.1.15"
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, err := s.Start(context.Background(), model.Event{Kind: "stream", Camera: "room", Actor: "unknown", StartedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	m, _ := New(config.Config{}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	m.sessions["room/1"] = &model.ActiveSession{EventID: id, Camera: "room", RemoteAddr: "192.0.2.2", UserAgent: ua, StartedAt: now}
	m.RecordSignal(context.Background(), "room", "alice", "person", "correlated", "192.0.2.1", ua, now)
	if m.sessions["room/1"].Actor != "alice" {
		t.Fatal("initial UA-only correlation missing")
	}
	m.RecordSignal(context.Background(), "room", "bob", "person", "correlated", "192.0.2.2", ua, now.Add(time.Second))
	selected, ok := m.matchSignal("room", "192.0.2.2", ua, now.Add(time.Second))
	if !ok || selected.actor != "bob" {
		t.Fatal("test setup: stronger signal was not selected")
	}
	events, err := s.Recent(context.Background(), 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if events[0].Actor != "bob" || m.sessions["room/1"].Actor != "bob" {
		t.Fatalf("matcher selected bob, but live actor=%q persisted actor=%q", m.sessions["room/1"].Actor, events[0].Actor)
	}
}

func TestPrivacyTrackingRecoversPersistence(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"room":{"consumers":[{"id":1,"protocol":"rtsp"}]}}`)
	}))
	defer upstream.Close()
	broken, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	broken.Close()
	m, _ := New(config.Config{Go2RTCURL: upstream.URL, SnapshotLease: config.Duration(time.Minute), PrivacyClearDelay: config.Duration(time.Second)}, broken, slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := time.Now()
	m.poll(context.Background())
	m.StartHTTP(context.Background(), "snapshot_live", "snapshot", "", "alice", "person", "exact", "http", "", "", now)
	ws := m.StartHTTP(context.Background(), "mse", "socket", "", "alice", "person", "exact", "ws", "", "", now)
	m.tick(now)
	for _, camera := range []string{"room", "snapshot", "socket"} {
		if !m.Current().Privacy[camera] {
			t.Fatalf("missing privacy for %s", camera)
		}
	}
	if ws >= 0 {
		t.Fatalf("missing transient connection handle: %d", ws)
	}
	healthy, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer healthy.Close()
	m.store = healthy
	m.poll(context.Background())
	m.StartHTTP(context.Background(), "snapshot_live", "snapshot", "", "alice", "person", "exact", "http", "", "", now.Add(time.Second))
	events, err := healthy.Recent(context.Background(), 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("expected recovered stream and snapshot, got %v", events)
	}
	m.EndHTTP(context.Background(), ws, now)
	m.tick(now.Add(2 * time.Minute))
	m.tick(now.Add(2*time.Minute + 2*time.Second))
	if m.Current().Privacy["socket"] || m.Current().Privacy["snapshot"] {
		t.Fatal("privacy survived disconnect/lease expiry")
	}
}

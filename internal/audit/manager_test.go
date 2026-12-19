package audit

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"xkem.am/camera-audit/internal/config"
	"xkem.am/camera-audit/internal/model"
	"xkem.am/camera-audit/internal/store"
)

func TestHostOnly(t *testing.T) {
	tests := map[string]string{
		"192.168.1.2:54321":                     "192.168.1.2",
		"127.0.0.1:54321 forwarded 192.168.1.3": "192.168.1.3",
		"udp4 host 192.168.1.4:5555":            "192.168.1.4",
		"[2001:db8::1]:8555":                    "2001:db8::1",
	}
	for input, want := range tests {
		if got := hostOnly(input); got != want {
			t.Errorf("hostOnly(%q)=%q, want %q", input, got, want)
		}
	}
}

func TestBirdseyeUsesWebSocketLayoutBeforeFallback(t *testing.T) {
	m := &Manager{
		cfg:        config.Config{BirdseyeCameras: []string{"fallback"}},
		sessions:   map[string]*model.ActiveSession{"birdseye/1": {Camera: "birdseye"}},
		activities: make(map[string]model.Activity),
		liveHTTP:   make(map[int64]liveHTTP),
		leases:     make(map[string]activityLease),
		privacy:    make(map[string]bool),
		zeroSince:  make(map[string]time.Time),
	}
	controlID := m.BirdseyeControlOpened()
	m.UpdateBirdseyeLayout(controlID, []string{"workshop", "hall", "workshop", "birdseye", ""})
	m.tick(time.Now())

	current := m.Current()
	if !reflect.DeepEqual(current.BirdseyeLayout, []string{"hall", "workshop"}) {
		t.Fatalf("unexpected Birdseye layout: %v", current.BirdseyeLayout)
	}
	if !current.Privacy["hall"] || !current.Privacy["workshop"] || current.Privacy["fallback"] || current.Privacy["birdseye"] {
		t.Fatalf("unexpected privacy fan-out: %v", current.Privacy)
	}
}

func TestBirdseyeFallsBackWithoutControlWebSocket(t *testing.T) {
	m := &Manager{
		cfg:        config.Config{BirdseyeCameras: []string{"fallback"}},
		sessions:   map[string]*model.ActiveSession{"birdseye/1": {Camera: "birdseye"}},
		activities: make(map[string]model.Activity),
		liveHTTP:   make(map[int64]liveHTTP),
		leases:     make(map[string]activityLease),
		privacy:    make(map[string]bool),
		zeroSince:  make(map[string]time.Time),
	}
	m.tick(time.Now())

	current := m.Current()
	if current.BirdseyeLayoutSource != "fallback" || !current.Privacy["fallback"] {
		t.Fatalf("fallback was not used: %#v", current)
	}
}

func TestBirdseyeLayoutExpiresWithSupplyingControlWebSocket(t *testing.T) {
	m := &Manager{cfg: config.Config{BirdseyeCameras: []string{"fallback"}}}
	supplyingID := m.BirdseyeControlOpened()
	idleID := m.BirdseyeControlOpened()
	defer m.BirdseyeControlClosed(idleID)
	m.UpdateBirdseyeLayout(supplyingID, []string{"workshop"})
	m.BirdseyeControlClosed(supplyingID)

	current := m.Current()
	if current.BirdseyeLayoutSource != "fallback" || !reflect.DeepEqual(current.BirdseyeLayout, []string{"fallback"}) {
		t.Fatalf("stale WebSocket layout remained authoritative: %#v", current)
	}
}

func TestBirdseyeLayoutReturnsToLatestRemainingControlWebSocket(t *testing.T) {
	m := &Manager{cfg: config.Config{BirdseyeCameras: []string{"fallback"}}}
	first := m.BirdseyeControlOpened()
	second := m.BirdseyeControlOpened()
	m.UpdateBirdseyeLayout(first, []string{"hall"})
	m.UpdateBirdseyeLayout(second, []string{"workshop"})
	m.BirdseyeControlClosed(second)

	current := m.Current()
	if current.BirdseyeLayoutSource != "websocket" || !reflect.DeepEqual(current.BirdseyeLayout, []string{"hall"}) {
		t.Fatalf("latest remaining WebSocket layout was not restored: %#v", current)
	}
}

func TestCurrentSessionsUseDeterministicFirstObservedOrder(t *testing.T) {
	firstSeen := time.Date(2026, 8, 6, 7, 0, 0, 0, time.UTC)
	m := &Manager{sessions: map[string]*model.ActiveSession{
		"workshop/20": {Key: "workshop/20", Camera: "workshop", ConnectionID: 20, StartedAt: firstSeen},
		"hall/30":     {Key: "hall/30", Camera: "hall", ConnectionID: 30, StartedAt: firstSeen.Add(-time.Second)},
		"hall/20":     {Key: "hall/20", Camera: "hall", ConnectionID: 20, StartedAt: firstSeen},
		"hall/10":     {Key: "hall/10", Camera: "hall", ConnectionID: 10, StartedAt: firstSeen},
	}}

	want := []string{"hall/30", "hall/10", "hall/20", "workshop/20"}
	for attempt := 0; attempt < 20; attempt++ {
		current := m.Current()
		got := make([]string, 0, len(current.Sessions))
		for _, session := range current.Sessions {
			got = append(got, session.Key)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("session order=%v, want %v", got, want)
		}
	}
}

func TestHomeAssistantSignalDoesNotClaimUnrelatedConsumer(t *testing.T) {
	now := time.Now()
	m := &Manager{signals: []signal{{camera: "workshop", actor: "Home Assistant", actorType: "service", confidence: "correlated", remote: "10.0.0.2", userAgent: "HomeAssistant", at: now}}}
	got, ok := m.matchSignal("workshop", "udp4 host 10.0.0.99:50000", "Mozilla/5.0", now.Add(time.Second))
	if ok {
		t.Fatalf("unrelated consumer was claimed: %#v %v", got, ok)
	}
}

func TestPersonSignalDoesNotMatchAddressSubstring(t *testing.T) {
	now := time.Now()
	m := &Manager{signals: []signal{{camera: "workshop", actor: "alice", actorType: "person", confidence: "correlated", remote: "10.0.0.1", at: now}}}
	if got, ok := m.matchSignal("workshop", "udp4 host 110.0.0.10:50000", "", now.Add(time.Second)); ok {
		t.Fatalf("unrelated address was correlated: %#v", got)
	}
}

func TestPersonSignalMayCrossHomeAssistantProxyWithSameBrowser(t *testing.T) {
	now := time.Now()
	const safari = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/27.0 Safari/605.1.15"
	m := &Manager{signals: []signal{{camera: "doorbell_sub", actor: "alice", actorType: "person", confidence: "correlated", remote: "37.186.119.0", userAgent: safari, at: now}}}
	got, ok := m.matchSignal("doorbell_sub", "10.13.37.3:49152", safari, now.Add(8*time.Second))
	if !ok || got.actor != "alice" || got.actorType != "person" {
		t.Fatalf("proxied browser signal was not correlated: %#v %v", got, ok)
	}
}

func TestPersonSignalDoesNotCrossProxyWhenBrowserIdentityIsAmbiguous(t *testing.T) {
	now := time.Now()
	const safari = "Mozilla/5.0 AppleWebKit/605.1.15 Version/27.0 Safari/605.1.15"
	m := &Manager{signals: []signal{
		{camera: "doorbell_sub", actor: "alice", actorType: "person", remote: "192.0.2.1", userAgent: safari, at: now},
		{camera: "doorbell_sub", actor: "bob", actorType: "person", remote: "192.0.2.2", userAgent: safari, at: now},
	}}
	if got, ok := m.matchSignal("doorbell_sub", "10.13.37.3:49152", safari, now.Add(time.Second)); ok {
		t.Fatalf("ambiguous browser signal was correlated: %#v", got)
	}
}

func TestClassifyInfersInteractiveBrowserAsPerson(t *testing.T) {
	m := &Manager{}
	actor, actorType, confidence, _, _ := m.classify("doorbell_sub", "ws", "10.13.37.3:49152", "Mozilla/5.0 AppleWebKit/605.1.15 Version/27.0 Safari/605.1.15")
	if actor != "Browser viewer (10.13.37.3)" || actorType != "person" || confidence != "inferred" {
		t.Fatalf("browser classification=%q %q %q", actor, actorType, confidence)
	}
}

func TestIdentityConfidenceOnlyUpgrades(t *testing.T) {
	for _, tt := range []struct {
		current, candidate string
		want               bool
	}{
		{current: "service/device", candidate: "inferred", want: true},
		{current: "inferred", candidate: "correlated", want: true},
		{current: "correlated", candidate: "inferred"},
		{current: "exact", candidate: "correlated"},
	} {
		if got := shouldUpgradeIdentity(tt.current, tt.candidate); got != tt.want {
			t.Errorf("shouldUpgradeIdentity(%q,%q)=%v, want %v", tt.current, tt.candidate, got, tt.want)
		}
	}
}

func TestClassifierFirstMatch(t *testing.T) {
	cfg := config.Config{Rules: []config.Rule{
		{Name: "frigate", Stream: "*", UserAgent: "(?i)frigate", Actor: "Frigate", Suppressed: true},
		{Name: "lan", Stream: "work*", RemoteCIDR: "192.168.0.0/16", Actor: "LAN device"},
	}}
	m, err := New(cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	actor, _, _, suppressed, rule := m.classify("workshop", "tcp", "192.168.1.2:1234", "FFmpeg Frigate/1")
	if actor != "Frigate" || !suppressed || rule != "frigate" {
		t.Fatalf("unexpected classification: %q %v %q", actor, suppressed, rule)
	}
}

func TestFFmpegPipeConsumerRequiresMatchingLocalProducer(t *testing.T) {
	const source = "ffmpeg:downstairs#audio=aac#audio=opus"
	consumer := model.Consumer{ID: 117, FormatName: "nut", Protocol: "pipe", Source: source}
	producer := model.Consumer{ID: 120, FormatName: "nut", Protocol: "pipe", Source: source}
	for _, tt := range []struct {
		name     string
		camera   string
		consumer model.Consumer
		producer model.Consumer
		want     bool
	}{
		{"matching producer", "downstairs", consumer, producer, true},
		{"RTSP output", "downstairs", consumer, model.Consumer{FormatName: "rtsp", Protocol: "rtsp+tcp", Source: source}, true},
		{"AAC output", "downstairs", consumer, model.Consumer{FormatName: "adts", Protocol: "pipe", Source: source}, true},
		{"configured producer during startup", "downstairs", consumer, model.Consumer{URL: source}, true},
		{"unrelated URL on active producer", "downstairs", consumer, model.Consumer{FormatName: "rtsp", Protocol: "rtsp+tcp", URL: source}, false},
		{"no producer", "downstairs", consumer, model.Consumer{}, false},
		{"wrong camera", "fridge", consumer, producer, false},
		{"different source", "downstairs", consumer, model.Consumer{FormatName: "nut", Protocol: "pipe", Source: "ffmpeg:downstairs#audio=other"}, false},
		{"different format", "downstairs", model.Consumer{FormatName: "other", Protocol: "pipe", Source: source}, producer, false},
		{"remote client", "downstairs", model.Consumer{FormatName: "nut", Protocol: "pipe", Source: source, RemoteAddr: "192.0.2.1:1234"}, producer, false},
		{"client user agent", "downstairs", model.Consumer{FormatName: "nut", Protocol: "pipe", Source: source, UserAgent: "viewer"}, producer, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			streams := map[string]model.Stream{"output": {Producers: []model.Consumer{tt.producer}}}
			if got := isFFmpegPipeCandidate(tt.camera, tt.consumer, streams) && hasFFmpegProducer(tt.consumer.Source, streams); got != tt.want {
				t.Fatalf("FFmpeg pipe classification=%v want %v", got, tt.want)
			}
		})
	}
}

func TestAutoFFmpegSourceMatchesGo2RTC111Rewrites(t *testing.T) {
	for _, tt := range []struct {
		name, configured, actual string
		want                     bool
	}{
		{"opus with reordered options", "ffmpeg:room#audio=auto#output=rtsp#hardware", "ffmpeg:room#audio=opus/16000#hardware=#output=rtsp", true},
		{"aac", "ffmpeg:room#audio=auto", "ffmpeg:room#audio=aac/16000", true},
		{"pcm", "ffmpeg:room#audio=auto", "ffmpeg:room#audio=pcma/8000", true},
		{"different camera", "ffmpeg:room#audio=auto", "ffmpeg:other#audio=opus/16000", false},
		{"different option", "ffmpeg:room#audio=auto#output=rtsp", "ffmpeg:room#audio=opus/16000#output=nut", false},
		{"extra option", "ffmpeg:room#audio=auto", "ffmpeg:room#audio=opus/16000#hardware", false},
		{"unsupported codec", "ffmpeg:room#audio=auto", "ffmpeg:room#audio=flac", false},
		{"multiple audio", "ffmpeg:room#audio=auto", "ffmpeg:room#audio=opus/16000#audio=aac/16000", false},
		{"video parameter", "ffmpeg:room#audio=auto#video=h264", "ffmpeg:room#audio=opus/16000#video=h264", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchesAutoFFmpegSource(tt.configured, tt.actual); got != tt.want {
				t.Fatalf("matchesAutoFFmpegSource=%v, want %v", got, tt.want)
			}
		})
	}
}

func TestAutoFFmpegStartupInventoryRecognized(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// During Start, go2rtc serializes the wrapper as format_name=ffmpeg
		// and appends its configured URL, while its input uses the new codec.
		_, _ = io.WriteString(w, `{"room":{"producers":[{"id":7,"format_name":"ffmpeg","url":"ffmpeg:room#audio=auto#output=rtsp#hardware"}],"consumers":[{"id":8,"format_name":"nut","protocol":"pipe","source":"ffmpeg:room#audio=opus/16000#hardware=#output=rtsp","bytes_send":1000}]}}`)
	}))
	defer server.Close()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := New(config.Config{Go2RTCURL: server.URL}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	m.poll(context.Background())
	m.tick(time.Now().Add(45 * time.Second))
	current := m.Current()
	if len(current.Sessions) != 1 || !current.Sessions[0].Suppressed || current.Sessions[0].PrivacyPendingUntil != nil || current.Privacy["room"] {
		t.Fatalf("auto startup not recognized: %#v", current)
	}
	events, err := s.RecentStreams(context.Background(), 10, "room")
	if err != nil || len(events) != 1 || !events[0].Suppressed || events[0].Actor != "go2rtc FFmpeg" {
		t.Fatalf("auto startup history=%#v err=%v", events, err)
	}
}

func TestFFmpegPipeAliasesRequireSameConsumerEvidence(t *testing.T) {
	source := "ffmpeg:main#audio=aac"
	pipe := model.Consumer{ID: 117, FormatName: "nut", Protocol: "pipe", Source: source}
	streams := map[string]model.Stream{
		"main":  {Consumers: []model.Consumer{pipe}, Producers: []model.Consumer{{FormatName: "nut", Protocol: "pipe", Source: source}}},
		"alias": {Consumers: []model.Consumer{pipe}},
	}
	if !isFFmpegPipeCandidate("alias", pipe, streams) || !hasFFmpegProducer(pipe.Source, streams) {
		t.Fatal("aliased internal pipe was not recognized")
	}
	forged := pipe
	forged.ID++
	if isFFmpegPipeCandidate("alias", forged, streams) {
		t.Fatal("alias was accepted without the canonical consumer ID")
	}
	delete(streams, "main")
	if isFFmpegPipeCandidate("alias", pipe, streams) {
		t.Fatal("alias was accepted without the canonical stream")
	}
}

func TestAliasedPipeDoesNotActivateMappedCamera(t *testing.T) {
	const inventory = `{"main":{"producers":[{"id":120,"format_name":"nut","protocol":"pipe","source":"ffmpeg:main#audio=aac"}],"consumers":[{"id":117,"format_name":"nut","protocol":"pipe","source":"ffmpeg:main#audio=aac"}]},"alias":{"producers":[{"id":120,"format_name":"nut","protocol":"pipe","source":"ffmpeg:main#audio=aac"}],"consumers":[{"id":117,"format_name":"nut","protocol":"pipe","source":"ffmpeg:main#audio=aac"}]}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, inventory) }))
	defer server.Close()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := New(config.Config{Go2RTCURL: server.URL, StreamCameras: map[string][]string{"main": {"front"}, "alias": {"front"}}}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	m.poll(context.Background())
	m.tick(time.Now())
	current := m.Current()
	if len(current.Sessions) != 2 || current.Privacy["front"] {
		t.Fatalf("alias privacy: %#v", current)
	}
	for _, session := range current.Sessions {
		if !session.Suppressed {
			t.Fatalf("alias pipe was not suppressed: %#v", session)
		}
	}
}

func TestGo2RTC111InventoryPipeAndCameraMapping(t *testing.T) {
	// Representative /api/streams JSON using the fields serialized by go2rtc
	// v1.11.0's Stream, pipeConsumer and exec producer implementations.
	fixture, err := os.ReadFile("testdata/go2rtc-1.11-streams.json")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(fixture) }))
	defer server.Close()
	s, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := config.Config{Go2RTCURL: server.URL, PrivacyClearDelay: config.Duration(time.Second), StreamCameras: map[string][]string{
		"doorbell_sub": {"doorbell"}, "shared_sub": {"front", "driveway"},
	}}
	m, err := New(cfg, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	states := make(map[string]bool)
	m.SetObserver(func(camera string, active bool) { states[camera] = active })
	m.poll(context.Background())
	m.tick(time.Now())
	current := m.Current()
	for _, session := range current.Sessions {
		switch session.Key {
		case "downstairs/117", "workshop/210", "startup/310":
			if !session.Suppressed || session.SuppressionRule != ffmpegPipeRule {
				t.Fatalf("internal pipe not recognized: %#v", session)
			}
		case "doorbell_sub/14005", "shared_sub/440":
			if session.Suppressed {
				t.Fatalf("viewer was suppressed: %#v", session)
			}
		}
	}
	if len(current.Sessions) != 5 {
		t.Fatalf("sessions=%#v", current.Sessions)
	}
	for _, camera := range []string{"doorbell", "front", "driveway"} {
		if !current.Privacy[camera] || !states[camera] {
			t.Fatalf("mapped camera %s not active: privacy=%v states=%v", camera, current.Privacy, states)
		}
	}
	for _, camera := range []string{"doorbell_sub", "shared_sub", "downstairs", "workshop", "startup"} {
		if current.Privacy[camera] {
			t.Fatalf("unexpected privacy for %s: %v", camera, current.Privacy)
		}
	}
}

func TestFFmpegPipeGraceExpiresWithoutReset(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"room":{"producers":[{"url":"ffmpeg:room#audio=aac"}],"consumers":[{"id":1,"format_name":"nut","protocol":"pipe","source":"ffmpeg:room#audio=opus/16000"}]}}`)
	}))
	defer server.Close()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := New(config.Config{Go2RTCURL: server.URL}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	m.poll(context.Background())
	first := m.Current().Sessions[0]
	if first.PrivacyPendingUntil == nil {
		t.Fatal("missing bounded grace")
	}
	m.poll(context.Background())
	second := m.Current().Sessions[0]
	if second.PrivacyPendingUntil == nil || !second.PrivacyPendingUntil.Equal(*first.PrivacyPendingUntil) {
		t.Fatal("repeat poll reset the grace period")
	}
	m.tick(first.PrivacyPendingUntil.Add(-time.Millisecond))
	if m.Current().Privacy["room"] {
		t.Fatal("pipe alerted during startup grace")
	}
	m.tick(first.PrivacyPendingUntil.Add(time.Millisecond))
	if !m.Current().Privacy["room"] {
		t.Fatal("unconfirmed pipe did not alert after grace expired")
	}
}

func TestFFmpegPipeGraceDoesNotDelayOtherViewers(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"room":{"consumers":[{"id":1,"format_name":"nut","protocol":"pipe","source":"ffmpeg:room#audio=opus"},{"id":2,"format_name":"rtsp","protocol":"rtsp+tcp","remote_addr":"192.0.2.40:1234","user_agent":"viewer"}]}}`)
	}))
	defer server.Close()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := New(config.Config{Go2RTCURL: server.URL}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	m.poll(context.Background())
	m.tick(time.Now())
	if !m.Current().Privacy["room"] {
		t.Fatal("a pending FFmpeg pipe delayed an independent viewer")
	}
}

func TestPendingPipeSurvivesPollingInterruptions(t *testing.T) {
	var outage atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if outage.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, `{"room":{"consumers":[{"id":1,"format_name":"nut","protocol":"pipe","source":"ffmpeg:room#audio=opus"}]}}`)
	}))
	defer server.Close()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := New(config.Config{Go2RTCURL: server.URL, StreamCameras: map[string][]string{"room": {"physical"}}}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	m.poll(ctx)
	first := m.Current().Sessions[0]
	deadline := *first.PrivacyPendingUntil
	for range 3 {
		outage.Store(true)
		m.poll(ctx)
		outage.Store(false)
		m.poll(ctx)
		current := m.Current()
		if len(current.Sessions) != 1 || current.Sessions[0].PrivacyPendingUntil == nil || !current.Sessions[0].PrivacyPendingUntil.Equal(deadline) {
			t.Fatalf("outage reset the pending deadline: %#v", current.Sessions)
		}
	}
	m.tick(deadline.Add(time.Millisecond))
	if !m.Current().Privacy["physical"] {
		t.Fatal("unconfirmed pipe did not alert after interruptions")
	}
	events, err := s.RecentStreams(ctx, 10, "room")
	if err != nil || len(events) != 4 {
		t.Fatalf("outage intervals=%#v err=%v", events, err)
	}
	for _, event := range events[1:] {
		if event.EndedAt == nil {
			t.Fatalf("pre-outage interval not closed: %#v", event)
		}
	}
}

func TestPendingPipeMissingAfterOutageStillAlerts(t *testing.T) {
	var state atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch state.Load() {
		case 0:
			_, _ = io.WriteString(w, `{"room":{"consumers":[{"id":1,"format_name":"nut","protocol":"pipe","source":"ffmpeg:room#audio=opus"}]}}`)
		case 1:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		default:
			_, _ = io.WriteString(w, `{"room":{"consumers":[]}}`)
		}
	}))
	defer server.Close()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := New(config.Config{Go2RTCURL: server.URL}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	m.poll(ctx)
	m.tick(time.Now())
	state.Store(1)
	m.poll(ctx)
	state.Store(2)
	m.poll(ctx)
	m.tick(time.Now())
	if !m.Current().Privacy["room"] {
		t.Fatal("unresolved pipe vanished across an outage without alerting")
	}
}

func TestPendingPipeConfirmedAcrossOutageDoesNotLeaveUnknownHistory(t *testing.T) {
	var state atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch state.Load() {
		case 0:
			_, _ = io.WriteString(w, `{"room":{"consumers":[{"id":1,"format_name":"nut","protocol":"pipe","source":"ffmpeg:room#audio=opus"}]}}`)
		case 1:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		default:
			_, _ = io.WriteString(w, `{"room":{"producers":[{"id":2,"format_name":"nut","protocol":"pipe","source":"ffmpeg:room#audio=opus"}],"consumers":[{"id":1,"format_name":"nut","protocol":"pipe","source":"ffmpeg:room#audio=opus"}]}}`)
		}
	}))
	defer server.Close()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := New(config.Config{Go2RTCURL: server.URL}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	m.poll(ctx)
	state.Store(1)
	m.poll(ctx)
	state.Store(0)
	m.poll(ctx)
	state.Store(1)
	m.poll(ctx)
	state.Store(2)
	m.poll(ctx)
	m.tick(time.Now())
	if m.Current().Privacy["room"] {
		t.Fatal("confirmed pipe generated an alert")
	}
	events, err := s.RecentStreams(ctx, 10, "room")
	if err != nil || len(events) != 3 {
		t.Fatalf("history=%#v err=%v", events, err)
	}
	for _, event := range events {
		if !event.Suppressed || event.Actor != "go2rtc FFmpeg" {
			t.Fatalf("false unknown history remains: %#v", events)
		}
	}
	if events[0].EndedAt != nil || events[1].EndedAt == nil || events[2].EndedAt == nil {
		t.Fatalf("outage intervals were merged: %#v", events)
	}
}

func TestShortLivedUnconfirmedPipeAlertsMappedCamera(t *testing.T) {
	var present atomic.Bool
	present.Store(true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if present.Load() {
			_, _ = io.WriteString(w, `{"room_sub":{"consumers":[{"id":1,"format_name":"nut","protocol":"pipe","source":"ffmpeg:room_sub#audio=opus"}]}}`)
			return
		}
		_, _ = io.WriteString(w, `{"room_sub":{"consumers":[]}}`)
	}))
	defer server.Close()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := New(config.Config{Go2RTCURL: server.URL, PrivacyClearDelay: config.Duration(time.Second), StreamCameras: map[string][]string{"room_sub": {"room"}}}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	m.poll(ctx)
	m.tick(time.Now())
	if m.Current().Privacy["room"] {
		t.Fatal("pipe alerted before verification finished")
	}
	present.Store(false)
	m.poll(ctx)
	m.poll(ctx)
	now := time.Now()
	m.tick(now)
	if !m.Current().Privacy["room"] {
		t.Fatal("short-lived unconfirmed pipe never alerted")
	}
	m.tick(now.Add(time.Second))
	m.tick(now.Add(3 * time.Second))
	if m.Current().Privacy["room"] {
		t.Fatal("short-session alert did not clear")
	}
	events, err := s.RecentStreams(ctx, 10, "room_sub")
	if err != nil || len(events) != 1 || events[0].Suppressed || events[0].EndedAt == nil {
		t.Fatalf("unconfirmed history=%#v err=%v", events, err)
	}
}

func TestPendingPipeConfirmedBeforeDeadlineUpdatesHistory(t *testing.T) {
	var producer atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if producer.Load() {
			_, _ = io.WriteString(w, `{"room":{"producers":[{"id":2,"format_name":"nut","protocol":"pipe","source":"ffmpeg:room#audio=opus"}],"consumers":[{"id":1,"format_name":"nut","protocol":"pipe","source":"ffmpeg:room#audio=opus"}]}}`)
			return
		}
		_, _ = io.WriteString(w, `{"room":{"consumers":[{"id":1,"format_name":"nut","protocol":"pipe","source":"ffmpeg:room#audio=opus"}]}}`)
	}))
	defer server.Close()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := New(config.Config{Go2RTCURL: server.URL}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	m.poll(ctx)
	first := m.Current().Sessions[0]
	producer.Store(true)
	m.poll(ctx)
	m.tick(time.Now())
	current := m.Current()
	if len(current.Sessions) != 1 || current.Sessions[0].EventID != first.EventID || !current.Sessions[0].Suppressed || current.Privacy["room"] {
		t.Fatalf("confirmed session=%#v", current)
	}
	events, err := s.RecentStreams(ctx, 10, "room")
	if err != nil || len(events) != 1 || !events[0].Suppressed || events[0].Actor != "go2rtc FFmpeg" || events[0].EndedAt != nil {
		t.Fatalf("confirmed history=%#v err=%v", events, err)
	}
}

func TestPendingPipeConfirmedAfterDeadlineStillAlerts(t *testing.T) {
	var producer atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if producer.Load() {
			_, _ = io.WriteString(w, `{"room":{"producers":[{"id":2,"format_name":"nut","protocol":"pipe","source":"ffmpeg:room#audio=opus"}],"consumers":[{"id":1,"format_name":"nut","protocol":"pipe","source":"ffmpeg:room#audio=opus"}]}}`)
			return
		}
		_, _ = io.WriteString(w, `{"room":{"consumers":[{"id":1,"format_name":"nut","protocol":"pipe","source":"ffmpeg:room#audio=opus"}]}}`)
	}))
	defer server.Close()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := New(config.Config{Go2RTCURL: server.URL}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	m.poll(ctx)
	deadline := time.Now().Add(-time.Second)
	m.sessions["room/1"].PrivacyPendingUntil = &deadline
	producer.Store(true)
	m.poll(ctx)
	m.tick(time.Now())
	if !m.Current().Privacy["room"] {
		t.Fatal("late confirmation erased an expired unconfirmed observation")
	}
	events, err := s.RecentStreams(ctx, 10, "room")
	if err != nil || len(events) != 2 || !events[0].Suppressed || events[1].Suppressed {
		t.Fatalf("late confirmation history=%#v err=%v", events, err)
	}
}

func TestGraphRefreshClearsStaleStateAndRecovers(t *testing.T) {
	var invalid atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if invalid.Load() {
			_, _ = io.WriteString(w, "digraph {\nnew_unsupported_attribute=secret;\n}")
		} else {
			_, _ = io.WriteString(w, "digraph {\n1 [group=consumer, label=\"mse/fmp4\", title=\"source=secret\"];\n}")
		}
	}))
	defer server.Close()
	m, err := New(config.Config{Go2RTCURL: server.URL}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	m.refreshDOT(context.Background())
	if current := m.Current(); !current.GraphAvailable || current.SanitizedGraph == "" {
		t.Fatalf("valid graph unavailable: %#v", current)
	}
	invalid.Store(true)
	m.refreshDOT(context.Background())
	if current := m.Current(); current.GraphAvailable || current.SanitizedGraph != "" {
		t.Fatalf("invalid graph left stale data: %#v", current)
	}
	invalid.Store(false)
	m.refreshDOT(context.Background())
	if current := m.Current(); !current.GraphAvailable || current.SanitizedGraph == "" {
		t.Fatalf("graph did not recover: %#v", current)
	}
}

func TestMappedPrivacyAggregatesStreamsAndBirdseye(t *testing.T) {
	now := time.Now()
	m := &Manager{
		cfg: config.Config{PrivacyClearDelay: config.Duration(time.Second), StreamCameras: map[string][]string{
			"front_sub": {"front"}, "shared": {"front", "driveway"}, "front": {"other"},
		}},
		sessions: map[string]*model.ActiveSession{"front_sub/1": {Camera: "front_sub"}, "shared/2": {Camera: "shared"}},
		privacy:  map[string]bool{}, zeroSince: map[string]time.Time{},
		birdseyeControlConns: map[uint64]birdseyeControl{},
	}
	m.tick(now)
	if !m.Current().Privacy["front"] || !m.Current().Privacy["driveway"] || m.Current().Privacy["other"] {
		t.Fatalf("mapping was not aggregated exactly once: %v", m.Current().Privacy)
	}
	delete(m.sessions, "front_sub/1")
	m.tick(now.Add(2 * time.Second))
	if !m.Current().Privacy["front"] {
		t.Fatal("shared stream did not keep front active")
	}
	delete(m.sessions, "shared/2")
	m.tick(now.Add(3 * time.Second))
	m.tick(now.Add(5 * time.Second))
	if m.Current().Privacy["front"] || m.Current().Privacy["driveway"] {
		t.Fatal("mapped state did not clear")
	}
	id := m.BirdseyeControlOpened()
	m.UpdateBirdseyeLayout(id, []string{"front"})
	m.sessions["birdseye/9"] = &model.ActiveSession{Camera: "birdseye"}
	m.tick(now.Add(6 * time.Second))
	if !m.Current().Privacy["front"] || m.Current().Privacy["other"] {
		t.Fatalf("birdseye camera was remapped: %v", m.Current().Privacy)
	}
}

func TestMappedPrivacyDistinguishesFrigateCameraAndStreamRoutes(t *testing.T) {
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := config.Config{SnapshotLease: config.Duration(time.Minute), StreamCameras: map[string][]string{
		"front_sub": {"front"}, "front": {"other"},
	}}
	m, err := New(cfg, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	m.StartHTTP(context.Background(), "snapshot_live", "front", "", "alice", "person", "exact", "http", "", "", now)
	id := m.StartHTTP(context.Background(), "jsmpeg", "front", "", "alice", "person", "exact", "ws", "", "", now)
	m.tick(now)
	if !m.Current().Privacy["front"] || m.Current().Privacy["other"] {
		t.Fatalf("physical camera endpoints incorrectly remapped: %v", m.Current().Privacy)
	}
	m.EndHTTP(context.Background(), id, now)
	id = m.StartHTTP(context.Background(), "mse", "front", "", "alice", "person", "exact", "ws", "", "", now)
	m.tick(now)
	if !m.Current().Privacy["front"] || !m.Current().Privacy["other"] {
		t.Fatalf("stream and physical camera endpoints were not both tracked: %v", m.Current().Privacy)
	}
	m.EndHTTP(context.Background(), id, now)
}

func TestPollClassifiesPipeAndPreservesUnknownViewerPrivacy(t *testing.T) {
	var hasProducer atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		producer := ""
		if hasProducer.Load() {
			producer = `{"id":120,"format_name":"nut","protocol":"pipe","source":"ffmpeg:downstairs#audio=aac#audio=opus"}`
		}
		_, _ = io.WriteString(w, `{"downstairs":{"producers":[`+producer+`],"consumers":[{"id":117,"format_name":"nut","protocol":"pipe","source":"ffmpeg:downstairs#audio=aac#audio=opus"}]},"fridge":{"consumers":[{"id":126,"format_name":"nut","protocol":"pipe","source":"unknown"}]}}`)
	}))
	defer server.Close()
	s, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := New(config.Config{Go2RTCURL: server.URL, PrivacyClearDelay: config.Duration(time.Second)}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	m.poll(ctx)
	m.tick(time.Now())
	if m.Current().Privacy["downstairs"] || !m.Current().Privacy["fridge"] {
		t.Fatal("plausible FFmpeg startup should have bounded grace; unrelated pipe should alert immediately")
	}
	hasProducer.Store(true)
	m.poll(ctx)
	m.tick(time.Now())
	m.tick(time.Now().Add(2 * time.Second))
	current := m.Current()
	for _, session := range current.Sessions {
		if session.Camera == "downstairs" && (!session.Suppressed || session.Actor != "go2rtc FFmpeg" || session.SuppressionRule != "go2rtc-ffmpeg-pipe") {
			t.Fatalf("FFmpeg pipe classification: %#v", session)
		}
		if session.Camera == "fridge" && session.Suppressed {
			t.Fatalf("unknown pipe suppressed: %#v", session)
		}
	}
	if current.Privacy["downstairs"] || !current.Privacy["fridge"] {
		t.Fatalf("unexpected privacy after producer appears: %v", current.Privacy)
	}
	hasProducer.Store(false)
	m.poll(ctx)
	m.tick(time.Now().Add(ffmpegPipeGrace + time.Second))
	if !m.Current().Privacy["downstairs"] {
		t.Fatal("pipe must become unsuppressed when its matching producer disappears")
	}
	events, err := s.RecentStreams(ctx, 10, "downstairs")
	if err != nil || len(events) != 2 {
		t.Fatalf("classification transitions were not retained in history: %#v, %v", events, err)
	}
}

func TestRecordingPlaybackIsLeasedWithoutPrivacyAlert(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := config.Config{ActivityWindow: config.Duration(time.Minute)}
	m, err := New(cfg, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	var notified []model.Event
	m.SetRecordingObserver(func(event model.Event) { notified = append(notified, event) })
	now := time.Date(2026, 8, 6, 7, 0, 0, 0, time.UTC)
	if id := m.StartHTTP(context.Background(), "recording_playback", "workshop", "start=100 end=200", "alice", "person", "exact", "hls", "192.0.2.1", "browser", now); id != 0 {
		t.Fatalf("leased playback returned event id %d", id)
	}
	m.tick(now.Add(time.Second))
	if m.Current().Privacy["workshop"] {
		t.Fatal("historical playback activated room privacy")
	}

	touched := now.Add(30 * time.Second)
	m.StartHTTP(context.Background(), "recording_playback", "workshop", "start=100 end=200", "alice", "person", "exact", "hls", "192.0.2.1", "browser", touched)
	if len(notified) != 1 || notified[0].Actor != "alice" || notified[0].Camera != "workshop" || notified[0].ID == 0 {
		t.Fatalf("recording notifications=%#v, want one logical playback", notified)
	}
	events, err := s.RecentFrigate(context.Background(), 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Kind != "recording_playback" || events[0].Details != "start=100 end=200" || !events[0].LastSeenAt.Equal(touched) {
		t.Fatalf("unexpected playback events: %#v", events)
	}
}

func TestRecordingExportAndDownloadEventsDoNotAffectPrivacy(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := New(config.Config{ActivityWindow: config.Duration(time.Minute)}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	var notified []model.Event
	m.SetRecordingObserver(func(event model.Event) { notified = append(notified, event) })
	now := time.Date(2026, 8, 6, 7, 0, 0, 0, time.UTC)
	exportID := m.StartHTTP(context.Background(), "recording_export_requested", "workshop", "mode=standard start=100 end=200", "alice", "person", "exact", "http", "192.0.2.1", "browser", now)
	if exportID == 0 || len(m.liveHTTP) != 0 {
		t.Fatalf("export event id=%d liveHTTP=%v", exportID, m.liveHTTP)
	}
	m.EndHTTP(context.Background(), exportID, now.Add(time.Second))
	if id := m.StartHTTP(context.Background(), "recording_export_download", "", "export_file=one.mp4", "alice", "person", "exact", "http", "192.0.2.1", "browser", now); id != 0 {
		t.Fatalf("leased download returned event id %d", id)
	}
	m.tick(now.Add(time.Second))
	if m.Current().Privacy["workshop"] || m.Current().Privacy[""] {
		t.Fatalf("recording actions activated privacy: %v", m.Current().Privacy)
	}
	events, err := s.RecentRecordings(context.Background(), 10, "")
	if err != nil || len(events) != 2 {
		t.Fatalf("recording events=%#v err=%v", events, err)
	}
	if len(notified) != 2 || notified[0].Kind != "recording_export_requested" || notified[1].Kind != "recording_export_download" {
		t.Fatalf("recording notifications=%#v", notified)
	}
}

func TestRecordingActivityKinds(t *testing.T) {
	for _, kind := range []string{"recording_playback", "recording_export_requested", "recording_export_download", "recording_download"} {
		if !isRecordingActivity(kind) {
			t.Errorf("isRecordingActivity(%q)=false", kind)
		}
	}
	if isRecordingActivity("audit_export_download") {
		t.Error("audit CSV download must not be a recording notification")
	}
}

func TestConcurrentIdenticalRequestsCreateOneLease(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := New(config.Config{SnapshotLease: config.Duration(time.Minute)}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 6, 7, 0, 0, 0, time.UTC)
	start := make(chan struct{})
	var workers sync.WaitGroup
	for range 32 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			m.StartHTTP(context.Background(), "snapshot_live", "workshop", "", "alice", "person", "exact", "http", "192.0.2.1", "browser", now)
		}()
	}
	close(start)
	workers.Wait()

	events, err := s.RecentFrigate(context.Background(), 100, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || len(m.leases) != 1 {
		t.Fatalf("concurrent requests created %d events and %d leases", len(events), len(m.leases))
	}
}

func TestRecordSignalPrunesExpiredHints(t *testing.T) {
	now := time.Now().UTC()
	m := &Manager{signals: []signal{{camera: "old", at: now.Add(-time.Minute)}}}
	m.RecordSignal(context.Background(), "current", "alice", "person", "correlated", "192.0.2.1", "browser", now)
	if len(m.signals) != 1 || m.signals[0].camera != "current" {
		t.Fatalf("expired signals were retained: %#v", m.signals)
	}
}

func TestRecordSignalImmediatelyUpgradesActiveGenericSession(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	now := time.Now().UTC()
	const safari = "Mozilla/5.0 AppleWebKit/605.1.15 Version/27.0 Safari/605.1.15"
	eventID, err := s.Start(ctx, model.Event{Kind: "stream", Actor: "Browser viewer (10.13.37.3)", ActorType: "person", Confidence: "inferred", Camera: "doorbell_sub", RemoteAddr: "10.13.37.3", UserAgent: safari, StartedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	session := &model.ActiveSession{EventID: eventID, Camera: "doorbell_sub", Actor: "Browser viewer (10.13.37.3)", ActorType: "person", Confidence: "inferred", RemoteAddr: "10.13.37.3", UserAgent: safari}
	m := &Manager{
		store: s, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		sessions: map[string]*model.ActiveSession{"doorbell_sub/42": session},
	}

	m.RecordSignal(ctx, "doorbell_sub", "alice", "person", "correlated", "37.186.119.0", safari, now)
	if session.Actor != "alice" || session.ActorType != "person" || session.Confidence != "correlated" {
		t.Fatalf("active session identity was not upgraded: %#v", session)
	}
	events, err := s.RecentStreams(ctx, 10, "")
	if err != nil || len(events) != 1 || events[0].Actor != "alice" || events[0].Confidence != "correlated" {
		t.Fatalf("persisted session identity was not upgraded: %#v err=%v", events, err)
	}
}

func TestCloseTrackedEndsLiveHTTPRequest(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := New(config.Config{}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 6, 7, 0, 0, 0, time.UTC)
	id := m.StartHTTP(context.Background(), "mse", "workshop", "", "alice", "person", "exact", "ws", "192.0.2.1", "browser", now)
	if id == 0 {
		t.Fatal("live request did not create an event")
	}
	m.closeTracked()
	events, err := s.RecentFrigate(context.Background(), 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].EndedAt == nil {
		t.Fatalf("live request was not closed: %#v", events)
	}
}

func TestStreamLastSeenIsLiveCheckpointedAndFinalized(t *testing.T) {
	var present atomic.Bool
	present.Store(true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/streams" {
			http.NotFound(w, r)
			return
		}
		if present.Load() {
			_, _ = io.WriteString(w, `{"workshop":{"consumers":[{"id":1,"protocol":"rtsp","remote_addr":"192.0.2.1:1234","user_agent":"mystery-client"}]}}`)
			return
		}
		_, _ = io.WriteString(w, `{}`)
	}))
	defer server.Close()
	s, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := New(config.Config{Go2RTCURL: server.URL}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	m.poll(ctx)
	first := m.Current().Sessions[0].LastSeenAt
	m.mu.Lock()
	m.lastStreamCheckpoint = time.Now().Add(-streamCheckpointInterval)
	m.mu.Unlock()
	time.Sleep(time.Millisecond)
	m.poll(ctx)
	current := m.Current()
	if len(current.Sessions) != 1 || !current.Sessions[0].LastSeenAt.After(first) {
		t.Fatalf("live last seen did not advance: %#v", current.Sessions)
	}
	observed := current.Sessions[0].LastSeenAt
	events, err := s.RecentStreams(ctx, 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || !events[0].LastSeenAt.Equal(observed) {
		t.Fatalf("checkpointed last seen=%#v, want %v", events, observed)
	}

	present.Store(false)
	m.poll(ctx) // First miss is tolerated, without inventing a new observation.
	m.poll(ctx) // Second miss closes the session.
	events, err = s.RecentStreams(ctx, 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].EndedAt == nil || !events[0].LastSeenAt.Equal(observed) {
		t.Fatalf("finalized stream event=%#v, want last seen %v", events, observed)
	}
}

func TestFrigateActivityUpdatesEventLastSeen(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := New(config.Config{}, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 6, 7, 0, 0, 0, time.UTC)
	m.RecordActivity(context.Background(), "alice", "192.0.2.1", "browser", now)
	lastSeen := now.Add(time.Minute)
	m.RecordActivity(context.Background(), "alice", "192.0.2.1", "browser", lastSeen)
	events, err := s.RecentFrigate(context.Background(), 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Kind != "frigate_activity" || !events[0].LastSeenAt.Equal(lastSeen) {
		t.Fatalf("unexpected activity events: %#v", events)
	}
}

func TestBirdseyeHTTPSnapshotLeaseActivatesLayoutPrivacy(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := config.Config{
		SnapshotLease:   config.Duration(time.Minute),
		BirdseyeCameras: []string{"hall", "workshop"},
	}
	m, err := New(cfg, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 6, 7, 0, 0, 0, time.UTC)
	m.StartHTTP(context.Background(), "birdseye_live", "birdseye", "", "alice", "person", "exact", "http", "192.0.2.1", "browser", now)
	m.tick(now.Add(time.Second))
	privacy := m.Current().Privacy
	if !privacy["hall"] || !privacy["workshop"] || privacy["birdseye"] {
		t.Fatalf("unexpected Birdseye privacy: %#v", privacy)
	}
}

func TestAmbiguousSignalRetractsCorrelatedIdentity(t *testing.T) {
	now := time.Now()
	m := &Manager{sessions: map[string]*model.ActiveSession{"one": {Camera: "one", Actor: "alice", ActorType: "person", Confidence: "correlated", RemoteAddr: "192.0.2.1", UserAgent: "Mozilla/5.0 Firefox/100", StartedAt: now}}}
	m.signals = []signal{{camera: "one", actor: "alice", actorType: "person", confidence: "correlated", remote: "192.0.2.1", userAgent: "Mozilla/5.0 Firefox/100", at: now}}
	m.RecordSignal(context.Background(), "one", "bob", "person", "correlated", "192.0.2.1", "Mozilla/5.0 Firefox/100", now)
	if m.sessions["one"].Confidence == "correlated" {
		t.Fatalf("ambiguous identity retained: %+v", m.sessions["one"])
	}
}

func TestLateServiceSignalDoesNotRelabelEstablishedSession(t *testing.T) {
	now := time.Now()
	m := &Manager{sessions: map[string]*model.ActiveSession{"one": {Camera: "one", Actor: "unknown", Confidence: "service/device", RemoteAddr: "192.0.2.1", UserAgent: "HomeAssistant", StartedAt: now.Add(-time.Minute)}}}
	m.RecordSignal(context.Background(), "one", "Home Assistant", "service", "correlated", "192.0.2.1", "HomeAssistant", now)
	if m.sessions["one"].Actor != "unknown" {
		t.Fatal("old session relabeled")
	}
}

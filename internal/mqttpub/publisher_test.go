package mqttpub

import (
	mqtt "github.com/eclipse/paho.mqtt.golang"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"xkem.am/camera-audit/internal/config"
)

func TestSlug(t *testing.T) {
	if got := slug("Electronics Room / Main"); got != "electronics_room_main" {
		t.Fatalf("unexpected slug %q", got)
	}
}

func TestShouldClearStaleRetainedViewerState(t *testing.T) {
	p := &Publisher{
		cfg: config.MQTT{TopicPrefix: "camera_audit"},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		states: map[string]bool{
			"workshop": false,
			"hall":     true,
		},
	}
	workshopTopic := p.stateTopic("workshop")
	hallTopic := p.stateTopic("hall")
	tests := []struct {
		name           string
		topic, payload string
		retained, want bool
	}{
		{name: "unknown stale ON", topic: "camera_audit/old_camera/viewer", payload: "ON", retained: true, want: true},
		{name: "known inactive ON", topic: workshopTopic, payload: "ON", retained: true, want: true},
		{name: "known active ON", topic: hallTopic, payload: "ON", retained: true, want: false},
		{name: "retained OFF", topic: workshopTopic, payload: "OFF", retained: true, want: false},
		{name: "live ON", topic: workshopTopic, payload: "ON", retained: false, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := p.shouldClearRetained(tt.topic, tt.payload, tt.retained); got != tt.want {
				t.Fatalf("shouldClearRetained()=%v, want %v", got, tt.want)
			}
		})
	}
}

func TestCameraTopicsDoNotCollideAfterSlugging(t *testing.T) {
	p := &Publisher{
		cfg: config.MQTT{TopicPrefix: "camera_audit"},
		states: map[string]bool{
			"Camera A": false,
			"Camera-A": true,
		},
	}
	inactiveTopic := p.stateTopic("Camera A")
	activeTopic := p.stateTopic("Camera-A")
	if inactiveTopic == activeTopic {
		t.Fatalf("camera topics collide: %q", activeTopic)
	}
	if !p.shouldClearRetained(inactiveTopic, "ON", true) {
		t.Fatal("inactive camera state was not cleared")
	}
	if p.shouldClearRetained(activeTopic, "ON", true) {
		t.Fatal("active camera state was cleared")
	}
	if got := cameraID("Камера"); got == "" || got == cameraID("相机") {
		t.Fatalf("non-ASCII camera IDs are not distinct: %q", got)
	}
}

type completedToken struct{}

func (completedToken) Wait() bool                     { return true }
func (completedToken) WaitTimeout(time.Duration) bool { return true }
func (completedToken) Done() <-chan struct{}          { c := make(chan struct{}); close(c); return c }
func (completedToken) Error() error                   { return nil }

type blockingBroker struct {
	mqtt.Client
	entered chan struct{}
	release chan struct{}
	updates chan string
	once    sync.Once
}

func (*blockingBroker) IsConnected() bool { return true }
func (*blockingBroker) Subscribe(string, byte, mqtt.MessageHandler) mqtt.Token {
	return completedToken{}
}
func (b *blockingBroker) Publish(topic string, _ byte, _ bool, payload interface{}) mqtt.Token {
	if strings.HasSuffix(topic, "/viewer") {
		b.once.Do(func() { close(b.entered); <-b.release })
		b.updates <- payload.(string)
	}
	return completedToken{}
}

func TestReconnectReplayCannotOverwriteNewStateAndSetDoesNotBlock(t *testing.T) {
	b := &blockingBroker{entered: make(chan struct{}), release: make(chan struct{}), updates: make(chan string, 10)}
	p := &Publisher{cfg: config.MQTT{Enabled: true, TopicPrefix: "audit"}, client: b, log: slog.New(slog.NewTextHandler(io.Discard, nil)), states: map[string]bool{"room": false}, wake: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{}), staleTopics: make(map[string]bool), reconnect: true}
	go p.run()
	p.signal()
	select {
	case <-b.entered:
	case <-time.After(time.Second):
		t.Fatal("worker never replayed state")
	}
	updated := make(chan struct{})
	go func() { p.Set("room", true); p.SetAvailable(true); close(updated) }()
	select {
	case <-updated:
	case <-time.After(time.Second):
		close(b.release)
		t.Fatal("broker blocked state producer")
	}
	close(b.release)
	defer func() { close(p.stop); <-p.done }()
	for _, want := range []string{"OFF", "ON"} {
		select {
		case got := <-b.updates:
			if got != want {
				t.Fatalf("publication=%s, want %s", got, want)
			}
		case <-time.After(time.Second):
			t.Fatal("new state not reconciled after replay")
		}
	}
}

package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
	"xkem.am/camera-audit/internal/audit"
	"xkem.am/camera-audit/internal/config"
	"xkem.am/camera-audit/internal/gateway"
	"xkem.am/camera-audit/internal/store"
)

func TestAuditInFlightLeaseDuringShutdown(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/room/latest.jpg" {
			close(entered)
			<-release
			w.WriteHeader(200)
			return
		}
		io.WriteString(w, `{}`)
	}))
	defer upstream.Close()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := config.Config{FrigateURL: upstream.URL, Go2RTCURL: upstream.URL, IdentityHeader: "X-authentik-username", PollInterval: config.Duration(time.Second), SnapshotLease: config.Duration(time.Minute)}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager, _ := audit.New(cfg, s, log)
	g, err := gateway.New(cfg, manager, s, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	managerDone := make(chan struct{})
	go func() { manager.Run(ctx); close(managerDone) }()
	server := httptest.NewServer(g)
	defer server.Close()
	requestDone := make(chan error, 1)
	go func() {
		response, err := http.Get(server.URL + "/api/room/latest.jpg")
		if err == nil {
			_, err = io.Copy(io.Discard, response.Body)
			response.Body.Close()
		}
		requestDone <- err
	}()
	<-entered
	// Release the response only after HTTP shutdown starts; the manager must
	// still be running while the successful response creates its lease.
	server.Config.RegisterOnShutdown(func() { close(release) })
	shutdown, stopShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	defer stopShutdown()
	drainHTTP(shutdown, server.Config, cancel, managerDone)
	if err := <-requestDone; err != nil {
		t.Fatal(err)
	}
	events, err := s.Recent(context.Background(), 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("events=%v", events)
	}
	if events[0].EndedAt == nil {
		t.Fatalf("drained request left %s event open after manager shutdown", events[0].Kind)
	}
}

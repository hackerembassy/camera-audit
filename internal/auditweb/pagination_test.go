package auditweb

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"xkem.am/camera-audit/internal/audit"
	"xkem.am/camera-audit/internal/config"
	"xkem.am/camera-audit/internal/model"
	"xkem.am/camera-audit/internal/store"
)

func TestAuditCSVComplete(t *testing.T) {
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i := 0; i < 1001; i++ {
		if _, err := s.Start(context.Background(), model.Event{Kind: "stream", StartedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	h := New(nil, s, time.UTC, slog.New(slog.NewTextHandler(io.Discard, nil)))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/audit/export.csv", nil))
	records, err := csv.NewReader(strings.NewReader(w.Body.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records)-1 != 1001 {
		t.Fatalf("exported %d of 1001 stored events", len(records)-1)
	}
}

func TestHistoryAndCSVSharePagesAndFilters(t *testing.T) {
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, kind := range []string{"stream", "recording_playback", "frigate_activity"} {
		for i := 0; i < 5; i++ {
			if _, err := s.Start(context.Background(), model.Event{Kind: kind, Camera: "room", StartedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
		}
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m, _ := audit.New(config.Config{}, s, log)
	h := New(m, s, time.UTC, log)
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w
	}
	first := get("/audit/api/v1/history?type=streams&camera=room&limit=2")
	var rows []model.Event
	if err := json.Unmarshal(first.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || first.Header().Get("X-Next-Cursor") == "" {
		t.Fatalf("missing first page: %s", first.Body.String())
	}
	for _, endpoint := range []string{"/audit/api/v1/history", "/audit/export.csv"} {
		response := get(endpoint + "?type=streams&camera=room&limit=2&cursor=" + first.Header().Get("X-Next-Cursor"))
		if response.Code != 200 || response.Header().Get("X-Next-Cursor") == "" {
			t.Fatalf("pagination failed: %d %s", response.Code, response.Body.String())
		}
		if !strings.Contains(response.Header().Get("Link"), "camera=room") || !strings.Contains(response.Header().Get("Link"), "type=streams") {
			t.Fatal("next link lost filters")
		}
	}
	dashboard := get("/audit/api/v1/history/dashboard?limit=2&streams_cursor=" + first.Header().Get("X-Next-Cursor"))
	var data historyPageSnapshot
	if err := json.Unmarshal(dashboard.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if len(data.Events) != 2 || len(data.Recordings) != 2 || len(data.StreamEvents) != 2 || data.Next["streams"] == "" {
		t.Fatalf("independent category pages: %#v", data)
	}
	for _, endpoint := range []string{"/audit/api/v1/history", "/audit/export.csv", "/audit/api/v1/history/dashboard"} {
		if response := get(endpoint + "?limit=0"); response.Code != 400 {
			t.Fatalf("invalid limit: %s %d", endpoint, response.Code)
		}
	}
	if response := get("/audit/api/v1/history?cursor=bad"); response.Code != 400 {
		t.Fatal("invalid cursor accepted")
	}
	s.Close()
	if response := get("/audit/api/v1/history"); response.Code != 500 {
		t.Fatalf("database failure status=%d", response.Code)
	}
}

func TestPaginatedStreamsKeepOldActiveSessionOnFirstPage(t *testing.T) {
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	base := time.Date(2026, 9, 8, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 6; i++ {
		if _, err := s.Start(ctx, model.Event{Kind: "stream", Camera: "room", StartedAt: base.Add(time.Duration(i) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	first, next, err := s.Page(ctx, 3, "", "streams", "")
	if err != nil {
		t.Fatal(err)
	}
	sessions := []model.ActiveSession{{EventID: 1, Camera: "room", StartedAt: base, LastSeenAt: base.Add(time.Hour)}}
	first, active, next, err := paginateStreamEvents(first, sessions, 3, next, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 3 || first[0].ID != 1 || !active[1] {
		t.Fatalf("active session was not pinned: %#v active=%v", first, active)
	}
	second, _, err := s.Page(ctx, 3, "", "streams", next)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range second {
		if event.ID == 1 {
			t.Fatal("active session was duplicated on the next page")
		}
	}
	if len(second) == 0 || second[0].ID != 4 {
		t.Fatalf("displaced history row was skipped: %#v", second)
	}
}

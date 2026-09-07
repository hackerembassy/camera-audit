package store

import (
	"context"
	"testing"
	"time"

	"xkem.am/camera-audit/internal/model"
)

func TestPagesRemainStableDuringInsertsAndTouches(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	base := time.Date(2026, 9, 8, 10, 0, 0, 0, time.UTC)
	minutes := []int{1, 7, 3, 6, 2, 5, 4}
	for _, minute := range minutes {
		at := base.Add(time.Duration(minute) * time.Minute)
		if _, err := s.Start(ctx, model.Event{Kind: "stream", Camera: "room", StartedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	page, next, err := s.Page(ctx, 3, "room", "streams", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != 3 || page[0].ID != 2 || page[1].ID != 4 || page[2].ID != 6 || next == "" {
		t.Fatalf("first page=%v next=%q", page, next)
	}
	if err := s.TouchEvent(ctx, 2, base.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Start(ctx, model.Event{Kind: "stream", Camera: "room", StartedAt: base.Add(2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	ids := []int64{page[0].ID, page[1].ID, page[2].ID}
	for next != "" {
		page, next, err = s.Page(ctx, 3, "room", "streams", next)
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range page {
			ids = append(ids, event.ID)
		}
	}
	if len(ids) != 7 {
		t.Fatalf("missing/duplicate rows: %v", ids)
	}
	want := []int64{2, 4, 6, 7, 3, 5, 1}
	for i, id := range ids {
		if id != want[i] {
			t.Fatalf("unstable pages: %v", ids)
		}
	}
	page, _, err = s.Page(ctx, 3, "other", "streams", "")
	if err != nil || len(page) != 0 {
		t.Fatalf("camera filter failed: %v %v", page, err)
	}
}

package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"xkem.am/camera-audit/internal/model"
)

const timestampLayout = "2006-01-02T15:04:05.000000000Z07:00"

type Store struct{ db *sql.DB }

var ErrInvalidPage = errors.New("invalid pagination query")

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	// The workload is small and write-heavy. One connection gives SQLite
	// deterministic write ordering while WAL still permits efficient reads.
	db.SetMaxOpenConns(1)
	if _, err = db.Exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;`); err != nil {
		db.Close()
		return nil, err
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	if _, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS events (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 kind TEXT NOT NULL, actor TEXT NOT NULL, actor_type TEXT NOT NULL,
 confidence TEXT NOT NULL, camera TEXT NOT NULL DEFAULT '', protocol TEXT NOT NULL DEFAULT '',
 remote_addr TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '',
 suppressed INTEGER NOT NULL DEFAULT 0, suppression_rule TEXT NOT NULL DEFAULT '',
 started_at TEXT NOT NULL, last_seen_at TEXT, ended_at TEXT, details TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS events_started_idx ON events(started_at DESC);
CREATE INDEX IF NOT EXISTS events_camera_idx ON events(camera, started_at DESC);
CREATE TABLE IF NOT EXISTS activity (
 actor TEXT NOT NULL, remote_addr TEXT NOT NULL, user_agent TEXT NOT NULL,
 first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
 PRIMARY KEY(actor, remote_addr, user_agent)
);`); err != nil {
		return err
	}

	rows, err := s.db.Query(`PRAGMA table_info(events)`)
	if err != nil {
		return err
	}
	hasLastSeen := false
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, dataType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return err
		}
		if name == "last_seen_at" {
			hasLastSeen = true
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !hasLastSeen {
		if _, err := s.db.Exec(`ALTER TABLE events ADD COLUMN last_seen_at TEXT`); err != nil {
			return err
		}
	}
	_, err = s.db.Exec(`
UPDATE events SET last_seen_at=COALESCE(ended_at,started_at) WHERE last_seen_at IS NULL;
CREATE INDEX IF NOT EXISTS events_last_seen_idx ON events(last_seen_at DESC);
CREATE INDEX IF NOT EXISTS events_camera_last_seen_idx ON events(camera,last_seen_at DESC);`)
	if err != nil {
		return err
	}
	// Older versions stored variable-width RFC3339Nano strings, whose lexical
	// order differs from chronological order. Preserve all nine fractional digits.
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for table, columns := range map[string][]string{"events": {"started_at", "last_seen_at", "ended_at"}, "activity": {"first_seen", "last_seen"}} {
		for _, column := range columns {
			q := fmt.Sprintf(`UPDATE %s SET %s=substr(%s,1,19)||'.'||substr((CASE WHEN substr(%s,20,1)='.' THEN substr(%s,21,length(%s)-21) ELSE '' END)||'000000000',1,9)||'Z' WHERE %s IS NOT NULL AND length(%s)<>30`, table, column, column, column, column, column, column, column)
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) RecoverOpen(ctx context.Context, at time.Time) error {
	// Live truth is rebuilt from go2rtc and new gateway traffic. Carrying an
	// open interval across a process gap would claim continuity we did not see.
	now := at.UTC().Format(timestampLayout)
	_, err := s.db.ExecContext(ctx, `UPDATE events SET ended_at=?,last_seen_at=COALESCE(last_seen_at,started_at),details=CASE WHEN details='' THEN 'closed after daemon restart' ELSE details END WHERE ended_at IS NULL`, now)
	return err
}

func (s *Store) Start(ctx context.Context, e model.Event) (int64, error) {
	lastSeen := e.LastSeenAt
	if lastSeen.IsZero() {
		lastSeen = e.StartedAt
	}
	r, err := s.db.ExecContext(ctx, `INSERT INTO events
(kind,actor,actor_type,confidence,camera,protocol,remote_addr,user_agent,suppressed,suppression_rule,started_at,last_seen_at,details)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, e.Kind, e.Actor, e.ActorType, e.Confidence, e.Camera,
		e.Protocol, e.RemoteAddr, e.UserAgent, e.Suppressed, e.SuppressionRule,
		e.StartedAt.UTC().Format(timestampLayout), lastSeen.UTC().Format(timestampLayout), e.Details)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

func (s *Store) End(ctx context.Context, id int64, at time.Time) error {
	return s.EndStream(ctx, id, at, at)
}

// EndStream records when disappearance was detected separately from the last
// inventory that actually contained the consumer.
func (s *Store) EndStream(ctx context.Context, id int64, endedAt, lastSeenAt time.Time) error {
	if lastSeenAt.IsZero() {
		lastSeenAt = endedAt
	}
	ended := endedAt.UTC().Format(timestampLayout)
	seen := lastSeenAt.UTC().Format(timestampLayout)
	_, err := s.db.ExecContext(ctx, `UPDATE events SET ended_at=?,last_seen_at=CASE WHEN last_seen_at IS NULL OR last_seen_at<? THEN ? ELSE last_seen_at END WHERE id=? AND ended_at IS NULL`, ended, seen, seen, id)
	return err
}

func (s *Store) TouchEvent(ctx context.Context, id int64, at time.Time) error {
	if id == 0 {
		return nil
	}
	now := at.UTC().Format(timestampLayout)
	_, err := s.db.ExecContext(ctx, `UPDATE events SET last_seen_at=CASE WHEN last_seen_at IS NULL OR last_seen_at<? THEN ? ELSE last_seen_at END WHERE id=? AND ended_at IS NULL`, now, now, id)
	return err
}

// UpdateEventIdentity upgrades an open event after signaling arrives later than
// the first go2rtc inventory that exposed its media consumer.
func (s *Store) UpdateEventIdentity(ctx context.Context, id int64, actor, actorType, confidence string) error {
	if id == 0 {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE events SET actor=?,actor_type=?,confidence=? WHERE id=? AND ended_at IS NULL`, actor, actorType, confidence, id)
	return err
}

// ResolveFFmpegPipe records evidence obtained during the bounded verification
// window, including for an interval closed when polling was interrupted.
func (s *Store) ResolveFFmpegPipe(ctx context.Context, id int64, rule string) error {
	if id == 0 {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE events SET actor='go2rtc FFmpeg',actor_type='service',confidence='service/device',suppressed=1,suppression_rule=? WHERE id=? AND kind='stream'`, rule, id)
	return err
}

// TouchEvents checkpoints multiple active events in one SQLite transaction.
// The caller supplies each event's actual observation time, which may differ
// when a consumer has missed one inventory but has not yet been closed.
func (s *Store) TouchEvents(ctx context.Context, seen map[int64]time.Time) error {
	if len(seen) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	statement, err := tx.PrepareContext(ctx, `UPDATE events SET last_seen_at=CASE WHEN last_seen_at IS NULL OR last_seen_at<? THEN ? ELSE last_seen_at END WHERE id=? AND ended_at IS NULL`)
	if err != nil {
		return err
	}
	defer statement.Close()
	for id, at := range seen {
		value := at.UTC().Format(timestampLayout)
		if _, err := statement.ExecContext(ctx, value, value, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) TouchActivity(ctx context.Context, a model.Activity) error {
	now := a.LastSeen.UTC().Format(timestampLayout)
	_, err := s.db.ExecContext(ctx, `INSERT INTO activity(actor,remote_addr,user_agent,first_seen,last_seen)
VALUES(?,?,?,?,?) ON CONFLICT(actor,remote_addr,user_agent) DO UPDATE SET last_seen=CASE WHEN activity.last_seen<excluded.last_seen THEN excluded.last_seen ELSE activity.last_seen END`,
		a.Actor, a.RemoteAddr, a.UserAgent, now, now)
	return err
}

func (s *Store) Recent(ctx context.Context, limit int, camera string) ([]model.Event, error) {
	return s.recent(ctx, limit, camera, "")
}

func (s *Store) RecentFrigate(ctx context.Context, limit int, camera string) ([]model.Event, error) {
	return s.recent(ctx, limit, camera, "kind<>'stream'")
}

func (s *Store) RecentNonRecordingFrigate(ctx context.Context, limit int, camera string) ([]model.Event, error) {
	return s.recent(ctx, limit, camera, "kind<>'stream' AND kind NOT IN ('recording_playback','recording_export_requested','recording_export_download','recording_download')")
}

func (s *Store) RecentRecordings(ctx context.Context, limit int, camera string) ([]model.Event, error) {
	return s.recent(ctx, limit, camera, "kind IN ('recording_playback','recording_export_requested','recording_export_download','recording_download')")
}

func (s *Store) RecentStreams(ctx context.Context, limit int, camera string) ([]model.Event, error) {
	return s.recent(ctx, limit, camera, "kind='stream'")
}

func (s *Store) recent(ctx context.Context, limit int, camera, kindFilter string) ([]model.Event, error) {
	if limit < 1 || limit > 1000 {
		limit = 200
	}
	q := `SELECT id,kind,actor,actor_type,confidence,camera,protocol,remote_addr,user_agent,suppressed,suppression_rule,started_at,last_seen_at,ended_at,details FROM events`
	args := []any{}
	if camera != "" {
		q += ` WHERE camera=?`
		args = append(args, camera)
	}
	if kindFilter != "" {
		if len(args) == 0 {
			q += ` WHERE `
		} else {
			q += ` AND `
		}
		q += kindFilter
	}
	q += ` ORDER BY last_seen_at DESC,id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return scanEvents(rows)
}

func scanEvents(rows *sql.Rows) ([]model.Event, error) {
	defer rows.Close()
	var out []model.Event
	for rows.Next() {
		var e model.Event
		var start string
		var lastSeen string
		var end sql.NullString
		if err := rows.Scan(&e.ID, &e.Kind, &e.Actor, &e.ActorType, &e.Confidence, &e.Camera, &e.Protocol,
			&e.RemoteAddr, &e.UserAgent, &e.Suppressed, &e.SuppressionRule, &start, &lastSeen, &end, &e.Details); err != nil {
			return nil, err
		}
		e.StartedAt, _ = time.Parse(time.RFC3339Nano, start)
		e.LastSeenAt, _ = time.Parse(time.RFC3339Nano, lastSeen)
		if end.Valid {
			t, _ := time.Parse(time.RFC3339Nano, end.String)
			e.EndedAt = &t
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) Prune(ctx context.Context, before time.Time) error {
	r, err := s.db.ExecContext(ctx, `DELETE FROM events WHERE ended_at IS NOT NULL AND last_seen_at < ?`, before.UTC().Format(timestampLayout))
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM activity WHERE last_seen < ?`, before.UTC().Format(timestampLayout))
	if err != nil {
		return fmt.Errorf("prune activity after %v events: %w", r, err)
	}
	return nil
}

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

type pageCursor struct {
	SnapshotID int64   `json:"snapshot_id"`
	LastSeen   string  `json:"last_seen"`
	ID         int64   `json:"id"`
	Excluded   []int64 `json:"excluded,omitempty"`
}

func encodePageCursor(cursor pageCursor) string {
	value, _ := json.Marshal(cursor)
	return base64.RawURLEncoding.EncodeToString(value)
}

func decodePageCursor(value string) (pageCursor, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return pageCursor{}, fmt.Errorf("%w: invalid cursor", ErrInvalidPage)
	}
	var cursor pageCursor
	if json.Unmarshal(decoded, &cursor) != nil || cursor.SnapshotID < 1 || cursor.ID < 1 {
		return pageCursor{}, fmt.Errorf("%w: invalid cursor", ErrInvalidPage)
	}
	if _, err := time.Parse(timestampLayout, cursor.LastSeen); err != nil {
		return pageCursor{}, fmt.Errorf("%w: invalid cursor", ErrInvalidPage)
	}
	return cursor, nil
}

// CursorAfter preserves a page's snapshot while moving its continuation point
// to the last row actually displayed. excluded IDs are omitted from later pages.
func CursorAfter(cursor string, event model.Event, excluded []int64) (string, error) {
	state, err := decodePageCursor(cursor)
	if err != nil {
		return "", err
	}
	state.LastSeen = event.LastSeenAt.UTC().Format(timestampLayout)
	state.ID = event.ID
	state.Excluded = append([]int64(nil), excluded...)
	return encodePageCursor(state), nil
}

// Page uses a keyset cursor ordered like the existing history API. The cursor
// retains the first page's highest ID so newly inserted events do not shift an
// in-progress traversal. The extra row determines whether another page exists.
func (s *Store) Page(ctx context.Context, limit int, camera, category, cursor string) ([]model.Event, string, error) {
	if limit < 1 || limit > 1000 {
		return nil, "", fmt.Errorf("%w: limit must be between 1 and 1000", ErrInvalidPage)
	}
	filter := "1=1"
	switch category {
	case "":
	case "streams":
		filter = "kind='stream'"
	case "recordings":
		filter = "kind IN ('recording_playback','recording_export_requested','recording_export_download','recording_download')"
	case "frigate":
		filter = "kind<>'stream' AND kind NOT IN ('recording_playback','recording_export_requested','recording_export_download','recording_download')"
	default:
		return nil, "", fmt.Errorf("%w: invalid history type", ErrInvalidPage)
	}
	args := []any{}
	if camera != "" {
		filter += " AND camera=?"
		args = append(args, camera)
	}
	state := pageCursor{}
	if cursor == "" {
		query := `SELECT COALESCE(MAX(id),0) FROM events WHERE ` + filter
		if err := s.db.QueryRowContext(ctx, query, args...).Scan(&state.SnapshotID); err != nil {
			return nil, "", err
		}
	} else {
		var err error
		state, err = decodePageCursor(cursor)
		if err != nil {
			return nil, "", err
		}
	}
	if state.SnapshotID == 0 {
		return []model.Event{}, "", nil
	}
	filter += " AND id<=?"
	args = append(args, state.SnapshotID)
	if len(state.Excluded) > 0 {
		filter += " AND id NOT IN (" + strings.TrimSuffix(strings.Repeat("?,", len(state.Excluded)), ",") + ")"
		for _, id := range state.Excluded {
			args = append(args, id)
		}
	}
	if cursor != "" {
		filter += " AND (last_seen_at<? OR (last_seen_at=? AND id<?))"
		args = append(args, state.LastSeen, state.LastSeen, state.ID)
	}
	args = append(args, limit+1)
	rows, err := s.db.QueryContext(ctx, `SELECT id,kind,actor,actor_type,confidence,camera,protocol,remote_addr,user_agent,suppressed,suppression_rule,started_at,last_seen_at,ended_at,details FROM events WHERE `+filter+` ORDER BY last_seen_at DESC,id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, "", err
	}
	events, err := scanEvents(rows)
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(events) > limit {
		events = events[:limit]
		last := events[len(events)-1]
		state.LastSeen = last.LastSeenAt.UTC().Format(timestampLayout)
		state.ID = last.ID
		next = encodePageCursor(state)
	}
	if events == nil {
		events = []model.Event{}
	}
	return events, next, nil
}

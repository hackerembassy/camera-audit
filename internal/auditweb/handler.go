package auditweb

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"xkem.am/camera-audit/internal/audit"
	"xkem.am/camera-audit/internal/store"
)

type Handler struct {
	manager  *audit.Manager
	store    *store.Store
	location *time.Location
	log      *slog.Logger
}

func New(manager *audit.Manager, store *store.Store, location *time.Location, log *slog.Logger) *Handler {
	return &Handler{manager: manager, store: store, location: location, log: log}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/audit/api/v1/current":
		writeJSON(w, h.manager.Current())
	case "/audit/api/v1/live":
		writeJSON(w, h.liveData())
	case "/audit/api/v1/dashboard":
		data, err := h.dashboardData(r.Context())
		if err != nil {
			h.log.Error("load dashboard data", "error", err)
			http.Error(w, "dashboard data unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, data)
	case "/audit/api/v1/history/dashboard":
		data, err := h.paginatedHistory(r)
		if err != nil {
			h.historyError(w, err)
			return
		}
		writeJSON(w, data)
	case "/audit/api/v1/history":
		limit, err := pageLimit(r, 200)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		events, next, err := h.store.Page(r.Context(), limit, r.URL.Query().Get("camera"), r.URL.Query().Get("type"), r.URL.Query().Get("cursor"))
		if err != nil {
			h.historyError(w, err)
			return
		}
		setNextPage(w, r, next, limit)
		writeJSON(w, events)

	case "/audit/api/v1/graph":
		graph := h.manager.Current()
		w.Header().Set("Cache-Control", "no-store")
		if !graph.GraphAvailable {
			http.Error(w, "go2rtc graph unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/vnd.graphviz; charset=utf-8")
		_, _ = w.Write([]byte(graph.SanitizedGraph))
	case "/audit/export.csv":
		h.exportCSV(w, r)
	case "/audit/assets/audit.css":
		serveAsset(w, "text/css; charset=utf-8", auditCSS)
	case "/audit/assets/common.js":
		serveAsset(w, "text/javascript; charset=utf-8", commonJS)
	case "/audit/assets/overview.js":
		serveAsset(w, "text/javascript; charset=utf-8", overviewJS)
	case "/audit/assets/history.js":
		serveAsset(w, "text/javascript; charset=utf-8", historyJS)
	case "/audit/history", "/audit/history/":
		h.page(w, historyTemplate)
	default:
		if r.URL.Path == "/audit" || r.URL.Path == "/audit/" {
			h.page(w, overviewTemplate)
			return
		}
		http.NotFound(w, r)
	}
}

func serveAsset(w http.ResponseWriter, contentType, content string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write([]byte(content))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func (h *Handler) exportCSV(w http.ResponseWriter, r *http.Request) {
	limit, err := pageLimit(r, 1000)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	camera, category, cursor := r.URL.Query().Get("camera"), r.URL.Query().Get("type"), r.URL.Query().Get("cursor")
	events, next, err := h.store.Page(r.Context(), limit, camera, category, cursor)
	if err != nil {
		h.historyError(w, err)
		return
	}
	paged := r.URL.Query().Has("limit") || r.URL.Query().Has("cursor")
	if paged {
		setNextPage(w, r, next, limit)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", `attachment; filename="camera-audit.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "kind", "actor", "confidence", "camera", "protocol", "remote_addr", "suppressed", "started_at", "last_seen_at", "ended_at", "details"})
	for {
		for _, event := range events {
			endedAt := ""
			if event.EndedAt != nil {
				endedAt = h.csvTime(*event.EndedAt)
			}
			_ = cw.Write([]string{strconv.FormatInt(event.ID, 10), event.Kind, event.Actor, event.Confidence, event.Camera, event.Protocol,
				event.RemoteAddr, strconv.FormatBool(event.Suppressed), h.csvTime(event.StartedAt),
				h.csvTime(event.LastSeenAt), endedAt, event.Details})
		}
		if paged || next == "" {
			break
		}
		events, next, err = h.store.Page(r.Context(), limit, camera, category, next)
		if err != nil {
			h.log.Error("continue CSV export", "error", err)
			// Abort rather than present a partial download as a complete CSV.
			panic(http.ErrAbortHandler)
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		h.log.Warn("write CSV export", "error", err)
	}
}

func (h *Handler) csvTime(value time.Time) string {
	return value.In(h.location).Format(time.RFC3339)
}

var overviewTemplate = template.Must(template.New("overview").Parse(overviewHTML))
var historyTemplate = template.Must(template.New("history").Parse(historyHTML))

func (h *Handler) page(w http.ResponseWriter, page *template.Template) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := page.Execute(w, nil); err != nil {
		h.log.Error("render audit page", "error", err)
	}
}

func pageLimit(r *http.Request, fallback int) (int, error) {
	if !r.URL.Query().Has("limit") {
		return fallback, nil
	}
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit < 1 || limit > 1000 {
		return 0, fmt.Errorf("%w: limit must be between 1 and 1000", store.ErrInvalidPage)
	}
	return limit, nil
}

func (h *Handler) historyError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrInvalidPage) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.log.Error("read audit history", "error", err)
	http.Error(w, "history unavailable", http.StatusInternalServerError)
}

func setNextPage(w http.ResponseWriter, r *http.Request, next string, limit int) {
	if next == "" {
		return
	}
	target := url.URL{Path: r.URL.Path}
	query := r.URL.Query()
	query.Set("cursor", next)
	query.Set("limit", strconv.Itoa(limit))
	target.RawQuery = query.Encode()
	w.Header().Set("Link", "<"+target.String()+">; rel=\"next\"")
	w.Header().Set("X-Next-Cursor", next)
}

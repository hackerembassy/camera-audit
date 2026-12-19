package audit

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"xkem.am/camera-audit/internal/config"
	"xkem.am/camera-audit/internal/go2rtc"
	"xkem.am/camera-audit/internal/model"
	"xkem.am/camera-audit/internal/store"
)

type compiledRule struct {
	config.Rule
	cidr *netip.Prefix
	ua   *regexp.Regexp
}

type signal struct {
	camera, actor, actorType, confidence, remote, userAgent string
	at                                                      time.Time
}

type liveHTTP struct {
	camera     string
	suppressed bool
	stream     bool
}

type activityLease struct {
	event      model.Event
	eventID    int64
	camera     string
	suppressed bool
	privacy    bool
	expires    time.Time
}

type birdseyeControl struct {
	layout map[string]struct{}
	order  uint64
}

type PrivacyObserver func(camera string, active bool)
type AvailabilityObserver func(available bool)
type RecordingObserver func(event model.Event)

const streamCheckpointInterval = 5 * time.Minute
const ffmpegPipeGrace = 10 * time.Second
const ffmpegPipeRule = "go2rtc-ffmpeg-pipe"

type Manager struct {
	mu sync.RWMutex

	cfg    config.Config
	store  *store.Store
	client *go2rtc.Client
	log    *slog.Logger
	rules  []compiledRule

	sessions             map[string]*model.ActiveSession
	activities           map[string]model.Activity
	liveHTTP             map[int64]liveHTTP
	leases               map[string]activityLease
	signals              []signal
	privacy              map[string]bool
	zeroSince            map[string]time.Time
	birdseyeControlConns map[uint64]birdseyeControl
	nextBirdseyeControl  uint64
	nextTransientHTTP    int64
	nextBirdseyeLayout   uint64
	lastStreamCheckpoint time.Time
	lastPoll             time.Time
	fresh                bool
	dot                  string
	graphAvailable       bool
	pendingPipeAlerts    map[string]bool
	observer             PrivacyObserver
	availabilityObserver AvailabilityObserver
	recordingObserver    RecordingObserver
}

func New(cfg config.Config, s *store.Store, log *slog.Logger) (*Manager, error) {
	m := &Manager{
		cfg: cfg, store: s, client: go2rtc.New(cfg.Go2RTCURL, cfg.Go2RTCUsername, cfg.Go2RTCPassword), log: log,
		sessions: make(map[string]*model.ActiveSession), activities: make(map[string]model.Activity),
		liveHTTP: make(map[int64]liveHTTP), leases: make(map[string]activityLease),
		privacy: make(map[string]bool), zeroSince: make(map[string]time.Time),
		birdseyeControlConns: make(map[uint64]birdseyeControl),
		pendingPipeAlerts:    make(map[string]bool),
	}
	for _, r := range cfg.Rules {
		cr := compiledRule{Rule: r}
		if r.RemoteCIDR != "" {
			p, _ := netip.ParsePrefix(r.RemoteCIDR)
			cr.cidr = &p
		}
		if r.UserAgent != "" {
			cr.ua = regexp.MustCompile(r.UserAgent)
		}
		m.rules = append(m.rules, cr)
	}
	return m, nil
}

func (m *Manager) SetObserver(fn PrivacyObserver) {
	m.mu.Lock()
	m.observer = fn
	m.mu.Unlock()
}

func (m *Manager) SetAvailabilityObserver(fn AvailabilityObserver) {
	m.mu.Lock()
	m.availabilityObserver = fn
	m.mu.Unlock()
}

func (m *Manager) SetRecordingObserver(fn RecordingObserver) {
	m.mu.Lock()
	m.recordingObserver = fn
	m.mu.Unlock()
}

// BirdseyeControlOpened marks a proxied Frigate control WebSocket as active.
// A layout learned while at least one control socket is active takes priority
// over the static fallback in birdseye_cameras.
func (m *Manager) BirdseyeControlOpened() uint64 {
	m.mu.Lock()
	m.nextBirdseyeControl++
	id := m.nextBirdseyeControl
	if m.birdseyeControlConns == nil {
		m.birdseyeControlConns = make(map[uint64]birdseyeControl)
	}
	m.birdseyeControlConns[id] = birdseyeControl{}
	m.mu.Unlock()
	return id
}

func (m *Manager) BirdseyeControlClosed(id uint64) {
	m.mu.Lock()
	delete(m.birdseyeControlConns, id)
	m.mu.Unlock()
}

// UpdateBirdseyeLayout records the physical cameras Frigate currently renders
// in its composite. The layout contains no image data or viewer identity.
func (m *Manager) UpdateBirdseyeLayout(connectionID uint64, cameras []string) {
	layout := make(map[string]struct{}, len(cameras))
	for _, camera := range cameras {
		camera = strings.TrimSpace(camera)
		if camera != "" && camera != "birdseye" {
			layout[camera] = struct{}{}
		}
	}
	m.mu.Lock()
	if _, connected := m.birdseyeControlConns[connectionID]; !connected {
		m.mu.Unlock()
		return
	}
	m.nextBirdseyeLayout++
	m.birdseyeControlConns[connectionID] = birdseyeControl{layout: layout, order: m.nextBirdseyeLayout}
	m.mu.Unlock()
}

func (m *Manager) Run(ctx context.Context) {
	poll := time.NewTicker(m.cfg.PollInterval.Value())
	state := time.NewTicker(time.Second)
	prune := time.NewTicker(24 * time.Hour)
	dotDone := make(chan struct{})
	go func() {
		defer close(dotDone)
		m.runDOT(ctx)
	}()
	defer poll.Stop()
	defer state.Stop()
	defer prune.Stop()
	defer func() { <-dotDone }()
	defer m.closeTracked()
	m.poll(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
			m.poll(ctx)
		case now := <-state.C:
			m.tick(now)
		case now := <-prune.C:
			if err := m.store.Prune(ctx, now.Add(-m.cfg.Retention.Value())); err != nil {
				m.log.Error("prune audit history", "error", err)
			}
		}
	}
}

func (m *Manager) closeTracked() {
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, session := range m.sessions {
		if err := m.store.EndStream(context.Background(), session.EventID, now, session.LastSeenAt); err != nil {
			m.log.Error("close stream session during shutdown", "error", err)
		}
	}
	for _, activity := range m.activities {
		if activity.EventID != 0 {
			_ = m.store.End(context.Background(), activity.EventID, now)
		}
	}
	for _, lease := range m.leases {
		_ = m.store.End(context.Background(), lease.eventID, now)
	}
	for eventID := range m.liveHTTP {
		_ = m.store.End(context.Background(), eventID, now)
	}
}

func (m *Manager) poll(ctx context.Context) {
	streams, err := m.client.Streams(ctx)
	if err != nil {
		// Preserve the last inventory while go2rtc is unreachable. Ending it here
		// would turn a transient polling failure into false disconnect history.
		m.mu.Lock()
		wasFresh := m.fresh
		m.fresh = false
		availabilityObserver := m.availabilityObserver
		m.mu.Unlock()
		if wasFresh && availabilityObserver != nil {
			availabilityObserver(false)
		}
		m.log.Warn("poll go2rtc streams", "error", err)
		return
	}
	now := time.Now().UTC()

	m.mu.Lock()
	wasFresh := m.fresh
	m.fresh = true
	m.lastPoll = now
	carried := make(map[string]*model.ActiveSession)
	if !wasFresh {
		// We cannot prove that a connection survived the observation gap. Close
		// the old intervals and let this successful snapshot establish new ones.
		for key, session := range m.sessions {
			if session.PrivacyPendingUntil != nil {
				carried[key] = session
			}
			if err := m.store.EndStream(ctx, session.EventID, now, session.LastSeenAt); err != nil {
				m.log.Error("close pre-outage stream session", "error", err)
			}
			delete(m.sessions, key)
		}
	}
	seen := make(map[string]bool)
	var discovered []string
	for camera, stream := range streams {
		if camera != "birdseye" {
			for _, physical := range m.privacyTargets(camera) {
				if _, known := m.privacy[physical]; !known {
					m.privacy[physical] = false
					discovered = append(discovered, physical)
				}
			}
		}
		for _, c := range stream.Consumers {
			actor, actorType, confidence, suppressed, rule := m.classify(camera, c.Protocol, c.RemoteAddr, c.UserAgent)
			candidate := rule == "" && isFFmpegPipeCandidate(camera, c, streams)
			if candidate && hasFFmpegProducer(c.Source, streams) {
				actor, actorType, confidence, suppressed, rule = "go2rtc FFmpeg", "service", "service/device", true, ffmpegPipeRule
			}
			key := fmt.Sprintf("%s/%d", camera, c.ID)
			seen[key] = true
			var previousPending *model.ActiveSession
			if old := carried[key]; old != nil && candidate && old.Protocol == c.Protocol && old.PipeSource == c.Source {
				previousPending = old
				delete(carried, key)
				if rule == ffmpegPipeRule && now.Before(*old.PrivacyPendingUntil) {
					m.resolvePendingPipe(ctx, old)
				} else if rule == ffmpegPipeRule {
					m.alertPendingPipe(old.Camera)
				}
			}
			if existing := m.sessions[key]; existing != nil {
				if existing.PrivacyPendingUntil != nil && existing.PipeSource == c.Source && candidate && rule == ffmpegPipeRule && now.Before(*existing.PrivacyPendingUntil) {
					m.resolvePendingPipe(ctx, existing)
					existing.Actor, existing.ActorType, existing.Confidence = actor, actorType, confidence
					existing.Suppressed, existing.SuppressionRule = suppressed, rule
					existing.PrivacyPendingUntil = nil
				}
				if existing.Protocol == c.Protocol && existing.RemoteAddr == hostOnly(c.RemoteAddr) && existing.UserAgent == c.UserAgent &&
					(c.Protocol != "pipe" || existing.PipeSource == c.Source) &&
					(existing.SuppressionRule == ffmpegPipeRule) == (rule == ffmpegPipeRule) {
					existing.Misses = 0
					existing.LastSeenAt = now
					if existing.EventID == 0 {
						e := model.Event{Kind: "stream", Camera: camera, Actor: existing.Actor, ActorType: existing.ActorType, Confidence: existing.Confidence, Protocol: existing.Protocol, RemoteAddr: existing.RemoteAddr, UserAgent: existing.UserAgent, Suppressed: existing.Suppressed, SuppressionRule: existing.SuppressionRule, StartedAt: existing.StartedAt, LastSeenAt: now}
						existing.EventID, _ = m.store.Start(ctx, e)
					}
					if sig, ok := m.matchSignal(camera, c.RemoteAddr, c.UserAgent, now); rule != ffmpegPipeRule && now.Sub(existing.StartedAt) <= 15*time.Second && (ok || sig.confidence == "ambiguous") {
						m.upgradeSessionIdentityLocked(ctx, existing, sig)
					}
					continue
				}
				if existing.PrivacyPendingUntil != nil {
					m.alertPendingPipe(existing.Camera)
				}
				if err := m.store.EndStream(ctx, existing.EventID, now, existing.LastSeenAt); err != nil {
					m.log.Error("close reused go2rtc connection ID", "error", err)
				}
				delete(m.sessions, key)
			}
			if sig, ok := m.matchSignal(camera, c.RemoteAddr, c.UserAgent, now); rule != ffmpegPipeRule && ok {
				actor, actorType, confidence = sig.actor, sig.actorType, sig.confidence
			}
			e := model.Event{Kind: "stream", Actor: actor, ActorType: actorType, Confidence: confidence,
				Camera: camera, Protocol: c.Protocol, RemoteAddr: hostOnly(c.RemoteAddr), UserAgent: c.UserAgent,
				Suppressed: suppressed, SuppressionRule: rule, StartedAt: now}
			id, err := m.store.Start(ctx, e)
			if err != nil {
				m.log.Error("persist stream start", "error", err)
			}
			m.sessions[key] = &model.ActiveSession{Key: key, EventID: id, Camera: camera, ConnectionID: c.ID,
				Actor: actor, ActorType: actorType, Confidence: confidence, Protocol: c.Protocol,
				RemoteAddr: hostOnly(c.RemoteAddr), UserAgent: c.UserAgent, Suppressed: suppressed,
				SuppressionRule: rule, StartedAt: now, LastSeenAt: now}
			if c.Protocol == "pipe" {
				m.sessions[key].PipeSource = c.Source
			}
			if candidate && rule != ffmpegPipeRule {
				until := now.Add(ffmpegPipeGrace)
				if previousPending != nil {
					until = *previousPending.PrivacyPendingUntil
					m.sessions[key].PendingHistoryIDs = append([]int64(nil), previousPending.PendingHistoryIDs...)
					if previousPending.EventID != 0 {
						m.sessions[key].PendingHistoryIDs = append(m.sessions[key].PendingHistoryIDs, previousPending.EventID)
					}
				}
				m.sessions[key].PrivacyPendingUntil = &until
			}
		}
	}
	for key, session := range m.sessions {
		if seen[key] {
			continue
		}
		session.Misses++
		// A consumer can disappear from one inventory snapshot during go2rtc
		// churn. Require a second successful miss before ending its audit event.
		if session.Misses < 2 {
			continue
		}
		if session.PrivacyPendingUntil != nil {
			m.alertPendingPipe(session.Camera)
		}
		if err := m.store.EndStream(ctx, session.EventID, now, session.LastSeenAt); err != nil {
			m.log.Error("persist stream end", "error", err)
		}
		delete(m.sessions, key)
	}
	for _, session := range carried {
		m.alertPendingPipe(session.Camera)
	}
	m.checkpointStreamsLocked(ctx, now)
	m.pruneSignalsLocked(now)
	availabilityObserver := m.availabilityObserver
	observer := m.observer
	m.mu.Unlock()
	if observer != nil {
		for _, camera := range discovered {
			observer(camera, false)
		}
	}
	if !wasFresh && availabilityObserver != nil {
		availabilityObserver(true)
	}
}

func (m *Manager) alertPendingPipe(camera string) {
	if m.pendingPipeAlerts == nil {
		m.pendingPipeAlerts = make(map[string]bool)
	}
	m.pendingPipeAlerts[camera] = true
}

func (m *Manager) resolvePendingPipe(ctx context.Context, session *model.ActiveSession) {
	for _, id := range append(slices.Clone(session.PendingHistoryIDs), session.EventID) {
		if err := m.store.ResolveFFmpegPipe(ctx, id, ffmpegPipeRule); err != nil {
			m.log.Error("resolve FFmpeg pipe history", "error", err)
		}
	}
	session.PendingHistoryIDs = nil
}

// go2rtc aliases can list the same consumer under several stream names. Only
// accept an alias when the named input stream exposes that same consumer ID.
func isFFmpegPipeCandidate(camera string, c model.Consumer, streams map[string]model.Stream) bool {
	if c.Protocol != "pipe" || c.FormatName != "nut" || c.RemoteAddr != "" || c.UserAgent != "" {
		return false
	}
	input, _, ok := ffmpegSource(c.Source)
	if !ok {
		return false
	}
	if input == camera {
		return true
	}
	for _, canonical := range streams[input].Consumers {
		if canonical.ID == c.ID && c.ID != 0 && canonical.Source == c.Source && canonical.FormatName == c.FormatName && canonical.Protocol == c.Protocol && canonical.RemoteAddr == c.RemoteAddr && canonical.UserAgent == c.UserAgent {
			return true
		}
	}
	return false
}

func hasFFmpegProducer(source string, streams map[string]model.Stream) bool {
	for _, stream := range streams {
		for _, producer := range stream.Producers {
			// During startup go2rtc emits only the configured URL; after opening
			// the output it emits Source, regardless of the output transport.
			if producer.Source == source || (producer.Source == "" && producer.Protocol == "" &&
				((producer.FormatName == "" && producer.URL == source) ||
					((producer.FormatName == "" || producer.FormatName == "ffmpeg") && matchesAutoFFmpegSource(producer.URL, source)))) {
				return true
			}
		}
	}
	return false
}

// ffmpegSource follows go2rtc's fragment parser; it does not URL-decode its
// parameters. Do not emit the source in logs or in the audit API.
func ffmpegSource(raw string) (string, url.Values, bool) {
	name, fragment, _ := strings.Cut(raw, "#")
	name, ok := strings.CutPrefix(name, "ffmpeg:")
	if !ok || name == "" || strings.Contains(name, "://") {
		return "", nil, false
	}
	params := make(url.Values)
	if fragment != "" {
		for _, part := range strings.Split(fragment, "#") {
			key, value, _ := strings.Cut(part, "=")
			if key == "" {
				return "", nil, false
			}
			params[key] = append(params[key], value)
		}
	}
	return name, params, true
}

// go2rtc's audio=auto producer rewrites just the audio parameter after codec
// selection; its other fragment parameters can be emitted in any key order.
func matchesAutoFFmpegSource(configured, actual string) bool {
	wantName, want, ok := ffmpegSource(configured)
	if !ok || !slices.Equal(want["audio"], []string{"auto"}) || len(want["video"]) != 0 {
		return false
	}
	gotName, got, ok := ffmpegSource(actual)
	if !ok || gotName != wantName || len(got["audio"]) != 1 {
		return false
	}
	switch got["audio"][0] {
	case "opus/16000", "aac/16000", "pcml/16000", "pcm/16000", "pcma/16000", "pcmu/16000", "pcml/8000", "pcm/8000", "pcma/8000", "pcmu/8000":
	default:
		return false
	}
	delete(want, "audio")
	delete(got, "audio")
	if len(want) != len(got) {
		return false
	}
	for key, values := range want {
		if !slices.Equal(values, got[key]) {
			return false
		}
	}
	return true
}

func shouldUpgradeIdentity(current, candidate string) bool {
	rank := func(confidence string) int {
		switch confidence {
		case "exact":
			return 3
		case "correlated":
			return 2
		case "inferred":
			return 1
		default:
			return 0
		}
	}
	return rank(candidate) > rank(current)
}

func (m *Manager) upgradeSessionIdentityLocked(ctx context.Context, session *model.ActiveSession, candidate signal) {
	if candidate.confidence == "ambiguous" && session.Confidence == "correlated" {
		candidate.actor, candidate.actorType, candidate.confidence, _, _ = m.classify(session.Camera, session.Protocol, session.RemoteAddr, session.UserAgent)
	} else if !shouldUpgradeIdentity(session.Confidence, candidate.confidence) && !(session.Confidence == "correlated" && candidate.confidence == "correlated" && (session.Actor != candidate.actor || session.ActorType != candidate.actorType)) {
		return
	}
	if m.store != nil {
		if err := m.store.UpdateEventIdentity(ctx, session.EventID, candidate.actor, candidate.actorType, candidate.confidence); err != nil {
			m.log.Error("upgrade active stream identity", "error", err)
			return
		}
	}
	session.Actor, session.ActorType, session.Confidence = candidate.actor, candidate.actorType, candidate.confidence
}

func (m *Manager) checkpointStreamsLocked(ctx context.Context, now time.Time) {
	if m.lastStreamCheckpoint.IsZero() {
		m.lastStreamCheckpoint = now
		return
	}
	if now.Sub(m.lastStreamCheckpoint) < streamCheckpointInterval {
		return
	}
	seen := make(map[int64]time.Time, len(m.sessions))
	for _, session := range m.sessions {
		seen[session.EventID] = session.LastSeenAt
	}
	if err := m.store.TouchEvents(ctx, seen); err != nil {
		m.log.Error("checkpoint active stream last seen", "error", err)
		return
	}
	m.lastStreamCheckpoint = now
}

func (m *Manager) runDOT(ctx context.Context) {
	ticker := time.NewTicker(m.cfg.PollInterval.Value())
	defer ticker.Stop()
	for {
		m.refreshDOT(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *Manager) refreshDOT(ctx context.Context) {
	dot, err := m.client.SanitizedDOT(ctx)
	if err != nil {
		m.mu.Lock()
		m.dot = ""
		m.graphAvailable = false
		m.mu.Unlock()
		if ctx.Err() == nil {
			m.log.Debug("fetch go2rtc graph", "error", err)
		}
		return
	}
	m.mu.Lock()
	m.dot = dot
	m.graphAvailable = true
	m.mu.Unlock()
}

func (m *Manager) classify(camera, protocol, remote, ua string) (string, string, string, bool, string) {
	host := hostOnly(remote)
	for _, r := range m.rules {
		if r.Stream != "" {
			ok, _ := path.Match(r.Stream, camera)
			if !ok {
				continue
			}
		}
		if r.Protocol != "" && !strings.EqualFold(r.Protocol, protocol) {
			continue
		}
		if r.ua != nil && !r.ua.MatchString(ua) {
			continue
		}
		if r.cidr != nil {
			addr, err := netip.ParseAddr(host)
			if err != nil || !r.cidr.Contains(addr) {
				continue
			}
		}
		t := r.ActorType
		if t == "" {
			t = "service"
		}
		return r.Actor, t, "service/device", r.Suppressed, r.Name
	}
	if strings.Contains(strings.ToLower(ua), "homeassistant") {
		return "Home Assistant", "service", "service/device", false, ""
	}
	if actor, ok := InferredBrowserActor(remote, ua); ok {
		return actor, "person", "inferred", false, ""
	}
	if host == "" {
		host = "unknown"
	}
	return "Unknown (" + host + ")", "unknown", "service/device", false, ""
}

func (m *Manager) matchSignal(camera, remote, ua string, now time.Time) (signal, bool) {
	// Only correlate signals with matching connection evidence. A backend
	// request alone is never evidence that every consumer belongs to that service.
	host := hostOnly(remote)
	var candidate signal
	best := 0
	ambiguous := false
	for _, s := range m.signals {
		if s.camera != camera || now.Sub(s.at) > 15*time.Second {
			continue
		}
		sameHost := host != "" && hostOnly(s.remote) == host
		sameUA := ua != "" && ua == s.userAgent
		score := 0
		if sameHost && (sameUA || ua == "" || s.userAgent == "") {
			score = 2
		} else if sameUA && s.actorType == "person" {
			score = 1
		}
		if score == 0 || score < best {
			continue
		}
		if score > best {
			candidate, best, ambiguous = s, score, false
		} else if candidate.actor != s.actor || candidate.actorType != s.actorType {
			ambiguous = true
		}
	}
	if ambiguous {
		return signal{confidence: "ambiguous"}, false
	}
	return candidate, best > 0
}

// InferredBrowserActor distinguishes interactive browser viewers from backend
// services when no authenticated username reaches the gateway. It intentionally
// does not claim which person is using the browser.
func InferredBrowserActor(remote, ua string) (string, bool) {
	lower := strings.ToLower(ua)
	if !strings.Contains(lower, "mozilla/") ||
		(!strings.Contains(lower, "applewebkit/") && !strings.Contains(lower, "firefox/") && !strings.Contains(lower, "gecko/")) {
		return "", false
	}
	host := hostOnly(remote)
	if host == "" {
		host = "unknown"
	}
	return "Browser viewer (" + host + ")", true
}

func hostOnly(remote string) string {
	fields := strings.Fields(remote)
	for i := len(fields) - 1; i >= 0; i-- {
		s := fields[i]
		if h, _, err := net.SplitHostPort(s); err == nil {
			if a, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
				return a.String()
			}
		}
		if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
			return a.String()
		}
	}
	return ""
}

func (m *Manager) RecordActivity(ctx context.Context, actor, remote, ua string, now time.Time) {
	a := model.Activity{Actor: actor, RemoteAddr: remote, UserAgent: ua, LastSeen: now.UTC()}
	key := actor + "\x00" + remote + "\x00" + ua
	m.mu.Lock()
	previous, exists := m.activities[key]
	if exists {
		a.EventID = previous.EventID
	} else {
		id, err := m.store.Start(ctx, model.Event{Kind: "frigate_activity", Actor: actor, ActorType: "person",
			Confidence: "exact", RemoteAddr: remote, UserAgent: ua, StartedAt: now.UTC()})
		if err != nil {
			m.log.Error("persist Frigate activity start", "error", err)
		} else {
			a.EventID = id
		}
	}
	m.activities[key] = a
	m.mu.Unlock()
	if err := m.store.TouchEvent(ctx, a.EventID, a.LastSeen); err != nil {
		m.log.Error("persist Frigate activity last seen", "error", err)
	}
	if err := m.store.TouchActivity(ctx, a); err != nil {
		m.log.Error("persist Frigate activity", "error", err)
	}
}

func (m *Manager) RecordSignal(ctx context.Context, camera, actor, actorType, confidence, remote, ua string, now time.Time) {
	m.mu.Lock()
	m.pruneSignalsLocked(now)
	m.signals = append(m.signals, signal{camera: camera, actor: actor, actorType: actorType,
		confidence: confidence, remote: remote, userAgent: ua, at: now.UTC()})
	for _, session := range m.sessions {
		if session.Camera != camera || (!session.StartedAt.IsZero() && now.Sub(session.StartedAt) > 15*time.Second) {
			continue
		}
		if candidate, ok := m.matchSignal(camera, session.RemoteAddr, session.UserAgent, now); ok || candidate.confidence == "ambiguous" {
			m.upgradeSessionIdentityLocked(ctx, session, candidate)
		}
	}
	m.mu.Unlock()
}

func (m *Manager) pruneSignalsLocked(now time.Time) {
	cut := now.UTC().Add(-15 * time.Second)
	i := 0
	for _, s := range m.signals {
		if s.at.After(cut) {
			m.signals[i] = s
			i++
		}
	}
	m.signals = m.signals[:i]
}

func (m *Manager) StartHTTP(ctx context.Context, kind, camera, details, actor, actorType, confidence, protocol, remote, ua string, now time.Time) int64 {
	classifiedActor, classifiedType, _, suppressed, rule := m.classify(camera, protocol, remote, ua)
	if rule != "" && actorType != "person" {
		actor, actorType = classifiedActor, classifiedType
	}
	leaseDuration, leasePrivacy := m.httpLease(kind, protocol)
	leaseKey := kind + "\x00" + camera + "\x00" + details + "\x00" + actor + "\x00" + remote + "\x00" + ua
	e := model.Event{Kind: kind, Actor: actor, ActorType: actorType, Confidence: confidence, Camera: camera,
		Protocol: protocol, RemoteAddr: remote, UserAgent: ua, Suppressed: suppressed, SuppressionRule: rule,
		StartedAt: now.UTC(), Details: details}
	if leaseDuration > 0 {
		// Snapshots and playback arrive as many short requests. Renew one logical
		// interval and return zero so ServeHTTP does not close it with the request.
		m.mu.Lock()
		if lease, ok := m.leases[leaseKey]; ok {
			if lease.eventID == 0 {
				lease.event.LastSeenAt = now
				lease.eventID, _ = m.store.Start(ctx, lease.event)
			}
			lease.expires = now.Add(leaseDuration)
			m.leases[leaseKey] = lease
			m.mu.Unlock()
			if err := m.store.TouchEvent(ctx, lease.eventID, now); err != nil {
				m.log.Error("persist leased Frigate access last seen", "error", err)
			}
			return 0
		}
		// Keep the lookup and creation in one critical section so concurrent
		// identical requests cannot create an unreachable duplicate event.
		id, err := m.store.Start(ctx, e)
		if err != nil {
			m.log.Error("persist HTTP camera access", "error", err)
		}
		m.leases[leaseKey] = activityLease{event: e, eventID: id, camera: camera, suppressed: suppressed, privacy: leasePrivacy, expires: now.Add(leaseDuration)}
		recordingObserver := m.recordingObserver
		m.mu.Unlock()
		if isRecordingActivity(kind) && recordingObserver != nil {
			e.ID = id
			recordingObserver(e)
		}
		return 0
	}
	id, err := m.store.Start(ctx, e)
	if err != nil {
		m.log.Error("persist HTTP camera access", "error", err)
		if httpAccessAffectsPrivacy(kind) {
			m.mu.Lock()
			m.nextTransientHTTP--
			id = m.nextTransientHTTP
			m.mu.Unlock()
		}
	}
	if isRecordingActivity(kind) {
		m.mu.Lock()
		recordingObserver := m.recordingObserver
		m.mu.Unlock()
		if recordingObserver != nil {
			e.ID = id
			recordingObserver(e)
		}
	}
	if kind == "webrtc_signal" {
		if err := m.store.End(ctx, id, now.UTC()); err != nil {
			m.log.Error("persist WebRTC signal end", "error", err)
		}
		return 0
	} else if httpAccessAffectsPrivacy(kind) {
		m.mu.Lock()
		m.liveHTTP[id] = liveHTTP{camera: camera, suppressed: suppressed, stream: kind == "mse"}
		m.mu.Unlock()
	}
	return id
}

func isRecordingActivity(kind string) bool {
	switch kind {
	case "recording_playback", "recording_export_requested", "recording_export_download", "recording_download":
		return true
	default:
		return false
	}
}

func (m *Manager) httpLease(kind, protocol string) (time.Duration, bool) {
	switch kind {
	case "snapshot_live":
		return m.cfg.SnapshotLease.Value(), true
	case "birdseye_live":
		if protocol == "http" {
			return m.cfg.SnapshotLease.Value(), true
		}
		return 0, false
	case "recording_playback", "recording_export_download", "recording_download":
		return m.cfg.ActivityWindow.Value(), false
	default:
		return 0, false
	}
}

func httpAccessAffectsPrivacy(kind string) bool {
	switch kind {
	case "jsmpeg", "mse", "birdseye_live":
		return true
	default:
		return false
	}
}

func (m *Manager) EndHTTP(ctx context.Context, id int64, now time.Time) {
	if id == 0 {
		return
	}
	m.mu.Lock()
	delete(m.liveHTTP, id)
	m.mu.Unlock()
	if err := m.store.End(ctx, id, now.UTC()); err != nil {
		m.log.Error("persist HTTP camera access end", "error", err)
	}
}

func (m *Manager) tick(now time.Time) {
	m.mu.Lock()
	m.pruneSignalsLocked(now)
	for k, a := range m.activities {
		if now.Sub(a.LastSeen) > m.cfg.ActivityWindow.Value() {
			if a.EventID != 0 {
				if err := m.store.End(context.Background(), a.EventID, a.LastSeen.Add(m.cfg.ActivityWindow.Value())); err != nil {
					m.log.Error("persist Frigate activity end", "error", err)
				}
			}
			delete(m.activities, k)
		}
	}
	for key, lease := range m.leases {
		if now.After(lease.expires) {
			if err := m.store.End(context.Background(), lease.eventID, lease.expires); err != nil {
				m.log.Error("persist leased Frigate access end", "error", err)
			}
			delete(m.leases, key)
		}
	}
	streams := make(map[string]bool)
	raw := make(map[string]bool)
	for stream := range m.pendingPipeAlerts {
		streams[stream] = true
		delete(m.pendingPipeAlerts, stream)
	}
	for _, s := range m.sessions {
		if !s.Suppressed && (s.PrivacyPendingUntil == nil || !now.Before(*s.PrivacyPendingUntil)) {
			streams[s.Camera] = true
		}
	}
	for _, s := range m.liveHTTP {
		if !s.suppressed {
			if s.stream {
				streams[s.camera] = true
			} else {
				raw[s.camera] = true
			}
		}
	}
	for _, lease := range m.leases {
		if lease.privacy && !lease.suppressed {
			raw[lease.camera] = true
		}
	}
	birdseyeActive := raw["birdseye"] || streams["birdseye"]
	delete(raw, "birdseye")
	delete(streams, "birdseye")
	for stream := range streams {
		for _, camera := range m.privacyTargets(stream) {
			raw[camera] = true
		}
	}
	if birdseyeActive {
		for _, camera := range m.birdseyeTargetsLocked() {
			raw[camera] = true
		}
	}
	all := make(map[string]bool)
	for camera := range m.privacy {
		all[camera] = true
	}
	for camera := range raw {
		all[camera] = true
	}
	var changes []struct {
		camera string
		active bool
	}
	for camera := range all {
		current := m.privacy[camera]
		if raw[camera] {
			// Alert immediately on observation; only the OFF transition is delayed.
			delete(m.zeroSince, camera)
			if !current {
				m.privacy[camera] = true
				changes = append(changes, struct {
					camera string
					active bool
				}{camera, true})
			}
			continue
		}
		if !current {
			continue
		}
		zero := m.zeroSince[camera]
		if zero.IsZero() {
			m.zeroSince[camera] = now
		} else if now.Sub(zero) >= m.cfg.PrivacyClearDelay.Value() {
			m.privacy[camera] = false
			delete(m.zeroSince, camera)
			changes = append(changes, struct {
				camera string
				active bool
			}{camera, false})
		}
	}
	observer := m.observer
	m.mu.Unlock()
	// Observers may perform network I/O, so never invoke them while holding the
	// manager mutex used by HTTP handlers and the polling loop.
	if observer != nil {
		for _, c := range changes {
			observer(c.camera, c.active)
		}
	}
}

func (m *Manager) birdseyeTargetsLocked() []string {
	var latest birdseyeControl
	for _, control := range m.birdseyeControlConns {
		if control.order > latest.order {
			latest = control
		}
	}
	if latest.order != 0 {
		cameras := make([]string, 0, len(latest.layout))
		for camera := range latest.layout {
			cameras = append(cameras, camera)
		}
		sort.Strings(cameras)
		return cameras
	}
	cameras := append([]string(nil), m.cfg.BirdseyeCameras...)
	sort.Strings(cameras)
	return cameras
}

func (m *Manager) hasBirdseyeLayoutSocketLocked() bool {
	for _, control := range m.birdseyeControlConns {
		if control.order != 0 {
			return true
		}
	}
	return false
}

// Keep stream names in audit events while aggregating privacy for physical
// cameras. Birdseye's layout already contains camera names and bypasses this.
func (m *Manager) privacyTargets(stream string) []string {
	if cameras := m.cfg.StreamCameras[stream]; len(cameras) != 0 {
		return cameras
	}
	return []string{stream}
}

func (m *Manager) Current() model.Current {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c := model.Current{Fresh: m.fresh, LastPoll: m.lastPoll, Privacy: make(map[string]bool), SanitizedGraph: m.dot, GraphAvailable: m.graphAvailable}
	c.BirdseyeLayout = m.birdseyeTargetsLocked()
	if m.hasBirdseyeLayoutSocketLocked() {
		c.BirdseyeLayoutSource = "websocket"
	} else if len(m.cfg.BirdseyeCameras) > 0 {
		c.BirdseyeLayoutSource = "fallback"
	} else {
		c.BirdseyeLayoutSource = "unavailable"
	}
	for _, s := range m.sessions {
		c.Sessions = append(c.Sessions, *s)
	}
	for _, a := range m.activities {
		c.Activities = append(c.Activities, a)
	}
	for k, v := range m.privacy {
		c.Privacy[k] = v
	}
	// go2rtc does not expose a connection-start timestamp, so StartedAt is the
	// first successful poll that observed the consumer. The remaining fields
	// make the order total and prevent map iteration order from shuffling rows
	// whose sessions were first observed in the same poll.
	sort.Slice(c.Sessions, func(i, j int) bool {
		left, right := c.Sessions[i], c.Sessions[j]
		if !left.StartedAt.Equal(right.StartedAt) {
			return left.StartedAt.Before(right.StartedAt)
		}
		if left.Camera != right.Camera {
			return left.Camera < right.Camera
		}
		if left.ConnectionID != right.ConnectionID {
			return left.ConnectionID < right.ConnectionID
		}
		return left.Key < right.Key
	})
	sort.Slice(c.Activities, func(i, j int) bool { return c.Activities[i].LastSeen.After(c.Activities[j].LastSeen) })
	return c
}

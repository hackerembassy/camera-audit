package mqttpub

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"

	"xkem.am/camera-audit/internal/config"
)

type Publisher struct {
	cfg              config.MQTT
	client           mqtt.Client
	log              *slog.Logger
	mu               sync.Mutex
	states           map[string]bool
	available        bool
	wake             chan struct{}
	stop             chan struct{}
	done             chan struct{}
	reconnect        bool
	staleTopics      map[string]bool
	outageAlertAfter time.Duration
	outageActive     bool
	outageAlerted    bool
	outageGeneration uint64
	outageTimer      *time.Timer
	outageObserver   func(error, time.Duration)
}

const defaultOutageAlertAfter = time.Minute

func New(cfg config.MQTT, log *slog.Logger) (*Publisher, error) {
	p := &Publisher{
		cfg: cfg, log: log, states: make(map[string]bool), wake: make(chan struct{}, 1),
		stop: make(chan struct{}), done: make(chan struct{}), staleTopics: make(map[string]bool),
		outageAlertAfter: defaultOutageAlertAfter,
	}
	if !cfg.Enabled {
		return p, nil
	}
	opts := mqtt.NewClientOptions().AddBroker(cfg.Broker).SetClientID(cfg.ClientID).
		SetUsername(cfg.Username).SetPassword(cfg.Password).SetAutoReconnect(true).
		SetConnectRetry(true).SetConnectRetryInterval(5 * time.Second).
		SetMaxReconnectInterval(30 * time.Second).
		SetOrderMatters(false)
	opts.SetWill(cfg.TopicPrefix+"/availability", "offline", 1, true)
	opts.OnConnect = func(c mqtt.Client) {
		if !c.IsConnectionOpen() {
			return
		}
		p.finishOutage()
		p.mu.Lock()
		p.reconnect = true
		p.mu.Unlock()
		log.Info("MQTT connected")
		p.signal()
	}
	opts.OnConnectionLost = func(_ mqtt.Client, err error) {
		log.Warn("MQTT connection lost", "error", err)
		p.startOutage(err)
	}
	p.client = mqtt.NewClient(opts)
	go p.run()
	// Treat an initial broker outage the same as a later disconnect. New returns
	// after 15 seconds, leaving enough time for an observer to be attached before
	// the one-minute alert threshold expires.
	p.startOutage(nil)
	token := p.client.Connect()
	if !token.WaitTimeout(15 * time.Second) {
		// ConnectRetry keeps working in the background. Auditing and proxying do
		// not need to be unavailable merely because the notification path is down.
		log.Warn("initial MQTT connection timed out; retrying in background")
		return p, nil
	}
	if token.Error() != nil {
		p.Close()
		return nil, token.Error()
	}
	return p, nil
}

func (p *Publisher) Set(camera string, active bool) {
	if !p.cfg.Enabled {
		return
	}
	p.mu.Lock()
	p.states[camera] = active
	p.mu.Unlock()
	p.signal()
}

func (p *Publisher) SetAvailable(available bool) {
	if !p.cfg.Enabled {
		return
	}
	p.mu.Lock()
	p.available = available
	p.mu.Unlock()
	p.signal()
}

// SetOutageObserver registers a non-blocking callback for prolonged MQTT
// outages. It is invoked at most once per outage, after a grace period.
func (p *Publisher) SetOutageObserver(observer func(error, time.Duration)) {
	p.mu.Lock()
	p.outageObserver = observer
	p.mu.Unlock()
}

func (p *Publisher) startOutage(err error) {
	p.mu.Lock()
	if p.outageActive {
		p.mu.Unlock()
		return
	}
	p.outageActive = true
	p.outageAlerted = false
	p.outageGeneration++
	generation := p.outageGeneration
	delay := p.outageAlertAfter
	if delay <= 0 {
		delay = defaultOutageAlertAfter
	}
	p.outageTimer = time.AfterFunc(delay, func() {
		p.mu.Lock()
		if !p.outageActive || p.outageAlerted || p.outageGeneration != generation {
			p.mu.Unlock()
			return
		}
		p.outageAlerted = true
		observer := p.outageObserver
		p.mu.Unlock()
		if observer != nil {
			observer(err, delay)
		}
	})
	p.mu.Unlock()
}

func (p *Publisher) finishOutage() {
	p.mu.Lock()
	p.outageGeneration++
	p.outageActive = false
	p.outageAlerted = false
	if p.outageTimer != nil {
		p.outageTimer.Stop()
		p.outageTimer = nil
	}
	p.mu.Unlock()
}

func (p *Publisher) Close() {
	if p.client != nil {
		p.finishOutage()
		close(p.stop)
		<-p.done
		p.mu.Lock()
		cameras := make([]string, 0, len(p.states))
		for camera := range p.states {
			cameras = append(cameras, camera)
			p.states[camera] = false
		}
		p.available = false
		p.mu.Unlock()
		if p.client.IsConnectionOpen() {
			for _, camera := range cameras {
				if !p.publish(p.client, p.stateTopic(camera), state(false), true) {
					break
				}
			}
		}
		p.publish(p.client, p.cfg.TopicPrefix+"/availability", "offline", true)
		p.client.Disconnect(250)
	}
}

func (p *Publisher) subscribeRetainedStateCleanup(c mqtt.Client) {
	filter := p.cfg.TopicPrefix + "/+/viewer"
	token := c.Subscribe(filter, 1, func(_ mqtt.Client, message mqtt.Message) {
		if !message.Retained() || strings.TrimSpace(string(message.Payload())) != state(true) {
			return
		}
		p.mu.Lock()
		p.staleTopics[message.Topic()] = true
		p.mu.Unlock()
		p.signal()
	})
	if !token.WaitTimeout(5 * time.Second) {
		p.log.Warn("subscribe MQTT retained-state cleanup timed out", "topic", filter)
		return
	}
	if token.Error() != nil {
		p.log.Warn("subscribe MQTT retained-state cleanup", "topic", filter, "error", token.Error())
	}
}

func (p *Publisher) shouldClearRetained(topic, payload string, retained bool) bool {
	if !retained || strings.TrimSpace(payload) != state(true) {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for camera, active := range p.states {
		if p.stateTopic(camera) == topic {
			if active {
				return false
			}
		}
	}
	return true
}

// State changes only enqueue work. One worker owns all normal broker writes,
// including reconnect replay and retained cleanup, preserving publication order.
func (p *Publisher) signal() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}
func (p *Publisher) run() {
	defer close(p.done)

worker:
	for {
		select {
		case <-p.stop:
			return
		case <-p.wake:
		}
		// IsConnected also returns true while Paho is trying to reconnect. Do not
		// enqueue QoS 1 snapshots during an outage; OnConnect will wake us and
		// replay the latest coalesced state once a socket is actually open.
		if !p.client.IsConnectionOpen() {
			continue
		}
		p.mu.Lock()
		reconnect := p.reconnect
		p.reconnect = false
		p.mu.Unlock()
		if reconnect {
			p.subscribeRetainedStateCleanup(p.client)
		}
		p.mu.Lock()
		states := make(map[string]bool, len(p.states))
		for camera, active := range p.states {
			states[camera] = active
		}
		available := p.available
		stale := p.staleTopics
		p.staleTopics = make(map[string]bool)
		p.mu.Unlock()
		for topic := range stale {
			if p.shouldClearRetained(topic, "ON", true) {
				if !p.publish(p.client, topic, "OFF", true) {
					continue worker
				}
			}
		}
		if !p.publish(p.client, p.cfg.TopicPrefix+"/availability", availability(available), true) {
			continue
		}
		for camera, active := range states {
			select {
			case <-p.stop:
				return
			default:
			}
			if !p.publishDiscovery(p.client, camera) ||
				!p.publish(p.client, p.stateTopic(camera), state(active), true) {
				break
			}
		}
	}
}

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

func slug(s string) string {
	s = strings.ToLower(s)
	return strings.Trim(nonSlug.ReplaceAllString(s, "_"), "_")
}

func cameraID(camera string) string {
	base := slug(camera)
	if base == "" {
		base = "camera"
	}
	digest := sha256.Sum256([]byte(camera))
	return fmt.Sprintf("%s_%x", base, digest[:4])
}

func state(active bool) string {
	if active {
		return "ON"
	}
	return "OFF"
}

func availability(available bool) string {
	if available {
		return "online"
	}
	return "offline"
}

func (p *Publisher) stateTopic(camera string) string {
	return p.cfg.TopicPrefix + "/" + cameraID(camera) + "/viewer"
}

func (p *Publisher) publishDiscovery(c mqtt.Client, camera string) bool {
	objectID := cameraID(camera)
	id := p.cfg.ClientID + "_" + objectID + "_viewer"
	payload, _ := json.Marshal(map[string]any{
		"name": camera + " external viewer active", "unique_id": id,
		"state_topic": p.stateTopic(camera), "availability_topic": p.cfg.TopicPrefix + "/availability",
		"payload_on": "ON", "payload_off": "OFF", "device_class": "occupancy",
		"device": map[string]any{"identifiers": []string{p.cfg.ClientID}, "name": "Camera access audit"},
	})
	// Remove discovery retained by versions that used the collision-prone plain
	// slug. An empty retained payload is MQTT Discovery's deletion mechanism.
	legacyTopic := fmt.Sprintf("%s/binary_sensor/%s/%s/config", p.cfg.DiscoveryPrefix, p.cfg.ClientID, slug(camera))
	if !p.publish(c, legacyTopic, "", true) {
		return false
	}
	topic := fmt.Sprintf("%s/binary_sensor/%s/%s/config", p.cfg.DiscoveryPrefix, p.cfg.ClientID, objectID)
	return p.publish(c, topic, string(payload), true)
}

func (p *Publisher) publish(c mqtt.Client, topic, payload string, retained bool) bool {
	if !c.IsConnectionOpen() {
		return false
	}
	t := c.Publish(topic, 1, retained, payload)
	if !t.WaitTimeout(5 * time.Second) {
		p.log.Warn("publish MQTT timed out", "topic", topic)
		return false
	}
	if t.Error() != nil {
		p.log.Warn("publish MQTT", "topic", topic, "error", t.Error())
		return false
	}
	return true
}

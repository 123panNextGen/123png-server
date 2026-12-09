// Package alert delivers selected audit events to an HTTP webhook.
//
// Delivery is asynchronous and best-effort: requests never block on the
// webhook, the queue is bounded, and failures are retried a few times. This is
// an alerting side channel, not a durable event log (the database audit table
// remains the source of truth).
package alert

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/metrics"
)

// ActionAuditFailure is emitted when an audit event could not be persisted.
const ActionAuditFailure = "audit.failure"

const (
	maxResponseDrain = 4 << 10
	maxRetries       = 3
)

// Config configures the webhook dispatcher. An empty URL disables it.
type Config struct {
	URL       string
	Secret    string
	Events    []string
	Timeout   time.Duration
	QueueSize int
}

// Event is the JSON payload sent to the webhook.
type Event struct {
	Action         string    `json:"action"`
	OriginalAction string    `json:"original_action,omitempty"`
	Outcome        string    `json:"outcome"`
	ActorUserID    uuid.UUID `json:"actor_user_id,omitempty"`
	FileID         uuid.UUID `json:"file_id,omitempty"`
	Hash           string    `json:"hash,omitempty"`
	Size           int64     `json:"size,omitempty"`
	RequestID      string    `json:"request_id,omitempty"`
	RemoteAddr     string    `json:"remote_addr,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

// FromAudit converts an audit event into a webhook event.
func FromAudit(ev domain.AuditEvent) Event {
	out := Event{
		Action:      ev.Action,
		Outcome:     ev.Outcome,
		ActorUserID: ev.ActorUserID,
		FileID:      ev.FileID,
		Size:        ev.Size,
		RequestID:   ev.RequestID,
		RemoteAddr:  ev.RemoteAddr,
		CreatedAt:   ev.CreatedAt,
	}
	if out.CreatedAt.IsZero() {
		out.CreatedAt = time.Now().UTC()
	}
	if ev.Hash != nil {
		out.Hash = hex.EncodeToString(ev.Hash[:])
	}
	return out
}

// Dispatcher queues and delivers alert events.
type Dispatcher struct {
	events    map[string]bool
	endpoint  *url.URL
	secret    []byte
	timeout   time.Duration
	queue     chan Event
	client    *http.Client
	logger    *slog.Logger
	sent      *metrics.Counter
	failed    *metrics.Counter
	dropped   *metrics.Counter
	mu        sync.RWMutex
	closed    bool
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// New validates cfg and starts the worker. An empty URL returns (nil, nil).
func New(cfg Config, logger *slog.Logger, reg *metrics.Registry) (*Dispatcher, error) {
	if strings.TrimSpace(cfg.URL) == "" {
		return nil, nil
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	endpoint, err := url.Parse(cfg.URL)
	if err != nil || (endpoint.Scheme != "http" && endpoint.Scheme != "https") || endpoint.Host == "" {
		return nil, fmt.Errorf("alert: webhook URL must be an absolute http(s) URL")
	}
	if cfg.Timeout <= 0 {
		return nil, errors.New("alert: timeout must be positive")
	}
	if cfg.QueueSize <= 0 || cfg.QueueSize > 10000 {
		return nil, errors.New("alert: queue size must be between 1 and 10000")
	}
	for _, ev := range cfg.Events {
		if !validEventPattern(ev) {
			return nil, fmt.Errorf("alert: invalid event %q", ev)
		}
	}
	if len(cfg.Events) == 0 {
		return nil, errors.New("alert: at least one event is required")
	}
	if cfg.Secret != "" && len(cfg.Secret) < 16 {
		return nil, errors.New("alert: webhook secret must be at least 16 bytes")
	}
	events := make(map[string]bool, len(cfg.Events))
	for _, ev := range cfg.Events {
		events[strings.ToLower(ev)] = true
	}
	d := &Dispatcher{
		events:   events,
		endpoint: endpoint,
		secret:   []byte(cfg.Secret),
		timeout:  cfg.Timeout,
		queue:    make(chan Event, cfg.QueueSize),
		client:   &http.Client{Timeout: cfg.Timeout},
		logger:   logger,
	}
	if reg != nil {
		d.sent = reg.Counter("audit_alerts_total", "Audit webhook delivery attempts.", map[string]string{"result": "sent"})
		d.failed = reg.Counter("audit_alerts_total", "Audit webhook delivery attempts.", map[string]string{"result": "failed"})
		d.dropped = reg.Counter("audit_alerts_total", "Audit webhook delivery attempts.", map[string]string{"result": "dropped"})
	}
	d.wg.Add(1)
	go d.run()
	return d, nil
}

func validEventPattern(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 128 {
		return false
	}
	if strings.HasSuffix(v, "*") {
		return len(v) > 1
	}
	return true
}

// Matches reports whether action is selected by the configured event patterns.
func (d *Dispatcher) Matches(action string) bool {
	if d == nil {
		return false
	}
	action = strings.ToLower(action)
	for pattern := range d.events {
		if pattern == action {
			return true
		}
		if strings.HasSuffix(pattern, "*") && strings.HasPrefix(action, strings.TrimSuffix(pattern, "*")) {
			return true
		}
	}
	return false
}

// Notify enqueues an event without blocking. It returns false when the event
// is not selected or the queue is full (the latter increments a drop metric).
func (d *Dispatcher) Notify(ev Event) bool {
	if d == nil || !d.Matches(ev.Action) {
		return false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return false
	}
	select {
	case d.queue <- ev:
		return true
	default:
		d.dropped.Add(1)
		d.logger.Warn("audit alert queue full, dropping event", "action", ev.Action)
		return false
	}
}

// NotifyFailure enqueues an audit-write failure alert.
func (d *Dispatcher) NotifyFailure(ev Event) bool {
	if d == nil {
		return false
	}
	original := ev.Action
	ev.OriginalAction = original
	ev.Action = ActionAuditFailure
	ev.Outcome = "failed"
	return d.Notify(ev)
}

// Close stops accepting events, drains the queue and waits for delivery or ctx.
func (d *Dispatcher) Close(ctx context.Context) error {
	if d == nil {
		return nil
	}
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closed = true
		close(d.queue)
		d.mu.Unlock()
	})
	wait := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(wait)
	}()
	select {
	case <-wait:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (d *Dispatcher) run() {
	defer d.wg.Done()
	for ev := range d.queue {
		d.deliver(ev)
	}
}

func (d *Dispatcher) deliver(ev Event) {
	body, err := json.Marshal(ev)
	if err != nil {
		d.failed.Add(1)
		d.logger.Warn("encode audit alert failed", "action", ev.Action, "error", err)
		return
	}
	for attempt := 1; attempt <= maxRetries; attempt++ {
		if err := d.post(body, ev.Action); err != nil {
			d.logger.Warn("audit alert delivery failed", "action", ev.Action, "attempt", attempt, "error", err)
			if attempt < maxRetries {
				time.Sleep(time.Duration(attempt*250) * time.Millisecond)
			}
			continue
		}
		d.sent.Add(1)
		return
	}
	d.failed.Add(1)
}

func (d *Dispatcher) post(body []byte, action string) error {
	ctx, cancel := context.WithTimeout(context.Background(), d.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "123png-server-alert/1")
	req.Header.Set("X-123png-Event", action)
	if len(d.secret) > 0 {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, d.secret)
		mac.Write([]byte(ts))
		mac.Write([]byte("."))
		mac.Write(body)
		req.Header.Set("X-123png-Timestamp", ts)
		req.Header.Set("X-123png-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseDrain))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook returned %s", resp.Status)
	}
	return nil
}

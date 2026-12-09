package alert

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func testDispatcher(t *testing.T, cfg Config) *Dispatcher {
	t.Helper()
	if cfg.Timeout == 0 {
		cfg.Timeout = time.Second
	}
	if cfg.QueueSize == 0 {
		cfg.QueueSize = 8
	}
	d, err := New(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = d.Close(ctx)
	})
	return d
}

func TestNewValidation(t *testing.T) {
	cases := []Config{
		{URL: "not-a-url", Events: []string{"file.purge"}, Timeout: time.Second, QueueSize: 1},
		{URL: "ftp://example.com/x", Events: []string{"file.purge"}, Timeout: time.Second, QueueSize: 1},
		{URL: "https://example.com/x", Events: nil, Timeout: time.Second, QueueSize: 1},
		{URL: "https://example.com/x", Events: []string{"file.purge"}, Timeout: 0, QueueSize: 1},
		{URL: "https://example.com/x", Events: []string{"file.purge"}, Timeout: time.Second, QueueSize: 0},
		{URL: "https://example.com/x", Events: []string{"file.purge"}, Timeout: time.Second, QueueSize: 1, Secret: "short"},
	}
	for i, cfg := range cases {
		if _, err := New(cfg, nil, nil); err == nil {
			t.Errorf("case %d: expected error for %+v", i, cfg)
		}
	}
	if d, err := New(Config{}, nil, nil); err != nil || d != nil {
		t.Fatalf("disabled dispatcher = %v, %v", d, err)
	}
}

func TestMatches(t *testing.T) {
	d := &Dispatcher{events: map[string]bool{"file.purge": true, "share.*": true}}
	for _, tc := range []struct {
		action string
		want   bool
	}{
		{"file.purge", true}, {"FILE.PURGE", true}, {"share.download", true}, {"share.create", true},
		{"file.delete", false}, {"shared", false},
	} {
		if got := d.Matches(tc.action); got != tc.want {
			t.Errorf("Matches(%q) = %v, want %v", tc.action, got, tc.want)
		}
	}
}

func TestDeliverySignatureAndFiltering(t *testing.T) {
	secret := "0123456789abcdef"
	got := make(chan Event, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts := r.Header.Get("X-123png-Timestamp")
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(ts))
		mac.Write([]byte("."))
		mac.Write(body)
		if want := "sha256=" + hex.EncodeToString(mac.Sum(nil)); !hmac.Equal([]byte(want), []byte(r.Header.Get("X-123png-Signature"))) {
			t.Errorf("bad signature: got %q want %q", r.Header.Get("X-123png-Signature"), want)
		}
		if r.Header.Get("X-123png-Event") != "file.purge" {
			t.Errorf("event header = %q", r.Header.Get("X-123png-Event"))
		}
		var ev Event
		if err := json.Unmarshal(body, &ev); err != nil {
			t.Errorf("decode: %v", err)
		}
		got <- ev
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	d := testDispatcher(t, Config{URL: srv.URL, Secret: secret, Events: []string{"file.purge"}})
	if d.Notify(Event{Action: "file.delete"}) {
		t.Fatal("unselected event was queued")
	}
	if !d.Notify(Event{Action: "file.purge", Outcome: "success", Size: 42, Hash: "abc"}) {
		t.Fatal("selected event was not queued")
	}
	select {
	case ev := <-got:
		if ev.Action != "file.purge" || ev.Size != 42 || ev.Hash != "abc" {
			t.Fatalf("event = %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("webhook was not called")
	}
}

func TestFailureAlertAndRetry(t *testing.T) {
	var calls atomic.Int32
	got := make(chan Event, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var ev Event
		_ = json.NewDecoder(r.Body).Decode(&ev)
		got <- ev
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	d := testDispatcher(t, Config{URL: srv.URL, Events: []string{"audit.failure"}})
	if !d.NotifyFailure(Event{Action: "file.purge"}) {
		t.Fatal("failure event was not queued")
	}
	select {
	case ev := <-got:
		if ev.Action != ActionAuditFailure || ev.OriginalAction != "file.purge" || ev.Outcome != "failed" {
			t.Fatalf("event = %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("retry did not deliver")
	}
	if calls.Load() != 3 {
		t.Fatalf("calls = %d, want 3", calls.Load())
	}
}

func TestCloseIdempotent(t *testing.T) {
	d := testDispatcher(t, Config{URL: "https://example.invalid/hook", Events: []string{"file.purge"}})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := d.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if d.Notify(Event{Action: "file.purge"}) {
		t.Fatal("notify after close succeeded")
	}
	if err := d.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

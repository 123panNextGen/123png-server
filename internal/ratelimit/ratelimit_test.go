package ratelimit

import (
	"testing"
	"time"
)

func TestAllowBurstThenRefill(t *testing.T) {
	t.Parallel()
	l := New(10, 3)
	now := time.Unix(0, 0)
	l.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if !l.Allow("key") {
			t.Fatalf("request %d denied within burst", i)
		}
	}
	if l.Allow("key") {
		t.Fatal("burst should be exhausted")
	}
	if !l.Allow("other") {
		t.Fatal("limits must be per key")
	}

	now = now.Add(100 * time.Millisecond)
	if !l.Allow("key") {
		t.Fatal("expected one token after refill")
	}
	if l.Allow("key") {
		t.Fatal("only one token should have refilled")
	}

	now = now.Add(time.Hour)
	for i := 0; i < 3; i++ {
		if !l.Allow("key") {
			t.Fatal("tokens should cap at burst")
		}
	}
	if l.Allow("key") {
		t.Fatal("bucket should cap at burst")
	}
}

func TestDisabled(t *testing.T) {
	t.Parallel()
	l := New(0, 0)
	for i := 0; i < 100; i++ {
		if !l.Allow("k") {
			t.Fatal("disabled limiter must allow")
		}
	}
}

func TestEvict(t *testing.T) {
	t.Parallel()
	l := New(1, 1)
	now := time.Now()
	l.now = func() time.Time { return now }
	l.Allow("old")
	l.Allow("new")
	now = now.Add(11 * time.Minute)
	l.Allow("new")
	l.evict(now)
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.buckets["old"]; ok {
		t.Fatal("idle bucket should be evicted")
	}
	if _, ok := l.buckets["new"]; !ok {
		t.Fatal("active bucket should remain")
	}
}

package ratelimit

import (
	"testing"
	"time"
)

func TestLimiterAllowsBurstThenBlocks(t *testing.T) {
	// 60/min = 1/sec, burst 3. Three immediate requests pass, the fourth blocks
	// (refill within the same instant is negligible).
	l := New(60, 3)
	key := "1.2.3.4"
	for i := 0; i < 3; i++ {
		if !l.Allow(key) {
			t.Fatalf("request %d should be allowed within burst", i+1)
		}
	}
	if l.Allow(key) {
		t.Fatal("fourth request should be blocked after burst is exhausted")
	}
}

func TestLimiterIsolatesKeys(t *testing.T) {
	l := New(60, 1)
	if !l.Allow("a") {
		t.Fatal("first request for key a should pass")
	}
	if l.Allow("a") {
		t.Fatal("second request for key a should block")
	}
	// A different key has its own independent bucket.
	if !l.Allow("b") {
		t.Fatal("first request for key b should pass independently")
	}
}

func TestLimiterDisabledWhenZero(t *testing.T) {
	l := New(0, 0)
	if l.Enabled() {
		t.Fatal("limiter with 0/min should be disabled")
	}
	for i := 0; i < 100; i++ {
		if !l.Allow("x") {
			t.Fatal("disabled limiter must allow every request")
		}
	}
}

// A limit changed in Settings reaches a running limiter: a key that was blocked
// gets through once the burst is raised, and a limiter turned on from zero limits.
func TestSetLimitsChangesARunningLimiter(t *testing.T) {
	l := New(60, 1)
	if !l.Allow("a") || l.Allow("a") {
		t.Fatal("burst 1 should allow exactly one")
	}
	// The new rate refills the bucket: 50ms at 100/s is five tokens, where the
	// old 1/s would still be short of one.
	l.SetLimits(6000, 50)
	time.Sleep(50 * time.Millisecond)
	if !l.Allow("a") {
		t.Fatal("after raising the limits the key is still blocked")
	}
	off := New(0, 0)
	first, second := off.Allow("b"), off.Allow("b")
	if !first || !second || off.Enabled() {
		t.Fatal("zero should not limit")
	}
	off.SetLimits(60, 1)
	first, second = off.Allow("c"), off.Allow("c")
	if !off.Enabled() || !first || second {
		t.Fatal("a limiter turned on at runtime does not limit")
	}
}

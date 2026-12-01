package ratelimit

import (
	"testing"
	"time"
)

func TestTokenBucketRateLimiting(t *testing.T) {
	// Capacity 3, refill 1 token/sec
	tb := NewTokenBucket(3, 1)

	// Consume 3 tokens
	if !tb.Allow() || !tb.Allow() || !tb.Allow() {
		t.Fatalf("Failed to consume initial tokens within capacity")
	}

	// 4th token should be blocked
	if tb.Allow() {
		t.Fatalf("Rate limiter allowed request exceeding capacity")
	}

	// Wait 1.1s for 1 token refill
	time.Sleep(1100 * time.Millisecond)

	if !tb.Allow() {
		t.Fatalf("Rate limiter failed to refill token after sleep")
	}
	if tb.Allow() {
		t.Fatalf("Rate limiter allowed second request when only 1 token refilled")
	}
}

func TestPerIdentityRateLimiter(t *testing.T) {
	rl := NewRateLimiter(2, 1)

	// Identity Alice consumes 2
	if !rl.Allow("alice") || !rl.Allow("alice") {
		t.Fatalf("Alice initial allows failed")
	}
	if rl.Allow("alice") {
		t.Fatalf("Alice should be rate limited")
	}

	// Identity Bob should still have full quota
	if !rl.Allow("bob") || !rl.Allow("bob") {
		t.Fatalf("Bob should not be affected by Alice's quota")
	}
	if rl.Allow("bob") {
		t.Fatalf("Bob should be rate limited on 3rd attempt")
	}
}

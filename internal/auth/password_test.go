package auth

import (
	"context"
	"testing"
	"time"
)

func TestBoundedHashQueue(t *testing.T) {
	for range cap(hashSlots) {
		hashSlots <- struct{}{}
		defer func() { <-hashSlots }()
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	results := make(chan error, cap(hashQueue))
	for range cap(hashQueue) {
		go func() { results <- reserveHash(ctx) }()
	}
	deadline := time.Now().Add(time.Second)
	for len(hashQueue) != cap(hashQueue) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	err := reserveHash(t.Context())
	cancel()
	if err != ErrHashBusy {
		t.Fatal(err)
	}
	for range cap(hashQueue) {
		if err := <-results; err != context.Canceled {
			t.Fatal(err)
		}
	}
}

func TestArgon2idHasherRoundTrip(t *testing.T) {
	hasher := NewArgon2idHasher()
	hash, err := hasher.Hash(t.Context(), "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	ok, err := hasher.Verify(t.Context(), "correct horse battery staple", hash)
	if err != nil || !ok {
		t.Fatalf("verify: ok=%v err=%v", ok, err)
	}
}

func TestArgon2idHasherRejectsUnsafeEncoding(t *testing.T) {
	hasher := NewArgon2idHasher()
	hashes := []string{
		"$argon2id$v=19$m=4294967295,t=3,p=2$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5a2V5aw",
		"$argon2id$v=19$m=65536,t=3,p=0$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5a2V5aw",
		"$argon2i$v=19$m=65536,t=3,p=2$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5a2V5aw",
	}
	for _, hash := range hashes {
		if _, err := hasher.Verify(t.Context(), "password", hash); err == nil {
			t.Fatalf("expected unsafe hash to fail: %s", hash)
		}
	}
}
func TestCancelledHash(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := NewArgon2idHasher().Hash(ctx, "test"); err != context.Canceled {
		t.Fatal(err)
	}
}

package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"golang.org/x/crypto/argon2"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
)

type PasswordHasher interface {
	Hash(ctx context.Context, password string) (string, error)
	Verify(ctx context.Context, password, hash string) (bool, error)
}
type Argon2idHasher struct {
	memory      uint32
	iterations  uint32
	parallelism uint8
	saltLen     uint32
	keyLen      uint32
}

func NewArgon2idHasher() *Argon2idHasher {
	return &Argon2idHasher{memory: 64 * 1024, iterations: 3, parallelism: 2, saltLen: 16, keyLen: 32}
}

var ErrHashBusy = errors.New("очередь хеширования заполнена")
var hashSlots = make(chan struct{}, min(2, max(1, runtime.GOMAXPROCS(0)/2)))
var hashQueue = make(chan struct{}, 8)
var hashDenied, hashWait atomic.Uint64

func HashStats() (int, int, uint64, uint64) {
	return len(hashSlots), len(hashQueue), hashDenied.Load(), hashWait.Load()
}
func reserveHash(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case hashQueue <- struct{}{}:
	default:
		hashDenied.Add(1)
		return ErrHashBusy
	}
	start := time.Now()
	defer func() { <-hashQueue; hashWait.Add(uint64(time.Since(start).Microseconds())) }()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case hashSlots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		hashDenied.Add(1)
		return ErrHashBusy
	}
}

func (h *Argon2idHasher) Hash(ctx context.Context, password string) (string, error) {
	if err := reserveHash(ctx); err != nil {
		return "", err
	}
	defer func() { <-hashSlots }()
	salt := make([]byte, h.saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, h.iterations, h.memory, h.parallelism, h.keyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", h.memory, h.iterations, h.parallelism, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}
func (h *Argon2idHasher) Verify(ctx context.Context, password, encoded string) (bool, error) {
	if err := reserveHash(ctx); err != nil {
		return false, err
	}
	defer func() { <-hashSlots }()
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 {
		return false, fmt.Errorf("invalid hash")
	}
	if parts[1] != "argon2id" || parts[2] != "v=19" {
		return false, fmt.Errorf("unsupported hash format")
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, err
	}
	if m < 8*1024 || m > 1024*1024 || t < 1 || t > 10 || p < 1 || p > 16 {
		return false, fmt.Errorf("argon2 parameters are outside safe bounds")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, err
	}
	if len(salt) < 8 || len(salt) > 64 || len(key) < 16 || len(key) > 64 {
		return false, fmt.Errorf("argon2 salt or key length is outside safe bounds")
	}
	other := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(key)))
	return subtle.ConstantTimeCompare(key, other) == 1, nil
}

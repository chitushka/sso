package account

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"time"

	"github.com/google/uuid"
)

const (
	PurposePasswordReset = "password_reset"
	PurposeEmailVerify   = "email_verify"
)

// RecoveryCodeRepository потребляет и удаляет хешированные коды восстановления MFA.
type RecoveryCodeRepository interface {
	Consume(ctx context.Context, userID uuid.UUID, codeHash string) (bool, error)
	DeleteAll(ctx context.Context, userID uuid.UUID) error
}

// CredentialOwner связывает ссылку с проверенным состоянием учётной записи.
type CredentialOwner struct {
	UserID      uuid.UUID
	Email       string
	AuthVersion int64
}

// CredentialRepository хранит одноразовые токены и атомарно изменяет
// учётные данные вместе с потреблением токена, отзывом и обязательным аудитом.
type CredentialRepository interface {
	CreatePasswordReset(ctx context.Context, owner CredentialOwner, tokenHash string, expiresAt time.Time) error
	RotateEmailVerification(ctx context.Context, owner CredentialOwner, tokenHash string, expiresAt, notBefore time.Time) error
	ResetPassword(ctx context.Context, tokenHash, passwordHash string) (uuid.UUID, error)
	ChangePassword(ctx context.Context, userID uuid.UUID, currentHash, newHash string) error
	VerifyEmail(ctx context.Context, tokenHash string) (uuid.UUID, error)
	ActivateMFA(ctx context.Context, userID uuid.UUID, encryptedSecret string, codeHashes []string) error
}

func newToken() (raw, hash string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	hash = HashToken(raw)
	return
}

func HashToken(raw string) string {
	s := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(s[:])
}

func newRecoveryCode() (string, error) {
	b := make([]byte, 5)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil // 10 шестнадцатеричных символов, например 3f9c21ab04.
}

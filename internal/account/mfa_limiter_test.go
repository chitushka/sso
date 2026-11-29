package account

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
)

type settingsBudget struct {
	allowed bool
	err     error
	key     string
}

func (l *settingsBudget) Allow(_ context.Context, key string) (bool, error) {
	l.key = key
	return l.allowed, l.err
}

func TestMFASettingsRejectBeforeReadingOrCheckingCredentials(t *testing.T) {
	userID := uuid.New()
	for _, tc := range []struct {
		name    string
		limiter *settingsBudget
		want    error
		status  int
	}{
		{"исчерпан бюджет", &settingsBudget{}, ErrMFARateLimited, http.StatusTooManyRequests},
		{"отказ хранилища", &settingsBudget{err: errors.New("отказ БД")}, ErrMFALimiterUnavailable, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewService(nil, nil, nil, nil, nil, nil, nil, "", tc.limiter)
			for _, operation := range []func() error{
				func() error { _, err := svc.MFAEnroll(context.Background(), userID); return err },
				func() error { _, err := svc.MFAActivate(context.Background(), userID, "123456"); return err },
				func() error { return svc.MFADisable(context.Background(), userID, "recovery-code") },
			} {
				err := operation()
				if !errors.Is(err, tc.want) {
					t.Fatalf("неверная ошибка: %v", err)
				}
				w := httptest.NewRecorder()
				if !mfaLimitError(w, err) || w.Code != tc.status || w.Header().Get("Retry-After") == "" {
					t.Fatal("ошибка ограничителя неверно преобразована в HTTP")
				}
			}
			if tc.limiter.key != "mfa-settings:"+userID.String() {
				t.Fatal("бюджет не привязан к пользователю")
			}
		})
	}
	svc := NewService(nil, nil, nil, nil, nil, nil, nil, "", nil)
	if err := svc.MFADisable(context.Background(), userID, "123456"); !errors.Is(err, ErrMFALimiterUnavailable) {
		t.Fatal("отсутствие обязательного ограничителя разрешило проверку")
	}
}

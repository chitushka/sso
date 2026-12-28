package oauth

import (
	"context"
	"errors"
	"github.com/chitushka/sso/internal/storage"
	"github.com/google/uuid"
	"net/http/httptest"
	"testing"
)

type failedStore struct {
	*fakeRepo
	readErr, writeErr error
}

func (r *failedStore) FindRefreshTokenByHash(context.Context, string) (RefreshToken, error) {
	return RefreshToken{ClientID: "app"}, r.readErr
}
func (r *failedStore) RevokeRefreshFamily(context.Context, uuid.UUID) error { return r.writeErr }
func TestStoreFailure(t *testing.T) {
	failure := errors.New("ошибка БД")
	r := &failedStore{fakeRepo: newFakeRepo(), readErr: failure}
	r.clients["app"] = Client{ClientID: "app", Enabled: true, Type: ClientPublic}
	s := &Service{repo: r}
	input := RevokeInput{ClientID: "app", Token: "test"}
	if out, err := s.Introspect(t.Context(), IntrospectInput{ClientID: "app", Token: "test"}); err != failure || out != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		err := s.Revoke(t.Context(), input)
		if err != failure {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		clientOperationError(w, err)
		if w.Code != 503 {
			t.Fatal(w.Code)
		}
		r.readErr = nil
		r.writeErr = failure
	}
	r.readErr = storage.ErrNotFound
	if err := s.Revoke(t.Context(), input); err != nil {
		t.Fatal(err)
	}
}

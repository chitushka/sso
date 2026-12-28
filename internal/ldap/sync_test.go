package ldap

import (
	"context"
	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
	"strings"
	"testing"
)

func TestDirectoryIdentity(t *testing.T) {
	p := Provider{GroupAttribute: "memberOf"}
	attrs := map[string][]string{"objectGUID": {strings.Repeat("x", 16)}, "userAccountControl": {"512"}, "memberOf": {"staff"}}
	read := func(dn string) snapshot {
		s, err := directoryState(ldap.NewEntry(dn, attrs), p)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	a := read("cn=a")
	if a.blocked || len(a.groups) != 1 || read("cn=b").key != a.key {
		t.Fatal("Перемещение изменило идентичность")
	}
	attrs["objectGUID"] = []string{strings.Repeat("y", 16)}
	if read("cn=a").key == a.key {
		t.Fatal("Повторное использование DN")
	}
	attrs["userAccountControl"] = []string{"514"}
	if !read("cn=a").blocked {
		t.Fatal("Запись отключена")
	}
	delete(attrs, "userAccountControl")
	if _, err := directoryState(ldap.NewEntry("cn=a", attrs), p); err == nil {
		t.Fatal("Неполная запись AD")
	}
	delete(attrs, "objectGUID")
	attrs["entryUUID"] = []string{uuid.NewString()}
	attrs["isDeleted"] = []string{"TRUE"}
	if !read("cn=a").blocked {
		t.Fatal("Удалённый объект")
	}
}

type syncFixture struct {
	batch   []syncUser
	states  map[string]snapshot
	failure error
	applied []snapshot
}

func (f *syncFixture) EnabledProvider(context.Context) (Provider, error)     { return Provider{}, nil }
func (f *syncFixture) pending(context.Context, Provider) ([]syncUser, error) { return f.batch, nil }
func (f *syncFixture) lookup(context.Context, Provider, []syncUser) (map[string]snapshot, error) {
	return f.states, f.failure
}
func (f *syncFixture) apply(_ context.Context, _ Provider, _ syncUser, s snapshot) error {
	f.applied = append(f.applied, s)
	return nil
}
func TestDirectoryFailureAndRecovery(t *testing.T) {
	f := &syncFixture{batch: []syncUser{{key: "abc"}}, failure: incomplete}
	if syncBatch(t.Context(), f, f) == nil || len(f.applied) != 0 {
		t.Fatal("Изменения при отказе каталога")
	}
	f.failure = nil
	if syncBatch(t.Context(), f, f) == nil || len(f.applied) != 1 || f.applied[0].blocked {
		t.Fatal("Пустая выборка принята за удаление")
	}
	f.states = map[string]snapshot{"abc": {key: "abc", blocked: true}}
	if syncBatch(t.Context(), f, f) != nil || len(f.applied) != 2 || !f.applied[1].blocked {
		t.Fatal("Блокировка после восстановления")
	}
}

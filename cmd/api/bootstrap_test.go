package main

import (
	"strings"
	"testing"
)

func TestBootstrapInputRejectsAmbiguousOrOversizedJSON(t *testing.T) {
	for _, input := range []string{"", `{"username":"admin"} {}`, `{"unexpected":"secret"}`, `{"password":"` + strings.Repeat("x", 9000) + `"}`} {
		if _, err := readBootstrapInput(strings.NewReader(input)); err == nil {
			t.Fatal("принят некорректный ввод bootstrap")
		}
	}
	in, err := readBootstrapInput(strings.NewReader(`{"username":"admin","email":"admin@example.org","password":"ProtectedPassword123!"}`))
	if err != nil || in.Username != "admin" || in.Password != "ProtectedPassword123!" {
		t.Fatal("корректный ввод не прочитан")
	}
}

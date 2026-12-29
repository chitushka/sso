//go:build integration

package integration

import (
	"context"
	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/users"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"net/url"
	"testing"
	"time"
)

func directoryEndToEnd(t *testing.T, admin loginResult) {
	idleSession(t)
	t.Helper()
	ctx := context.Background()
	cred := admin.credential()
	p, err := pgxpool.New(ctx, testDatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	exec := func(q string, args ...any) {
		if _, e := p.Exec(ctx, q, args...); e != nil {
			t.Fatal(e)
		}
	}
	count := func() int {
		var out struct{ Count int }
		if resp := doJSON(t, "GET", "/api/v1/directory/count", cred, nil, &out); resp.StatusCode != 200 {
			t.Fatal(resp.StatusCode)
		}
		return out.Count
	}
	n := count()
	exec(`INSERT INTO users(username,email,status) SELECT 'policy-'||i,'policy-'||i||'@example.org',CASE WHEN i=121 THEN 'deleted' ELSE 'active' END FROM generate_series(1,121)i`)
	if count() != n+120 {
		t.Fatal("неверный счётчик")
	}
	seen := map[uuid.UUID]bool{}
	cursor := ""
	var ids []uuid.UUID
	for range 3 {
		var page []users.User
		if resp := doJSON(t, "GET", "/api/v1/users?q=POLICY-&status=active&source=local&limit=50&cursor="+url.QueryEscape(cursor), cred, nil, &page); resp.StatusCode != 200 || len(page) == 0 {
			t.Fatal(resp.StatusCode)
		}
		for _, u := range page {
			if seen[u.ID] {
				t.Fatal("дубликат")
			}
			seen[u.ID] = true
			ids = append(ids, u.ID)
		}
		last := page[len(page)-1]
		cursor = last.CreatedAt.Format(time.RFC3339Nano) + "," + last.ID.String()
	}
	if len(ids) != 120 {
		t.Fatal(len(ids))
	}
	var adminID uuid.UUID
	if err = p.QueryRow(ctx, `SELECT user_id FROM sessions WHERE token_hash=$1`, auth.HashSessionToken(admin.SessionToken)).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	var rights []map[string]string
	resp := doJSON(t, "GET", "/api/v1/directory/"+adminID.String()+"/effective", cred, nil, &rights)
	if resp.StatusCode != 200 || len(rights) == 0 || rights[0]["source"] != "direct" {
		t.Fatal("нет назначений", resp.StatusCode)
	}
	var groupID, roleID uuid.UUID
	if err = p.QueryRow(ctx, `INSERT INTO groups(code,name) VALUES($1,'Фильтр') RETURNING id`, uuid.NewString()).Scan(&groupID); err != nil {
		t.Fatal(err)
	}
	if err = p.QueryRow(ctx, `SELECT id FROM roles WHERE code='user'`).Scan(&roleID); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO group_roles(group_id,role_id) VALUES($1,$2)`, groupID, roleID)
	exec(`INSERT INTO user_groups(user_id,group_id) VALUES($1,$2)`, ids[0], groupID)
	var hits []users.User
	if resp := doJSON(t, "GET", "/api/v1/users?role="+roleID.String()+"&group="+groupID.String(), cred, nil, &hits); resp.StatusCode != 200 || len(hits) != 1 || hits[0].ID != ids[0] {
		t.Fatal("фильтр роли и группы", resp.StatusCode)
	}
	if resp := doJSON(t, "GET", "/api/v1/directory/"+ids[0].String()+"/effective", cred, nil, &rights); resp.StatusCode != 200 || len(rights) == 0 || rights[0]["source"] != "manual" || rights[0]["group"] == "" {
		t.Fatal("источник роли группы", resp.StatusCode)
	}
	exec(`DELETE FROM groups WHERE id=$1`, groupID)
	body := map[string]any{"ids": ids[:2]}
	var exported []map[string]any
	if resp := doJSON(t, "POST", "/api/v1/directory/export", cred, body, &exported); resp.StatusCode != 200 || len(exported) != 2 || len(exported[0]) != 5 {
		t.Fatal("экспорт", resp.StatusCode)
	}
	var events []audit.Event
	if resp := doJSON(t, "GET", "/api/v1/audit?action=users.export&limit=1", cred, nil, &events); resp.StatusCode != 200 || len(events) != 1 {
		t.Fatal("аудит экспорта")
	}
	first := events[0]
	if resp := doJSON(t, "GET", "/api/v1/audit?action=users.export&limit=1&cursor="+url.QueryEscape(first.CreatedAt.Format(time.RFC3339Nano)+","+first.ID.String()), cred, nil, &events); resp.StatusCode != 200 || len(events) != 1 || events[0].ID == first.ID {
		t.Fatal("курсор аудита")
	}
	restore := rejectSecurityAudit(t, p, "users.block")
	resp = doJSON(t, "POST", "/api/v1/directory/block", cred, body, nil)
	restore()
	if resp.StatusCode != 503 {
		t.Fatal("ошибка аудита не остановила изменение", resp.StatusCode)
	}
	if resp = doJSON(t, "POST", "/api/v1/directory/block", cred, body, nil); resp.StatusCode != 200 {
		t.Fatal("блокировка", resp.StatusCode)
	}
	exec(`UPDATE sessions SET auth_time=auth_time-interval '6 minutes' WHERE token_hash=$1`, auth.HashSessionToken(admin.SessionToken))
	if resp = doJSON(t, "POST", "/api/v1/directory/revoke", cred, body, nil); resp.StatusCode != 401 {
		t.Fatal("нет повторного входа")
	}
	exec(`UPDATE sessions SET auth_time=auth_time+interval '6 minutes' WHERE token_hash=$1`, auth.HashSessionToken(admin.SessionToken))
	exec(`DELETE FROM users WHERE username LIKE 'policy-%'`)
}
func idleSession(t *testing.T) {
	f := newLoginFixture(t, false)
	token := f.login(t).SessionToken
	if _, err := f.pool.Exec(context.Background(), `UPDATE sessions SET last_activity=now()-interval '16 minutes' WHERE token_hash=$1`, auth.HashSessionToken(token)); err != nil {
		t.Fatal(err)
	}
	if resp := doJSON(t, "GET", "/api/v1/auth/sessions", "session:"+token, nil, nil); resp.StatusCode != 401 {
		t.Fatal(resp.StatusCode)
	}
}

func TestInheritedPolicyBlocksRefresh(t *testing.T) {
	f := newOAuthFixture(t, false)
	ctx := context.Background()
	in := f.source(t, "refresh_token")
	var group uuid.UUID
	if err := f.pool.QueryRow(ctx, `INSERT INTO groups(code,name) VALUES($1,'Политика') RETURNING id`, uuid.NewString()).Scan(&group); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO group_roles(group_id,role_id) SELECT $1,id FROM roles WHERE code='admin'`, group); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO user_groups(user_id,group_id,source) VALUES($1,$2,'manual')`, f.user.ID, group); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Token(ctx, in); err == nil {
		t.Fatal("обновление без MFA после назначения группы")
	}
}

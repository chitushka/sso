//go:build integration

package integration

import (
	"context"
	"errors"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/delivery"
	"github.com/chitushka/sso/internal/mailer"
	"github.com/google/uuid"
	"strings"
	"testing"
)

type deliveryProbe struct {
	fail  string
	calls int
	body  string
}

func (p *deliveryProbe) SendBackchannelLogout(_ context.Context, sub, client, uri, sid string) error {
	p.calls++
	if client == p.fail {
		return errors.New("отказ приложения")
	}
	return nil
}
func (p *deliveryProbe) Send(_ context.Context, to, subject, body string) error {
	p.calls++
	p.body = body
	if p.fail != "" {
		return errors.New("отказ SMTP")
	}
	return nil
}
func advanceDelivery(t *testing.T, f *loginFixture, p *deliveryProbe) {
	t.Helper()
	ctx := context.Background()
	if _, err := f.pool.Exec(ctx, `UPDATE delivery_jobs SET available_at=now()-interval '1 day'+attempts*interval '1 minute' WHERE user_id=$1 AND state IN ('queued','running')`, f.user.ID); err != nil {
		t.Fatal(err)
	}
	w := delivery.Worker{Pool: f.pool, Mail: p, Logout: p, Issuer: "https://issuer.example"}
	if found, err := w.Next(ctx); err != nil || !found {
		t.Fatalf("нет задания %v", err)
	}
}
func TestDeliveryLogout(t *testing.T) {
	f := newOAuthFixture(t, false)
	ctx := context.Background()
	first := f.session
	f.source(t, "refresh_token")
	original := f.client
	f.client.ID = uuid.New()
	f.client.ClientID = uuid.NewString()
	var err error
	f.client, _, err = f.repo.CreateClient(ctx, f.client)
	if err != nil {
		t.Fatal(err)
	}
	f.source(t, "refresh_token")
	f.session = f.login(t).SessionToken
	other := f.source(t, "refresh_token")
	if _, err = f.pool.Exec(ctx, `UPDATE oauth_clients SET backchannel_logout_uri='https://app.example/logout' WHERE id IN ($1,$2)`, original.ID, f.client.ID); err != nil {
		t.Fatal(err)
	}
	if err = f.sessions.RevokeByTokenHash(ctx, auth.HashSessionToken(first)); err != nil {
		t.Fatal(err)
	}
	if f.refreshCount(t, true) != 1 {
		t.Fatal("неверная область отзыва")
	}
	if _, err = f.service.Token(ctx, other); err != nil {
		t.Fatal(err)
	}
	p := &deliveryProbe{fail: original.ClientID}
	for range 2 {
		advanceDelivery(t, f.loginFixture, p)
	}
	p.fail = ""
	advanceDelivery(t, f.loginFixture, p)
	var count int
	if err = f.pool.QueryRow(ctx, `SELECT count(*) FROM delivery_jobs WHERE user_id=$1 AND state='sent'`, f.user.ID).Scan(&count); err != nil || count != 2 || p.calls != 3 {
		t.Fatalf("доставлено %d, попыток %d: %v", count, p.calls, err)
	}
}
func TestDeliveryMail(t *testing.T) {
	for _, mode := range []string{"повтор", "адрес", "срок", "новый запрос"} {
		t.Run(mode, func(t *testing.T) {
			f := newLoginFixture(t, false)
			ctx := context.Background()
			raw := resetLink(t, f)
			p := &deliveryProbe{fail: "smtp"}
			w := delivery.Worker{Pool: f.pool, Mail: p}
			if w.Send(mailer.WithHash(ctx, auth.HashSessionToken(raw)), f.user.Email, "", "") == nil {
				t.Fatal("не обнаружен отказ SMTP")
			}
			var err error
			switch mode {
			case "адрес":
				_, err = f.pool.Exec(ctx, `UPDATE users SET email='new-'||email WHERE id=$1`, f.user.ID)
			case "срок":
				_, err = f.pool.Exec(ctx, `UPDATE delivery_jobs SET expires_at=now() WHERE user_id=$1`, f.user.ID)
			case "новый запрос":
				resetLink(t, f)
				_, err = f.pool.Exec(ctx, `UPDATE delivery_jobs SET available_at=now()-interval '2 days' WHERE user_id=$1 AND state='queued'`, f.user.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			p.fail = ""
			if mode == "новый запрос" {
				if _, err = w.Next(ctx); err != nil {
					t.Fatal(err)
				}
			} else {
				advanceDelivery(t, f, p)
			}
			if mode == "повтор" {
				_, token, ok := strings.Cut(p.body, "?token=")
				if !ok || token == raw || token == "" {
					t.Fatal("ссылка не заменена")
				}
				var live bool
				if err = f.pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM one_time_tokens WHERE token_hash=$1 AND used_at IS NULL)`, auth.HashSessionToken(token)).Scan(&live); err != nil || !live {
					t.Fatal("хеш не сохранён")
				}
			} else if p.calls != 1 {
				t.Fatal("отправлена устаревшая ссылка")
			}
		})
	}
}

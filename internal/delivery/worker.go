package delivery

import (
	"context"
	"errors"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/mailer"
	"github.com/chitushka/sso/internal/telemetry"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"log/slog"
	"time"
)

type Logout interface {
	SendBackchannelLogout(context.Context, string, string, string, string) error
}
type Worker struct {
	Pool   *pgxpool.Pool
	Mail   mailer.Mailer
	Logout Logout
	Issuer string
}
type job struct {
	id, kind, user, token, sid, endpoint string
	attempt                              int
	expired                              bool
}

// Первая попытка зарезервирована триггером при выпуске ссылки.
func (w *Worker) Send(ctx context.Context, to, subject, body string) error {
	err := w.Mail.Send(ctx, to, subject, body)
	telemetry.SMTP.Record(err)
	state := "sent"
	if err != nil {
		state = "queued"
	}
	tag, e := w.Pool.Exec(ctx, `UPDATE delivery_jobs j SET state=$2,updated_at=clock_timestamp()
 FROM one_time_tokens t WHERE j.token_id=t.id AND t.token_hash=$1 AND j.attempts=1 AND j.state='running'`, mailer.TokenHash(ctx), state)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return errors.New("задание устарело")
	}
	return err
}
func (w *Worker) Run(ctx context.Context, log *slog.Logger) {
	for ctx.Err() == nil {
		op, cancel := context.WithTimeout(ctx, 25*time.Second)
		found, err := w.Next(op)
		cancel()
		if err != nil && ctx.Err() == nil {
			log.Warn("Ошибка обработки очереди уведомлений")
		}
		if found && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}
func (w *Worker) Next(ctx context.Context) (bool, error) {
	var j job
	err := w.Pool.QueryRow(ctx, `UPDATE delivery_jobs SET state='running',attempts=attempts+1,updated_at=clock_timestamp(),available_at=clock_timestamp()+interval '1 minute'
 WHERE id=(SELECT id FROM delivery_jobs WHERE state IN ('queued','running') AND available_at<=now() ORDER BY available_at,id LIMIT 1 FOR UPDATE SKIP LOCKED)
 RETURNING id::text,kind,user_id::text,coalesce(token_id::text,''),coalesce(sid::text,''),coalesce(endpoint,''),attempts,expires_at<=clock_timestamp()`).Scan(&j.id, &j.kind, &j.user, &j.token, &j.sid, &j.endpoint, &j.attempt, &j.expired)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	state := "sent"
	switch {
	case j.expired:
		state = "expired"
	case j.attempt > 5:
		state = "failed"
	default:
		err = w.deliver(ctx, j)
		if errors.Is(err, pgx.ErrNoRows) {
			state = "cancelled"
		} else if err != nil {
			state = "queued"
			if j.attempt >= 5 {
				state = "failed"
			}
		}
	}
	_, err = w.Pool.Exec(ctx, `UPDATE delivery_jobs SET state=$3,updated_at=clock_timestamp(),available_at=clock_timestamp()+interval '1 minute'*power(2,attempts-1)
 WHERE id=$1 AND attempts=$2 AND state='running'`, j.id, j.attempt, state)
	return true, err
}
func (w *Worker) deliver(ctx context.Context, j job) error {
	if j.kind == "logout" {
		var client string
		err := w.Pool.QueryRow(ctx, `SELECT c.client_id FROM delivery_jobs j JOIN oauth_clients c ON c.id=j.client_uuid WHERE j.id=$1 AND c.backchannel_logout_uri=j.endpoint AND j.expires_at>clock_timestamp()`, j.id).Scan(&client)
		if err != nil {
			return err
		}
		err = w.Logout.SendBackchannelLogout(ctx, j.user, client, j.endpoint, j.sid)
		telemetry.Logout.Record(err)
		return err
	}
	raw, hash, err := auth.NewSessionToken()
	if err != nil {
		return err
	}
	tx, err := w.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var email string
	err = tx.QueryRow(ctx, `SELECT email FROM users WHERE id=$1 FOR UPDATE`, j.user).Scan(&email)
	if err != nil {
		return err
	}
	err = tx.QueryRow(ctx, `UPDATE one_time_tokens t SET token_hash=$1 FROM users u WHERE t.id=$2 AND u.id=$3 AND t.user_id=u.id AND t.email=u.email AND t.auth_version=u.auth_version AND t.used_at IS NULL AND t.expires_at>clock_timestamp()
 AND ((t.purpose='password_reset' AND u.source='local' AND u.status='active') OR (t.purpose='email_verify' AND NOT u.email_verified AND u.status IN ('active','pending'))) RETURNING t.email`, hash, j.token, j.user).Scan(&email)
	if err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	subject, path := "Подтверждение электронной почты", "/verify-email"
	if j.kind == "password_reset" {
		subject, path = "Сброс пароля", "/reset-password"
	}
	err = w.Mail.Send(ctx, email, subject, "Откройте ссылку для продолжения "+w.Issuer+path+"?token="+raw)
	telemetry.SMTP.Record(err)
	return err
}

package audit

import (
	"context"
	"log/slog"
	"strings"

	"github.com/google/uuid"
)

type requestContextKey struct{}

type RequestContext struct {
	ActorUserID uuid.UUID
	IP          string
	UserAgent   string
}

func WithActor(ctx context.Context, actor uuid.UUID) context.Context {
	r, _ := ctx.Value(requestContextKey{}).(RequestContext)
	return WithRequestContext(ctx, actor, r.IP, r.UserAgent)
}

// Контекст запроса передаёт инициатора и метаданные без зависимости от HTTP.
func WithRequestContext(ctx context.Context, actorUserID uuid.UUID, ip, userAgent string) context.Context {
	if len(ip) > 256 {
		ip = ip[:256]
	}
	if len(userAgent) > 1024 {
		userAgent = userAgent[:1024]
	}
	ip = strings.ToValidUTF8(ip, "")
	userAgent = strings.ToValidUTF8(userAgent, "")
	return context.WithValue(ctx, requestContextKey{}, RequestContext{
		ActorUserID: actorUserID,
		IP:          ip,
		UserAgent:   userAgent,
	})
}

// Write сохраняет расширенную телеметрию по возможности. Ошибка этого канала
// не должна менять результат уже выполненной операции: обязательный security-аудит
// создаётся PostgreSQL-триггерами в транзакции с самой мутацией.
func Telemetry(ctx context.Context, repo Repository, event Event) {
	request, _ := ctx.Value(requestContextKey{}).(RequestContext)
	if event.ActorUserID == nil && request.ActorUserID != uuid.Nil {
		actorUserID := request.ActorUserID
		event.ActorUserID = &actorUserID
	}
	if event.IP == "" {
		event.IP = request.IP
	}
	if event.UserAgent == "" {
		event.UserAgent = request.UserAgent
	}
	if repo == nil || repo.Write(ctx, event) != nil {
		slog.Warn("Не удалось записать дополнительное событие аудита", "action", event.Action, "target_type", event.TargetType)
	}
}

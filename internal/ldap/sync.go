package ldap

import (
	"context"
	"encoding/hex"
	"errors"
	"github.com/chitushka/sso/internal/storage"
	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
	"log/slog"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type syncUser struct {
	id       uuid.UUID
	key      string
	modified time.Time
}
type snapshot struct {
	key, dn string
	blocked bool
	groups  []string
}
type syncStore interface {
	EnabledProvider(context.Context) (Provider, error)
	pending(context.Context, Provider) ([]syncUser, error)
	apply(context.Context, Provider, syncUser, snapshot) error
}
type reader interface {
	lookup(context.Context, Provider, []syncUser) (map[string]snapshot, error)
}

var incomplete = errors.New("неполные данные каталога")

func directoryAttributes() []string {
	return []string{"objectGUID", "entryUUID", "userAccountControl", "isDeleted", "pwdAccountLockedTime", "nsAccountLock"}
}
func directoryState(e *ldap.Entry, p Provider) (snapshot, error) {
	s := snapshot{dn: e.DN, blocked: strings.EqualFold(e.GetEqualFoldAttributeValue("isDeleted"), "true")}
	guid := e.GetEqualFoldRawAttributeValue("objectGUID")
	if len(guid) == 16 {
		s.key = "guid:" + hex.EncodeToString(guid)
		flags, err := strconv.ParseUint(e.GetEqualFoldAttributeValue("userAccountControl"), 10, 32)
		if err != nil && !s.blocked {
			return snapshot{}, incomplete
		}
		s.blocked = s.blocked || flags&2 != 0
	} else if id, err := uuid.Parse(e.GetEqualFoldAttributeValue("entryUUID")); len(guid) == 0 && err == nil {
		s.key = "uuid:" + id.String()
	} else {
		return snapshot{}, incomplete
	}
	s.blocked = s.blocked || strings.EqualFold(e.GetEqualFoldAttributeValue("nsAccountLock"), "true") || e.GetEqualFoldAttributeValue("pwdAccountLockedTime") != ""
	if !s.blocked && p.GroupAttribute != "" {
		for _, a := range e.Attributes {
			if strings.HasPrefix(strings.ToLower(a.Name), strings.ToLower(p.GroupAttribute)+";range=") {
				return snapshot{}, incomplete
			}
		}
		s.groups = e.GetEqualFoldAttributeValues(p.GroupAttribute)
	}
	return s, nil
}
func objectFilter(key string) (string, error) {
	if raw, ok := strings.CutPrefix(key, "uuid:"); ok {
		id, err := uuid.Parse(raw)
		if err != nil {
			return "", incomplete
		}
		return "(entryUUID=" + id.String() + ")", nil
	}
	raw, ok := strings.CutPrefix(key, "guid:")
	b, err := hex.DecodeString(raw)
	if !ok || err != nil || len(b) != 16 {
		return "", incomplete
	}
	return "(objectGUID=" + ldap.EscapeFilter(string(b)) + ")", nil
}
func (c *Client) lookup(ctx context.Context, p Provider, batch []syncUser) (map[string]snapshot, error) {
	ctx, cancel := c.operationContext(ctx)
	defer cancel()
	connection, err := c.dial(ctx, p)
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	conn := connection.conn
	if err = conn.Bind(p.BindDN, p.BindPassword); err != nil {
		return nil, incomplete
	}
	filter := "(|"
	for _, u := range batch {
		part, err := objectFilter(u.key)
		if err != nil {
			return nil, err
		}
		filter += part
	}
	attrs := directoryAttributes()
	if p.GroupAttribute != "" {
		attrs = append(attrs, p.GroupAttribute)
	}
	// Запрашиваем также доступные сервисной записи удалённые объекты AD.
	controls := []ldap.Control{ldap.NewControlString("1.2.840.113556.1.4.417", false, "")}
	res, err := conn.Search(ldap.NewSearchRequest(p.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, len(batch)+1, 0, false, filter+")", attrs, controls))
	if err != nil || len(res.Referrals) > 0 {
		return nil, incomplete
	}
	out := map[string]snapshot{}
	for _, e := range res.Entries {
		s, err := directoryState(e, p)
		if err != nil {
			continue
		}
		if _, exists := out[s.key]; exists {
			return nil, incomplete
		}
		out[s.key] = s
	}
	return out, nil
}

var syncErrors, syncSuccess, syncLag atomic.Int64

func SyncStats() (int64, int64, int64) { return syncErrors.Load(), syncSuccess.Load(), syncLag.Load() }
func RunSync(ctx context.Context, logger *slog.Logger, repo syncStore, client reader) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		op, cancel := context.WithTimeout(ctx, 25*time.Second)
		err := syncBatch(op, repo, client)
		cancel()
		if err != nil && ctx.Err() == nil {
			syncErrors.Add(1)
			logger.Warn("Ошибка синхронизации LDAP")
		}
		timer.Reset(time.Second * 5)
	}
}
func syncBatch(ctx context.Context, repo syncStore, client reader) error {
	p, err := repo.EnabledProvider(ctx)
	if errors.Is(err, storage.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	batch, err := repo.pending(ctx, p)
	if err != nil || len(batch) == 0 {
		return err
	}
	data, err := client.lookup(ctx, p, batch)
	if err != nil {
		return err
	}
	var failure error
	for _, u := range batch {
		item := data[u.key]
		if item.key == "" {
			failure = incomplete
		}
		if err := repo.apply(ctx, p, u, item); err != nil {
			failure = err
		}
	}
	if failure == nil {
		syncSuccess.Store(time.Now().Unix())
	}
	return failure
}

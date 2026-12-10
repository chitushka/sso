// Package migrations встраивает SQL-миграции в бинарник, чтобы сервер мог
// применять их самостоятельно (SSO_MIGRATE_ON_START) без внешних инструментов.
package migrations

import "embed"

//go:embed *.sql
var FS embed.FS

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/chitushka/sso/internal/audit"
	"github.com/chitushka/sso/internal/auth"
	"github.com/chitushka/sso/internal/bootstrap"
	"github.com/chitushka/sso/internal/config"
	"github.com/chitushka/sso/internal/dbmigrate"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Пароль поступает только через stdin и не попадает в аргументы процесса или журнал.
func readBootstrapInput(input io.Reader) (bootstrap.CreateAdminInput, error) {
	var in bootstrap.CreateAdminInput
	data, err := io.ReadAll(io.LimitReader(input, 8193))
	if err != nil || len(data) > 8192 {
		return in, errors.New("stdin превышает допустимый размер или недоступен")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&in); err != nil {
		return in, errors.New("ожидается JSON с username, email и password в stdin")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return in, errors.New("stdin должен содержать один JSON-объект")
	}
	return in, nil
}

func runBootstrapAdmin() int {
	logger := newLogger(os.Getenv("SSO_LOG_LEVEL"))
	in, err := readBootstrapInput(os.Stdin)
	if err != nil {
		logger.Error("Некорректный ввод bootstrap", "error", err)
		return 2
	}
	cfg, err := config.Load()
	if err != nil {
		logger.Error("Ошибка конфигурации", "error", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if cfg.Database.MigrateOnStart {
		if err := dbmigrate.Up(cfg.Database.URL); err != nil {
			logger.Error("Не удалось создать схему", "error", err)
			return 1
		}
	}
	pool, err := pgxpool.New(ctx, cfg.Database.URL)
	if err != nil {
		logger.Error("Не удалось подключиться к БД")
		return 1
	}
	defer pool.Close()
	if err := dbmigrate.CheckSchema(ctx, pool); err != nil {
		logger.Error("Схема БД не соответствует приложению", "error", err)
		return 1
	}
	svc := bootstrap.NewService(bootstrap.NewPostgresRepository(pool), auth.NewArgon2idHasher(), audit.NewPostgresRepository(pool))
	u, err := svc.CreateAdmin(ctx, in, "", "bootstrap-admin CLI")
	if err != nil {
		logger.Error("Не удалось создать первого администратора", "error", err)
		return 1
	}
	_, _ = fmt.Fprintln(os.Stdout, "Первый администратор создан:", u.ID)
	return 0
}

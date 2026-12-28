package storage

import "errors"

var ErrNotFound = errors.New("not found")
var ErrConflict = errors.New("conflict")
var ErrUnavailable = errors.New("хранилище недоступно")

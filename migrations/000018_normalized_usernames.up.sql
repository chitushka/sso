-- Коллизии регистра требуют явного разрешения владельцем до обновления.
-- Уникальный индекс отклоняет их, не объединяя разные учётные записи.
CREATE UNIQUE INDEX idx_users_normalized_username ON users (lower(username));

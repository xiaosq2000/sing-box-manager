CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1,
    subscription_token TEXT NOT NULL UNIQUE,
    node_policy TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL,
    secret TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    UNIQUE(account_id, protocol)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_credentials_snell_secret
    ON credentials(secret)
    WHERE protocol = 'snell';

CREATE TABLE IF NOT EXISTS connection_checkpoints (
    node_id TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL,
    domain TEXT NOT NULL,
    accounted_upload INTEGER NOT NULL,
    accounted_download INTEGER NOT NULL,
    closed INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (node_id, connection_id)
);

CREATE TABLE IF NOT EXISTS daily_usage (
    node_id TEXT NOT NULL,
    usage_date TEXT NOT NULL,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL,
    upload_bytes INTEGER NOT NULL,
    download_bytes INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (node_id, usage_date, account_id, protocol)
);

CREATE INDEX IF NOT EXISTS idx_daily_usage_user_date
    ON daily_usage (account_id, usage_date);

CREATE TABLE IF NOT EXISTS daily_domains (
    node_id TEXT NOT NULL,
    usage_date TEXT NOT NULL,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL,
    domain TEXT NOT NULL,
    upload_bytes INTEGER NOT NULL,
    download_bytes INTEGER NOT NULL,
    connections INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (node_id, usage_date, account_id, protocol, domain)
);

CREATE INDEX IF NOT EXISTS idx_daily_domains_user_date
    ON daily_domains (account_id, usage_date);

CREATE TABLE IF NOT EXISTS node_secrets (
    node_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    secret TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (node_id, kind)
);

PRAGMA user_version = 2;

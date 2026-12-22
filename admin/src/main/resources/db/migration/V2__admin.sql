-- Admin users. Passwords are Argon2id hashes; TOTP secrets are AES-GCM encrypted with the admin
-- secret key, so a database dump alone cannot produce codes.
CREATE TABLE admin_user (
    id                   BIGSERIAL PRIMARY KEY,
    username             VARCHAR(64)  NOT NULL UNIQUE,
    password_hash        TEXT         NOT NULL,
    role                 VARCHAR(16)  NOT NULL CHECK (role IN ('ADMIN', 'OPERATOR', 'VIEWER')),
    totp_secret          TEXT,
    totp_last_step       BIGINT       NOT NULL DEFAULT 0,
    enabled              BOOLEAN      NOT NULL DEFAULT TRUE,
    must_change_password BOOLEAN      NOT NULL DEFAULT FALSE,
    failed_attempts      INT          NOT NULL DEFAULT 0,
    locked_until         TIMESTAMPTZ,
    created_at           TIMESTAMPTZ  NOT NULL DEFAULT now(),
    last_login_at        TIMESTAMPTZ
);

CREATE TABLE audit_log (
    id        BIGSERIAL PRIMARY KEY,
    at        TIMESTAMPTZ  NOT NULL DEFAULT now(),
    username  VARCHAR(64),
    client_ip VARCHAR(64),
    action    VARCHAR(64)  NOT NULL,
    target    TEXT,
    details   JSONB
);
CREATE INDEX audit_log_at ON audit_log (at DESC);

-- Security events read from the gateways' Redis stream.
CREATE TABLE security_event (
    id         BIGSERIAL PRIMARY KEY,
    stream_id  VARCHAR(40)  UNIQUE,
    at         TIMESTAMPTZ  NOT NULL,
    request_id VARCHAR(128),
    client_ip  VARCHAR(64),
    country    VARCHAR(2),
    asn        BIGINT,
    method     VARCHAR(16),
    path       TEXT,
    host       TEXT,
    user_agent TEXT,
    route_id   VARCHAR(128),
    mode       VARCHAR(8),
    action     VARCHAR(16),
    status     INT,
    score      INT,
    threshold  INT,
    rule_ids   INT[]        NOT NULL DEFAULT '{}',
    categories TEXT[]       NOT NULL DEFAULT '{}',
    matches    JSONB        NOT NULL DEFAULT '[]'
);
CREATE INDEX security_event_at ON security_event (at DESC);
CREATE INDEX security_event_ip ON security_event (client_ip, at DESC);
CREATE INDEX security_event_action ON security_event (action, at DESC);
CREATE INDEX security_event_rules ON security_event USING GIN (rule_ids);

-- Every published live config, so changes can be reviewed and rolled back.
CREATE TABLE live_config_version (
    version    BIGINT       PRIMARY KEY,
    config     JSONB        NOT NULL,
    created_at TIMESTAMPTZ  NOT NULL DEFAULT now(),
    created_by VARCHAR(64),
    comment    TEXT
);

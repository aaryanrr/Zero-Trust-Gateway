-- Key/value store for WAF settings edited in the admin panel (mode, thresholds, feed options).
-- Values are JSON so each setting can have its own shape. `version` supports optimistic locking,
-- so two admins editing at once cannot silently overwrite each other.
CREATE TABLE waf_setting
(
    setting_key VARCHAR(128) PRIMARY KEY,
    value       JSONB        NOT NULL,
    version     BIGINT       NOT NULL DEFAULT 0,
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_by  VARCHAR(128)
);

INSERT INTO waf_setting (setting_key, value, updated_by)
VALUES ('waf.mode', '"DETECT"', 'migration');

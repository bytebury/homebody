CREATE TABLE IF NOT EXISTS app_settings (
    id                      INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    app_name                TEXT        NOT NULL DEFAULT 'Homebody',
    site_url                TEXT        NOT NULL DEFAULT '',
    seo_default_title       TEXT        NOT NULL DEFAULT '',
    seo_default_description TEXT        NOT NULL DEFAULT '',
    seo_default_image       TEXT        NOT NULL DEFAULT '',
    seo_twitter_handle      TEXT        NOT NULL DEFAULT '',
    seo_robots              TEXT        NOT NULL DEFAULT 'index,follow',
    web_app_name            TEXT        NOT NULL DEFAULT '',
    web_app_short_name      TEXT        NOT NULL DEFAULT '',
    web_app_theme_color     TEXT        NOT NULL DEFAULT '#111827',
    web_app_background_color TEXT       NOT NULL DEFAULT '#f9fafb',
    web_app_display         TEXT        NOT NULL DEFAULT 'standalone',
    web_app_service_worker  BOOLEAN     NOT NULL DEFAULT FALSE,
    stripe_monthly_pro      TEXT        NOT NULL DEFAULT '',
    stripe_annual_pro       TEXT        NOT NULL DEFAULT '',
    oauth_allowed_targets   TEXT        NOT NULL DEFAULT '',
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO app_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS app_secrets (
    id         INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    jwt_secret TEXT        NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

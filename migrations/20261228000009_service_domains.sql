-- Support multiple HTTPS domains per service (e.g. a free *.homebody.nexus
-- domain alongside one or more 1-click Cloudflare custom domains like
-- bytebury.com and www.bytebury.com).
CREATE TABLE IF NOT EXISTS service_domains (
    id SERIAL PRIMARY KEY,
    service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    hostname TEXT NOT NULL UNIQUE,
    url TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT 'connect',
    zone_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_service_domains_service_id
    ON service_domains (service_id);

-- Backfill existing published service domains cleanly.
INSERT INTO service_domains (service_id, hostname, url, provider)
SELECT id,
       LOWER(SPLIT_PART(REGEXP_REPLACE(public_domain, '^https?://', ''), '/', 1)),
       public_domain,
       CASE
           WHEN LOWER(public_domain) LIKE '%.homebody.nexus%' THEN 'connect'
           ELSE 'cloudflare'
       END
  FROM services
 WHERE public_domain LIKE 'https://%'
ON CONFLICT (hostname) DO NOTHING;

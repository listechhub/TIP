-- TIP Global Intelligence metadata store.
-- Store normalized indicators and source diagnostics only; never raw payloads,
-- credentials, personal data, or downloaded feed archives.

CREATE TABLE IF NOT EXISTS global_intel_indicators (
  id TEXT PRIMARY KEY,
  indicator_type TEXT NOT NULL CHECK (indicator_type IN ('ip','domain','url','cve','hash')),
  indicator_value TEXT NOT NULL,
  source_key TEXT NOT NULL,
  source_name TEXT NOT NULL,
  category TEXT NOT NULL,
  threat_type TEXT,
  confidence INTEGER CHECK (confidence IS NULL OR (confidence >= 0 AND confidence <= 100)),
  country_code TEXT,
  country_name TEXT,
  first_seen TEXT,
  last_seen TEXT NOT NULL,
  source_reference TEXT,
  source_record_id TEXT,
  expires_at TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  UNIQUE (source_key, indicator_type, indicator_value)
);

CREATE INDEX IF NOT EXISTS idx_global_intel_last_seen
  ON global_intel_indicators(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_global_intel_country_last_seen
  ON global_intel_indicators(country_code, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_global_intel_type_last_seen
  ON global_intel_indicators(indicator_type, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_global_intel_expiry
  ON global_intel_indicators(expires_at);

CREATE TABLE IF NOT EXISTS global_intel_sources (
  source_key TEXT PRIMARY KEY,
  source_name TEXT NOT NULL,
  source_kind TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  status TEXT NOT NULL DEFAULT 'not_run',
  last_attempt_at TEXT,
  last_success_at TEXT,
  records_seen INTEGER NOT NULL DEFAULT 0,
  records_upserted INTEGER NOT NULL DEFAULT 0,
  error_code TEXT,
  status_note TEXT,
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE INDEX IF NOT EXISTS idx_global_intel_sources_status
  ON global_intel_sources(status, updated_at DESC);

CREATE TABLE IF NOT EXISTS global_intel_daily_stats (
  stat_date TEXT NOT NULL,
  source_key TEXT NOT NULL,
  indicator_type TEXT NOT NULL,
  country_code TEXT NOT NULL DEFAULT 'ZZ',
  record_count INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  PRIMARY KEY (stat_date, source_key, indicator_type, country_code)
);

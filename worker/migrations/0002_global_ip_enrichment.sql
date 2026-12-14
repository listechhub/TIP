-- DNS and public IP infrastructure enrichment for Global Threat Landscape.
-- This stores metadata only; it does not infer attacker location.

CREATE TABLE IF NOT EXISTS global_intel_ip_enrichment (
  id TEXT PRIMARY KEY,
  indicator_id TEXT NOT NULL,
  indicator_type TEXT NOT NULL CHECK (indicator_type IN ('ip','domain','url')),
  indicator_value TEXT NOT NULL,
  source_key TEXT NOT NULL,
  hostname TEXT,
  ip_address TEXT NOT NULL DEFAULT '',
  record_type TEXT,
  country_code TEXT,
  country_name TEXT,
  region TEXT,
  city TEXT,
  latitude REAL,
  longitude REAL,
  asn TEXT,
  network_name TEXT,
  geolocation_provider TEXT,
  resolution_status TEXT NOT NULL,
  resolved_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (indicator_id, ip_address)
);

CREATE INDEX IF NOT EXISTS idx_global_ip_enrichment_expiry
  ON global_intel_ip_enrichment(expires_at);
CREATE INDEX IF NOT EXISTS idx_global_ip_enrichment_country
  ON global_intel_ip_enrichment(country_code, resolved_at DESC);
CREATE INDEX IF NOT EXISTS idx_global_ip_enrichment_location
  ON global_intel_ip_enrichment(latitude, longitude);
CREATE INDEX IF NOT EXISTS idx_global_ip_enrichment_ip
  ON global_intel_ip_enrichment(ip_address);

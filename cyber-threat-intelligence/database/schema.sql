-- ==============================================================================
-- Real-Time Cyber Threat Intelligence & Security Monitoring Platform
-- PostgreSQL Database Schema (8 Core Relational Tables)
-- ==============================================================================

-- 1. Users Table
CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY,
  username VARCHAR(64) NOT NULL UNIQUE,
  email VARCHAR(120) NOT NULL UNIQUE,
  full_name VARCHAR(120) NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  role VARCHAR(50) NOT NULL DEFAULT 'SOC Analyst',
  is_active SMALLINT NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_users_email ON users (email);
CREATE INDEX IF NOT EXISTS idx_users_username ON users (username);

-- 2. Threats Table
CREATE TABLE IF NOT EXISTS threats (
  id SERIAL PRIMARY KEY,
  indicator VARCHAR(512) NOT NULL,
  indicator_type VARCHAR(16) NOT NULL DEFAULT 'IP' CHECK (indicator_type IN ('IP', 'URL', 'Domain', 'Hash')),
  category VARCHAR(100) NOT NULL,
  severity VARCHAR(16) NOT NULL DEFAULT 'Medium' CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
  confidence SMALLINT NOT NULL DEFAULT 50 CHECK (confidence BETWEEN 0 AND 100),
  country_code VARCHAR(8) DEFAULT 'XX',
  country VARCHAR(80) DEFAULT 'Unknown',
  description TEXT NOT NULL,
  source VARCHAR(100) NOT NULL DEFAULT 'Simulated Demo Feed',
  is_simulated SMALLINT NOT NULL DEFAULT 1,
  status VARCHAR(16) NOT NULL DEFAULT 'Active' CHECK (status IN ('Active', 'Blocked', 'Mitigated')),
  created_by INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  detected_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_threats_severity ON threats (severity);
CREATE INDEX IF NOT EXISTS idx_threats_type ON threats (indicator_type);
CREATE INDEX IF NOT EXISTS idx_threats_detected ON threats (detected_at);
CREATE INDEX IF NOT EXISTS idx_threats_indicator ON threats (indicator);

-- 3. IP Analysis Table
CREATE TABLE IF NOT EXISTS ip_analysis (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  ip_address VARCHAR(64) NOT NULL,
  ip_version VARCHAR(16) NOT NULL DEFAULT 'IPv4',
  is_private SMALLINT NOT NULL DEFAULT 0,
  country_code VARCHAR(8) DEFAULT NULL,
  country VARCHAR(80) DEFAULT NULL,
  isp VARCHAR(160) DEFAULT NULL,
  asn VARCHAR(64) DEFAULT NULL,
  classification VARCHAR(64) NOT NULL,
  confidence_score SMALLINT NOT NULL DEFAULT 0,
  confidence_available SMALLINT NOT NULL DEFAULT 0,
  reports_count INTEGER NOT NULL DEFAULT 0,
  malicious_votes INTEGER NOT NULL DEFAULT 0,
  summary TEXT NOT NULL,
  api_source VARCHAR(100) NOT NULL,
  is_simulated SMALLINT NOT NULL DEFAULT 1,
  raw_evidence JSONB NULL,
  analyzed_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_ip_address ON ip_analysis (ip_address);
CREATE INDEX IF NOT EXISTS idx_ip_analyzed_at ON ip_analysis (analyzed_at);

-- 4. URL Analysis Table
CREATE TABLE IF NOT EXISTS url_analysis (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  url VARCHAR(1024) NOT NULL,
  scheme VARCHAR(16) NOT NULL,
  domain VARCHAR(255) NOT NULL,
  tld VARCHAR(64) DEFAULT NULL,
  classification VARCHAR(64) NOT NULL DEFAULT 'Unknown'
    CHECK (classification IN ('Safe (no known threat found)', 'Suspicious', 'Malicious', 'Unknown')),
  risk_score SMALLINT NOT NULL DEFAULT 0,
  phishing_detected SMALLINT NOT NULL DEFAULT 0,
  findings_json JSONB NULL,
  api_source VARCHAR(100) NOT NULL,
  is_simulated SMALLINT NOT NULL DEFAULT 1,
  analyzed_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_url_domain ON url_analysis (domain);
CREATE INDEX IF NOT EXISTS idx_url_analyzed_at ON url_analysis (analyzed_at);

-- 5. Security Alerts Table
CREATE TABLE IF NOT EXISTS security_alerts (
  id SERIAL PRIMARY KEY,
  threat_id INTEGER NULL REFERENCES threats(id) ON DELETE SET NULL,
  user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  title VARCHAR(255) NOT NULL,
  category VARCHAR(64) NOT NULL DEFAULT 'Suspicious IP'
    CHECK (category IN (
      'Suspicious IP',
      'Malicious URL',
      'Phishing Activity',
      'Unusual Network Activity',
      'Potential Security Incident'
    )),
  severity VARCHAR(16) NOT NULL DEFAULT 'Medium' CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
  status VARCHAR(24) NOT NULL DEFAULT 'New' CHECK (status IN ('New', 'Acknowledged', 'Resolved')),
  description TEXT NOT NULL,
  acknowledged_by INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  acknowledged_at TIMESTAMPTZ NULL DEFAULT NULL,
  resolved_at TIMESTAMPTZ NULL DEFAULT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON security_alerts (status);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON security_alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_category ON security_alerts (category);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON security_alerts (created_at);

-- 6. Incidents Table
CREATE TABLE IF NOT EXISTS incidents (
  id SERIAL PRIMARY KEY,
  alert_id INTEGER NULL REFERENCES security_alerts(id) ON DELETE SET NULL,
  created_by INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  assigned_to INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  title VARCHAR(255) NOT NULL,
  severity VARCHAR(16) NOT NULL DEFAULT 'High' CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
  status VARCHAR(24) NOT NULL DEFAULT 'New' CHECK (status IN ('New', 'Investigating', 'Resolved', 'Closed')),
  description TEXT NOT NULL,
  investigation_notes_json JSONB NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents (severity);
CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents (created_at);

-- 7. Threat History Table
CREATE TABLE IF NOT EXISTS threat_history (
  id SERIAL PRIMARY KEY,
  threat_id INTEGER NOT NULL REFERENCES threats(id) ON DELETE CASCADE,
  changed_by INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  event_type VARCHAR(80) NOT NULL,
  previous_severity VARCHAR(32) DEFAULT NULL,
  new_severity VARCHAR(32) DEFAULT NULL,
  previous_status VARCHAR(32) DEFAULT NULL,
  new_status VARCHAR(32) DEFAULT NULL,
  details TEXT NOT NULL,
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_history_threat_id ON threat_history (threat_id);
CREATE INDEX IF NOT EXISTS idx_history_recorded ON threat_history (recorded_at);

-- 8. Audit Logs Table
CREATE TABLE IF NOT EXISTS audit_logs (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  username VARCHAR(64) DEFAULT NULL,
  action VARCHAR(100) NOT NULL,
  resource_type VARCHAR(64) NOT NULL,
  resource_id VARCHAR(64) DEFAULT NULL,
  details TEXT NOT NULL,
  ip_address VARCHAR(64) DEFAULT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs (user_id);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs (action);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs (created_at);

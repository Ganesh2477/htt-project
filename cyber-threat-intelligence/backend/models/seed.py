import json
from datetime import datetime, timedelta, timezone
from models.db import get_db_connection, insert_returning_id
from utils.security import hash_password


def seed_initial_data():
    """Populate realistic SOC demonstration records idempotently when tables are empty."""
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            # 1. Seed default SOC Analyst user if no users exist
            cur.execute('SELECT COUNT(*) AS cnt FROM users')
            if cur.fetchone()['cnt'] == 0:
                cur.execute(
                    """
                    INSERT INTO users (username, email, full_name, password_hash, role)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (
                        'soc_analyst',
                        'analyst@aegispulse.local',
                        'AegisPulse Lead Analyst',
                        hash_password('Analyst@2026!'),
                        'SOC Analyst',
                    ),
                )
            cur.execute('SELECT id FROM users ORDER BY id ASC LIMIT 1')
            user_row = cur.fetchone()
            default_user_id = user_row['id'] if user_row else None

            # 2. Seed initial Threats & Threat History
            cur.execute('SELECT COUNT(*) AS cnt FROM threats')
            if cur.fetchone()['cnt'] == 0:
                now = datetime.now(timezone.utc)
                seed_threats = [
                    (
                        '185.220.101.1',
                        'IP',
                        'Anonymizer / C2 Exit',
                        'Critical',
                        92,
                        'DE',
                        'Germany',
                        'High-frequency outbound TLS beacon pattern matched against simulated Tor/C2 feed.',
                        'Simulated Demo Feed',
                        1,
                        'Active',
                        now - timedelta(hours=3),
                    ),
                    (
                        'http://login-verify-paypal.security-check.xyz/auth?token=992',
                        'URL',
                        'Phishing',
                        'Critical',
                        95,
                        'US',
                        'United States',
                        'Credential harvesting URL impersonating financial portal with suspicious .xyz TLD.',
                        'Simulated Demo Feed',
                        1,
                        'Blocked',
                        now - timedelta(hours=7),
                    ),
                    (
                        '45.155.205.91',
                        'IP',
                        'Brute Force',
                        'High',
                        84,
                        'RU',
                        'Russia',
                        'Repeated SSH dictionary authentication bursts against perimeter bastion.',
                        'Simulated Demo Feed',
                        1,
                        'Blocked',
                        now - timedelta(days=1, hours=2),
                    ),
                    (
                        '198.51.100.77',
                        'IP',
                        'Malware C2',
                        'High',
                        88,
                        'NL',
                        'Netherlands',
                        'TEST-NET demonstration host mimicking command-and-control callback beacon.',
                        'Simulated Demo Feed',
                        1,
                        'Active',
                        now - timedelta(days=1, hours=9),
                    ),
                    (
                        'http://update-office365-auth.tk/session/login',
                        'URL',
                        'Phishing',
                        'High',
                        86,
                        'GB',
                        'United Kingdom',
                        'Lookalike SaaS authentication lure using high-risk free TLD (.tk).',
                        'Simulated Demo Feed',
                        1,
                        'Blocked',
                        now - timedelta(days=2),
                    ),
                    (
                        '103.214.112.19',
                        'IP',
                        'Scanning / Probe',
                        'Medium',
                        68,
                        'IN',
                        'India',
                        'Elevated SYN scan probe density detected across external web ports.',
                        'Simulated Demo Feed',
                        1,
                        'Mitigated',
                        now - timedelta(days=3),
                    ),
                    (
                        '172.93.194.12',
                        'IP',
                        'DDoS Botnet',
                        'Medium',
                        71,
                        'BR',
                        'Brazil',
                        'UDP amplification reflection signature observed in perimeter netflow telemetry.',
                        'Simulated Demo Feed',
                        1,
                        'Blocked',
                        now - timedelta(days=4),
                    ),
                    (
                        'cdn-telemetry-check.online',
                        'Domain',
                        'Unusual DNS',
                        'Low',
                        42,
                        'SG',
                        'Singapore',
                        'Newly registered domain queried by isolated test sandbox host.',
                        'Simulated Demo Feed',
                        1,
                        'Mitigated',
                        now - timedelta(days=5),
                    ),
                    (
                        '91.240.118.172',
                        'IP',
                        'Brute Force',
                        'Critical',
                        91,
                        'UA',
                        'Ukraine',
                        'Automated RDP/SMB spray attempts logged in simulated enterprise perimeter dataset.',
                        'Simulated Demo Feed',
                        1,
                        'Active',
                        now - timedelta(days=6),
                    ),
                    (
                        'http://198.51.100.77/payload/dropper.exe',
                        'URL',
                        'Malware Distribution',
                        'Critical',
                        97,
                        'CN',
                        'China',
                        'Direct IP literal executable payload path flagged in simulated URL telemetry.',
                        'Simulated Demo Feed',
                        1,
                        'Blocked',
                        now - timedelta(days=6, hours=6),
                    ),
                ]

                for row in seed_threats:
                    tid = insert_returning_id(
                        cur,
                        """
                        INSERT INTO threats (
                          indicator, indicator_type, category, severity, confidence,
                          country_code, country, description, source, is_simulated,
                          status, created_by, detected_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (*row[:11], default_user_id, row[11]),
                    )
                    cur.execute(
                        """
                        INSERT INTO threat_history (
                          threat_id, changed_by, event_type, new_severity, new_status, details, recorded_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            tid,
                            default_user_id,
                            'Initial Detection',
                            row[3],
                            row[10],
                            f'Seeded demonstration IOC from {row[8]}.',
                            row[11],
                        ),
                    )

            # 3. Seed IP & URL analysis examples
            cur.execute('SELECT COUNT(*) AS cnt FROM ip_analysis')
            if cur.fetchone()['cnt'] == 0:
                cur.execute(
                    """
                    INSERT INTO ip_analysis (
                      user_id, ip_address, ip_version, is_private, country_code, country,
                      isp, asn, classification, confidence_score, confidence_available,
                      reports_count, malicious_votes, summary, api_source, is_simulated, raw_evidence
                    ) VALUES
                    (%s, '8.8.8.8', 'IPv4', 0, 'US', 'United States', 'Google LLC', 'AS15169',
                     'Clean / No Known Threat', 0, 1, 0, 0,
                     'Public recursive DNS resolver with zero malicious abuse reports.',
                     'Simulated Demo', 1, %s),
                    (%s, '185.220.101.1', 'IPv4', 0, 'DE', 'Germany', 'Tor Exit Relay Demo Network', 'AS205100',
                     'Suspicious', 78, 1, 42, 4,
                     'Demonstration indicator associated with anonymizing exit node activity.',
                     'Simulated Demo', 1, %s)
                    """,
                    (
                        default_user_id,
                        json.dumps({'note': 'Benign baseline example'}),
                        default_user_id,
                        json.dumps({'note': 'Demo suspicious exit node'}),
                    ),
                )

            cur.execute('SELECT COUNT(*) AS cnt FROM url_analysis')
            if cur.fetchone()['cnt'] == 0:
                cur.execute(
                    """
                    INSERT INTO url_analysis (
                      user_id, url, scheme, domain, tld, classification, risk_score,
                      phishing_detected, findings_json, api_source, is_simulated
                    ) VALUES
                    (%s, 'https://www.wikipedia.org/wiki/Cybersecurity', 'https', 'www.wikipedia.org', 'org',
                     'Safe (no known threat found)', 4, 0, %s, 'Simulated Demo + Passive Heuristics', 1),
                    (%s, 'http://login-verify-paypal.security-check.xyz/auth?token=992', 'http',
                     'login-verify-paypal.security-check.xyz', 'xyz', 'Malicious', 88, 1, %s,
                     'Simulated Demo + Passive Heuristics', 1)
                    """,
                    (
                        default_user_id,
                        json.dumps([{'flag': False, 'detail': 'HTTPS scheme with clean established domain.'}]),
                        default_user_id,
                        json.dumps([{'flag': True, 'detail': 'Brand impersonation token + insecure HTTP + .xyz TLD.'}]),
                    ),
                )

            # 4. Seed Security Alerts
            cur.execute('SELECT COUNT(*) AS cnt FROM security_alerts')
            if cur.fetchone()['cnt'] == 0:
                cur.execute('SELECT id FROM threats ORDER BY id ASC LIMIT 3')
                tids = [r['id'] for r in cur.fetchall()]
                t1 = tids[0] if len(tids) > 0 else None
                t2 = tids[1] if len(tids) > 1 else None
                t3 = tids[2] if len(tids) > 2 else None

                cur.execute(
                    """
                    INSERT INTO security_alerts (threat_id, user_id, title, category, severity, status, description)
                    VALUES
                    (%s, %s, 'Suspicious Outbound C2 Beacon to 185.220.101.1', 'Suspicious IP', 'Critical', 'New',
                     'Simulated high-confidence indicator flagged for outbound TLS beacon analysis.'),
                    (%s, %s, 'Credential Phishing Lure Detected (.xyz Domain)', 'Phishing Activity', 'Critical', 'Acknowledged',
                     'Simulated phishing URL targeting financial authentication workflow blocked at proxy.'),
                    (%s, %s, 'SSH Dictionary Brute Force Surge (45.155.205.91)', 'Unusual Network Activity', 'High', 'New',
                     'Elevated failed SSH login attempts correlated with external threat indicator.'),
                    (NULL, %s, 'Anomalous Port Scanning Pattern Classified by ML', 'Potential Security Incident', 'Medium', 'Resolved',
                     'High rerror_rate and diff_srv_rate cluster flagged by Isolation Forest check.')
                    """,
                    (t1, default_user_id, t2, default_user_id, t3, default_user_id, default_user_id),
                )

            # 5. Seed Incidents
            cur.execute('SELECT COUNT(*) AS cnt FROM incidents')
            if cur.fetchone()['cnt'] == 0:
                cur.execute('SELECT id FROM security_alerts ORDER BY id ASC LIMIT 1')
                arow = cur.fetchone()
                first_alert_id = arow['id'] if arow else None

                notes_1 = [
                    {
                        'author': 'soc_analyst',
                        'timestamp': datetime.now(timezone.utc).isoformat(),
                        'note': 'Initial triage started: isolated test endpoint telemetry and preserved DNS logs.',
                    }
                ]
                notes_2 = [
                    {
                        'author': 'soc_analyst',
                        'timestamp': (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),
                        'note': 'Confirmed phishing domain blocked in secure web gateway policy.',
                    }
                ]
                cur.execute(
                    """
                    INSERT INTO incidents (alert_id, created_by, assigned_to, title, severity, status, description, investigation_notes_json)
                    VALUES
                    (%s, %s, %s, 'Simulated C2 Beacon Investigation (185.220.101.1)', 'Critical', 'Investigating',
                     'Investigating anomalous outbound encrypted connections matching simulated threat indicator.', %s),
                    (NULL, %s, %s, 'Phishing Domain Mitigation & User Awareness Check', 'High', 'Resolved',
                     'Blocked lookalike authentication URL and verified zero credential submissions.', %s)
                    """,
                    (
                        first_alert_id,
                        default_user_id,
                        default_user_id,
                        json.dumps(notes_1),
                        default_user_id,
                        default_user_id,
                        json.dumps(notes_2),
                    ),
                )

            conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

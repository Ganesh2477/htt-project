import json
from flask import Blueprint, g, jsonify, request
from models.db import get_db_connection, insert_returning_id
from services.audit_service import log_audit_event
from services.threat_intel_service import analyze_ip_address, analyze_url_passive
from utils.security import get_client_ip, token_required

analyzer_bp = Blueprint('analyzer', __name__, url_prefix='/api')


@analyzer_bp.post('/ip/analyze')
@token_required
def analyze_ip_endpoint():
    data = request.get_json(silent=True) or {}
    raw_ip = data.get('ip_address', '')
    result, err = analyze_ip_address(raw_ip)
    if err:
        return jsonify({'error': err}), 400

    user = g.current_user
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            analysis_id = insert_returning_id(
                cur,
                """
                INSERT INTO ip_analysis (
                  user_id, ip_address, ip_version, is_private, country_code, country,
                  isp, asn, classification, confidence_score, confidence_available,
                  reports_count, malicious_votes, summary, api_source, is_simulated, raw_evidence
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    user['id'],
                    result['ip_address'],
                    result['ip_version'],
                    1 if result['is_private'] else 0,
                    result['country_code'],
                    result['country'],
                    result['isp'],
                    result['asn'],
                    result['classification'],
                    result['confidence_score'],
                    1 if result['confidence_available'] else 0,
                    result['reports_count'],
                    result['malicious_votes'],
                    result['summary'],
                    result['api_source'],
                    1 if result['is_simulated'] else 0,
                    json.dumps(result.get('raw_evidence') or {}),
                ),
            )

            # Generate security alert if confirmed Malicious
            if result['classification'] == 'Malicious':
                cur.execute(
                    """
                    INSERT INTO security_alerts (user_id, title, category, severity, description)
                    VALUES (%s, %s, 'Suspicious IP', 'Critical', %s)
                    """,
                    (
                        user['id'],
                        f"Malicious IP Detected: {result['ip_address']}",
                        result['summary'],
                    ),
                )

            cur.execute('SELECT * FROM ip_analysis WHERE id = %s', (analysis_id,))
            saved = cur.fetchone()
        conn.commit()
    finally:
        conn.close()

    log_audit_event(
        user['id'],
        user['username'],
        'IP_ANALYZE',
        'ip_analysis',
        str(analysis_id),
        f"Analyzed IP {result['ip_address']} -> {result['classification']}",
        get_client_ip(),
    )
    return jsonify({'analysis': saved})


@analyzer_bp.get('/ip/history')
@token_required
def ip_history():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, ip_address, ip_version, is_private, country_code, country,
                       isp, asn, classification, confidence_score, confidence_available,
                       reports_count, malicious_votes, summary, api_source, is_simulated, analyzed_at
                FROM ip_analysis
                ORDER BY analyzed_at DESC
                LIMIT 30
                """
            )
            rows = cur.fetchall()
    finally:
        conn.close()
    return jsonify({'analyses': rows})


@analyzer_bp.post('/url/analyze')
@token_required
def analyze_url_endpoint():
    data = request.get_json(silent=True) or {}
    raw_url = data.get('url', '')
    result, err = analyze_url_passive(raw_url)
    if err:
        return jsonify({'error': err}), 400

    user = g.current_user
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            analysis_id = insert_returning_id(
                cur,
                """
                INSERT INTO url_analysis (
                  user_id, url, scheme, domain, tld, classification, risk_score,
                  phishing_detected, findings_json, api_source, is_simulated
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    user['id'],
                    result['url'],
                    result['scheme'],
                    result['domain'],
                    result['tld'],
                    result['classification'],
                    result['risk_score'],
                    1 if result['phishing_detected'] else 0,
                    json.dumps(result['findings']),
                    result['api_source'],
                    1 if result['is_simulated'] else 0,
                ),
            )

            if result['classification'] == 'Malicious':
                cur.execute(
                    """
                    INSERT INTO security_alerts (user_id, title, category, severity, description)
                    VALUES (%s, %s, %s, 'Critical', %s)
                    """,
                    (
                        user['id'],
                        f"Malicious URL Flagged: {result['domain']}",
                        'Phishing Activity' if result['phishing_detected'] else 'Malicious URL',
                        f"URL {result['url']} scored {result['risk_score']}/100 during passive analysis.",
                    ),
                )

            cur.execute('SELECT * FROM url_analysis WHERE id = %s', (analysis_id,))
            saved = cur.fetchone()
        conn.commit()
    finally:
        conn.close()

    if saved and isinstance(saved.get('findings_json'), str):
        saved['findings'] = json.loads(saved['findings_json'])
    elif saved:
        saved['findings'] = saved.get('findings_json') or result['findings']

    log_audit_event(
        user['id'],
        user['username'],
        'URL_ANALYZE',
        'url_analysis',
        str(analysis_id),
        f"Analyzed URL {result['domain']} -> {result['classification']} ({result['risk_score']}/100)",
        get_client_ip(),
    )
    return jsonify({'analysis': saved})


@analyzer_bp.get('/url/history')
@token_required
def url_history():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, url, scheme, domain, tld, classification, risk_score,
                       phishing_detected, findings_json, api_source, is_simulated, analyzed_at
                FROM url_analysis
                ORDER BY analyzed_at DESC
                LIMIT 30
                """
            )
            rows = cur.fetchall()
    finally:
        conn.close()

    for r in rows:
        fj = r.get('findings_json')
        r['findings'] = json.loads(fj) if isinstance(fj, str) else (fj or [])
    return jsonify({'analyses': rows})

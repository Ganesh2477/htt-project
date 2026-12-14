from flask import Blueprint, jsonify, request
from models.db import check_db_health, get_active_engine_label, get_db_connection
from services.threat_intel_service import get_api_status
from utils.security import token_required

settings_bp = Blueprint('settings', __name__, url_prefix='/api')


@settings_bp.get('/health')
def health():
    db_ok, db_msg = check_db_health()
    return jsonify(
        {
            'status': 'healthy' if db_ok else 'degraded',
            'database': {
                'connected': db_ok,
                'engine': get_active_engine_label(),
                'detail': db_msg,
            },
            'api_status': get_api_status(),
        }
    ), (200 if db_ok else 503)


@settings_bp.get('/settings')
@token_required
def get_settings():
    return jsonify(
        {
            'api_status': get_api_status(),
            'database_engine': get_active_engine_label(),
        }
    )


@settings_bp.get('/settings/audit-logs')
@token_required
def get_audit_logs():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, user_id, username, action, resource_type, resource_id, details, ip_address, created_at
                FROM audit_logs
                ORDER BY created_at DESC
                LIMIT 50
                """
            )
            logs = cur.fetchall()
    finally:
        conn.close()
    return jsonify({'logs': logs})


@settings_bp.get('/search')
@token_required
def global_search():
    q = (request.args.get('q') or '').strip()
    if len(q) < 2:
        return jsonify({'results': {}})

    like = f'%{q}%'
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, indicator, indicator_type, category, severity, detected_at
                FROM threats
                WHERE LOWER(indicator) LIKE LOWER(%s)
                   OR LOWER(category) LIKE LOWER(%s)
                   OR LOWER(description) LIKE LOWER(%s)
                ORDER BY detected_at DESC
                LIMIT 6
                """,
                (like, like, like),
            )
            threats = cur.fetchall()

            cur.execute(
                """
                SELECT id, ip_address, country, classification, analyzed_at
                FROM ip_analysis
                WHERE LOWER(ip_address) LIKE LOWER(%s)
                   OR LOWER(COALESCE(country, '')) LIKE LOWER(%s)
                   OR LOWER(COALESCE(isp, '')) LIKE LOWER(%s)
                ORDER BY analyzed_at DESC
                LIMIT 5
                """,
                (like, like, like),
            )
            ip_analyses = cur.fetchall()

            cur.execute(
                """
                SELECT id, url, domain, classification, analyzed_at
                FROM url_analysis
                WHERE LOWER(url) LIKE LOWER(%s) OR LOWER(domain) LIKE LOWER(%s)
                ORDER BY analyzed_at DESC
                LIMIT 5
                """,
                (like, like),
            )
            url_analyses = cur.fetchall()

            cur.execute(
                """
                SELECT id, title, category, severity, status, created_at
                FROM security_alerts
                WHERE LOWER(title) LIKE LOWER(%s)
                   OR LOWER(description) LIKE LOWER(%s)
                   OR LOWER(category) LIKE LOWER(%s)
                ORDER BY created_at DESC
                LIMIT 5
                """,
                (like, like, like),
            )
            alerts = cur.fetchall()

            cur.execute(
                """
                SELECT id, title, severity, status, created_at
                FROM incidents
                WHERE LOWER(title) LIKE LOWER(%s) OR LOWER(description) LIKE LOWER(%s)
                ORDER BY created_at DESC
                LIMIT 5
                """,
                (like, like),
            )
            incidents = cur.fetchall()
    finally:
        conn.close()

    return jsonify(
        {
            'results': {
                'threats': threats,
                'ip_analyses': ip_analyses,
                'url_analyses': url_analyses,
                'alerts': alerts,
                'incidents': incidents,
            }
        }
    )

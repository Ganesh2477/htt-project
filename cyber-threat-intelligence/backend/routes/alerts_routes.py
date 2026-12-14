from datetime import datetime, timezone
from flask import Blueprint, g, jsonify, request
from models.db import get_db_connection, insert_returning_id
from services.audit_service import log_audit_event
from utils.security import get_client_ip, token_required
from utils.validators import (
    ALLOWED_ALERT_CATEGORIES,
    ALLOWED_ALERT_STATUSES,
    ALLOWED_SEVERITIES,
    sanitize_text,
)

alerts_bp = Blueprint('alerts', __name__, url_prefix='/api/alerts')


@alerts_bp.get('')
@token_required
def list_alerts():
    status = request.args.get('status')
    category = request.args.get('category')
    severity = request.args.get('severity')
    q = (request.args.get('q') or '').strip()
    limit = min(200, max(1, int(request.args.get('limit', 100))))

    clauses = ['1=1']
    params = []

    if status in ALLOWED_ALERT_STATUSES:
        clauses.append('status = %s')
        params.append(status)
    if category in ALLOWED_ALERT_CATEGORIES:
        clauses.append('category = %s')
        params.append(category)
    if severity in ALLOWED_SEVERITIES:
        clauses.append('severity = %s')
        params.append(severity)
    if q:
        like = f'%{q}%'
        clauses.append('(LOWER(title) LIKE LOWER(%s) OR LOWER(description) LIKE LOWER(%s) OR LOWER(category) LIKE LOWER(%s))')
        params.extend([like, like, like])

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT id, threat_id, user_id, title, category, severity, status,
                       description, acknowledged_at, resolved_at, created_at, updated_at
                FROM security_alerts
                WHERE {' AND '.join(clauses)}
                ORDER BY created_at DESC
                LIMIT %s
                """,
                (*params, limit),
            )
            alerts = cur.fetchall()

            cur.execute(
                """
                SELECT
                  COUNT(*) AS total,
                  SUM(CASE WHEN status = 'New' THEN 1 ELSE 0 END) AS new_count,
                  SUM(CASE WHEN status = 'Acknowledged' THEN 1 ELSE 0 END) AS acknowledged_count,
                  SUM(CASE WHEN status = 'Resolved' THEN 1 ELSE 0 END) AS resolved_count
                FROM security_alerts
                """
            )
            counts = cur.fetchone() or {}
    finally:
        conn.close()

    return jsonify(
        {
            'alerts': alerts,
            'counts': {
                'total': int(counts.get('total') or 0),
                'new_count': int(counts.get('new_count') or 0),
                'acknowledged_count': int(counts.get('acknowledged_count') or 0),
                'resolved_count': int(counts.get('resolved_count') or 0),
            },
        }
    )


@alerts_bp.post('')
@token_required
def create_alert():
    data = request.get_json(silent=True) or {}
    title = sanitize_text(data.get('title'), 255)
    category = data.get('category', 'Suspicious IP')
    severity = data.get('severity', 'Medium')
    description = sanitize_text(data.get('description'), 2000)
    threat_id = data.get('threat_id')

    if not title or not description:
        return jsonify({'error': 'Alert title and description are required.'}), 400
    if category not in ALLOWED_ALERT_CATEGORIES:
        return jsonify({'error': 'Invalid alert category.'}), 400
    if severity not in ALLOWED_SEVERITIES:
        return jsonify({'error': 'Invalid severity level.'}), 400

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            alert_id = insert_returning_id(
                cur,
                """
                INSERT INTO security_alerts (threat_id, user_id, title, category, severity, status, description)
                VALUES (%s, %s, %s, %s, %s, 'New', %s)
                """,
                (threat_id, g.current_user['id'], title, category, severity, description),
            )
        conn.commit()
    finally:
        conn.close()

    log_audit_event(
        g.current_user['id'],
        g.current_user['username'],
        'ALERT_CREATE',
        'security_alerts',
        str(alert_id),
        f'Created {severity} alert [{category}]: {title}',
        get_client_ip(),
    )
    return jsonify({'id': alert_id, 'message': 'Security alert created.'}), 201


@alerts_bp.patch('/<int:alert_id>')
@token_required
def update_alert(alert_id: int):
    data = request.get_json(silent=True) or {}
    next_status = data.get('status')
    if next_status not in ALLOWED_ALERT_STATUSES:
        return jsonify({'error': 'Invalid alert status.'}), 400

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute('SELECT id FROM security_alerts WHERE id = %s', (alert_id,))
            if not cur.fetchone():
                return jsonify({'error': 'Security alert not found.'}), 404

            now_ts = datetime.now(timezone.utc)
            if next_status == 'Acknowledged':
                cur.execute(
                    """
                    UPDATE security_alerts
                    SET status = 'Acknowledged', acknowledged_by = %s, acknowledged_at = %s, updated_at = %s
                    WHERE id = %s
                    """,
                    (g.current_user['id'], now_ts, now_ts, alert_id),
                )
            elif next_status == 'Resolved':
                cur.execute(
                    """
                    UPDATE security_alerts
                    SET status = 'Resolved',
                        acknowledged_by = COALESCE(acknowledged_by, %s),
                        acknowledged_at = COALESCE(acknowledged_at, %s),
                        resolved_at = %s,
                        updated_at = %s
                    WHERE id = %s
                    """,
                    (g.current_user['id'], now_ts, now_ts, now_ts, alert_id),
                )
            else:
                cur.execute(
                    "UPDATE security_alerts SET status = 'New', updated_at = %s WHERE id = %s",
                    (now_ts, alert_id),
                )
        conn.commit()
    finally:
        conn.close()

    log_audit_event(
        g.current_user['id'],
        g.current_user['username'],
        'ALERT_UPDATE',
        'security_alerts',
        str(alert_id),
        f'Marked alert #{alert_id} as {next_status}.',
        get_client_ip(),
    )
    return jsonify({'message': f'Alert marked as {next_status}.'})

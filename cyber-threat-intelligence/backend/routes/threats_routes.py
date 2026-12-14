from flask import Blueprint, g, jsonify, request
from models.db import get_db_connection, insert_returning_id
from services.audit_service import log_audit_event
from services.threat_intel_service import sync_threat_feed_records
from utils.security import get_client_ip, token_required
from utils.validators import (
    ALLOWED_IOC_TYPES,
    ALLOWED_SEVERITIES,
    ALLOWED_THREAT_STATUSES,
    sanitize_text,
)

threats_bp = Blueprint('threats', __name__, url_prefix='/api/threats')

SORT_WHITELIST = {
    'detected_at': 'detected_at',
    'severity': "CASE severity WHEN 'Low' THEN 1 WHEN 'Medium' THEN 2 WHEN 'High' THEN 3 WHEN 'Critical' THEN 4 ELSE 0 END",
    'confidence': 'confidence',
    'indicator': 'indicator',
}


@threats_bp.get('')
@token_required
def list_threats():
    severity = request.args.get('severity')
    indicator_type = request.args.get('indicator_type')
    q = (request.args.get('q') or '').strip()
    sort_by = request.args.get('sort_by', 'detected_at')
    order = 'ASC' if request.args.get('order', 'desc').lower() == 'asc' else 'DESC'

    clauses = ['1=1']
    params = []

    if severity in ALLOWED_SEVERITIES:
        clauses.append('severity = %s')
        params.append(severity)

    if indicator_type in ALLOWED_IOC_TYPES:
        clauses.append('indicator_type = %s')
        params.append(indicator_type)

    if q:
        like = f'%{q}%'
        clauses.append('(LOWER(indicator) LIKE LOWER(%s) OR LOWER(category) LIKE LOWER(%s) OR LOWER(description) LIKE LOWER(%s))')
        params.extend([like, like, like])

    order_col = SORT_WHITELIST.get(sort_by, 'detected_at')
    sql = f"""
        SELECT id, indicator, indicator_type, category, severity, confidence,
               country_code, country, description, source, is_simulated, status, detected_at
        FROM threats
        WHERE {' AND '.join(clauses)}
        ORDER BY {order_col} {order}
        LIMIT 200
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, tuple(params))
            rows = cur.fetchall()
    finally:
        conn.close()
    return jsonify({'threats': rows})


@threats_bp.post('')
@token_required
def create_threat():
    data = request.get_json(silent=True) or {}
    indicator = sanitize_text(data.get('indicator'), 512)
    indicator_type = data.get('indicator_type', 'IP')
    category = sanitize_text(data.get('category') or 'Suspicious IP', 100)
    severity = data.get('severity', 'Medium')
    description = sanitize_text(data.get('description'), 2000)
    country_code = sanitize_text(data.get('country_code') or 'XX', 8).upper()
    country = sanitize_text(data.get('country') or 'Unknown', 80)

    try:
        confidence = max(0, min(100, int(data.get('confidence', 70))))
    except (TypeError, ValueError):
        return jsonify({'error': 'Confidence must be an integer between 0 and 100.'}), 400

    if not indicator or not description:
        return jsonify({'error': 'Indicator and description are required.'}), 400
    if indicator_type not in ALLOWED_IOC_TYPES:
        return jsonify({'error': 'Invalid indicator type.'}), 400
    if severity not in ALLOWED_SEVERITIES:
        return jsonify({'error': 'Invalid severity.'}), 400

    user = g.current_user
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            tid = insert_returning_id(
                cur,
                """
                INSERT INTO threats (
                  indicator, indicator_type, category, severity, confidence,
                  country_code, country, description, source, is_simulated, status, created_by
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 0, 'Active', %s)
                """,
                (
                    indicator,
                    indicator_type,
                    category,
                    severity,
                    confidence,
                    country_code,
                    country,
                    description,
                    f'Analyst ({user["username"]})',
                    user['id'],
                ),
            )
            cur.execute(
                """
                INSERT INTO threat_history (
                  threat_id, changed_by, event_type, new_severity, new_status, details
                ) VALUES (%s, %s, 'Manual Submission', %s, 'Active', %s)
                """,
                (tid, user['id'], severity, f'Submitted by {user["username"]}: {description[:300]}'),
            )

            if severity in {'Critical', 'High'}:
                alert_cat = (
                    'Malicious URL'
                    if indicator_type == 'URL'
                    else 'Phishing Activity'
                    if 'phish' in category.lower()
                    else 'Suspicious IP'
                )
                cur.execute(
                    """
                    INSERT INTO security_alerts (threat_id, user_id, title, category, severity, description)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        tid,
                        user['id'],
                        f'{severity} Threat Added: {indicator[:100]}',
                        alert_cat,
                        severity,
                        description,
                    ),
                )
        conn.commit()
    finally:
        conn.close()

    log_audit_event(
        user['id'],
        user['username'],
        'THREAT_CREATE',
        'threats',
        str(tid),
        f'Added {severity} {indicator_type} threat: {indicator}',
        get_client_ip(),
    )
    return jsonify({'id': tid, 'message': 'Threat IOC logged successfully.'}), 201


@threats_bp.patch('/<int:threat_id>')
@token_required
def update_threat(threat_id: int):
    data = request.get_json(silent=True) or {}
    new_status = data.get('status')
    new_severity = data.get('severity')

    if new_status and new_status not in ALLOWED_THREAT_STATUSES:
        return jsonify({'error': 'Invalid status value.'}), 400
    if new_severity and new_severity not in ALLOWED_SEVERITIES:
        return jsonify({'error': 'Invalid severity value.'}), 400

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute('SELECT * FROM threats WHERE id = %s', (threat_id,))
            existing = cur.fetchone()
            if not existing:
                return jsonify({'error': 'Threat record not found.'}), 404

            final_status = new_status or existing['status']
            final_sev = new_severity or existing['severity']
            cur.execute(
                'UPDATE threats SET status = %s, severity = %s WHERE id = %s',
                (final_status, final_sev, threat_id),
            )
            cur.execute(
                """
                INSERT INTO threat_history (
                  threat_id, changed_by, event_type, previous_severity, new_severity,
                  previous_status, new_status, details
                ) VALUES (%s, %s, 'Status/Severity Update', %s, %s, %s, %s, %s)
                """,
                (
                    threat_id,
                    g.current_user['id'],
                    existing['severity'],
                    final_sev,
                    existing['status'],
                    final_status,
                    f"Updated by {g.current_user['username']}.",
                ),
            )
        conn.commit()
    finally:
        conn.close()

    log_audit_event(
        g.current_user['id'],
        g.current_user['username'],
        'THREAT_UPDATE',
        'threats',
        str(threat_id),
        f'Updated threat #{threat_id} to status={final_status}, severity={final_sev}.',
        get_client_ip(),
    )
    return jsonify({'message': 'Threat updated successfully.'})


@threats_bp.get('/<int:threat_id>/history')
@token_required
def get_threat_history(threat_id: int):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT th.id, th.event_type, th.previous_severity, th.new_severity,
                       th.previous_status, th.new_status, th.details, th.recorded_at,
                       u.username AS changed_by_username
                FROM threat_history th
                LEFT JOIN users u ON u.id = th.changed_by
                WHERE th.threat_id = %s
                ORDER BY th.recorded_at DESC
                """,
                (threat_id,),
            )
            rows = cur.fetchall()
    finally:
        conn.close()
    return jsonify({'history': rows})


@threats_bp.post('/sync')
@token_required
def sync_feed():
    inserted, msg = sync_threat_feed_records(user_id=g.current_user['id'])
    log_audit_event(
        g.current_user['id'],
        g.current_user['username'],
        'THREAT_FEED_SYNC',
        'threats',
        str(len(inserted)),
        msg,
        get_client_ip(),
    )
    return jsonify({'inserted_count': len(inserted), 'message': msg})

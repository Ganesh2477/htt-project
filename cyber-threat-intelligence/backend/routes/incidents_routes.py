import json
from datetime import datetime, timezone
from flask import Blueprint, g, jsonify, request
from models.db import get_db_connection, insert_returning_id
from services.audit_service import log_audit_event
from utils.security import get_client_ip, token_required
from utils.validators import ALLOWED_INCIDENT_STATUSES, ALLOWED_SEVERITIES, sanitize_text

incidents_bp = Blueprint('incidents', __name__, url_prefix='/api/incidents')


def _hydrate_incident(row: dict) -> dict:
    notes = row.get('investigation_notes_json')
    if isinstance(notes, str):
        try:
            row['investigation_notes'] = json.loads(notes)
        except Exception:
            row['investigation_notes'] = []
    else:
        row['investigation_notes'] = notes or []
    return row


@incidents_bp.get('')
@token_required
def list_incidents():
    status = request.args.get('status')
    severity = request.args.get('severity')

    clauses = ['1=1']
    params = []
    if status in ALLOWED_INCIDENT_STATUSES:
        clauses.append('status = %s')
        params.append(status)
    if severity in ALLOWED_SEVERITIES:
        clauses.append('severity = %s')
        params.append(severity)

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT id, alert_id, created_by, assigned_to, title, severity, status,
                       description, investigation_notes_json, created_at, updated_at
                FROM incidents
                WHERE {' AND '.join(clauses)}
                ORDER BY updated_at DESC
                LIMIT 100
                """,
                tuple(params),
            )
            rows = [_hydrate_incident(r) for r in cur.fetchall()]
    finally:
        conn.close()
    return jsonify({'incidents': rows})


@incidents_bp.post('')
@token_required
def create_incident():
    data = request.get_json(silent=True) or {}
    title = sanitize_text(data.get('title'), 255)
    severity = data.get('severity', 'High')
    status = data.get('status', 'New')
    description = sanitize_text(data.get('description'), 3000)
    alert_id = data.get('alert_id')
    initial_note = sanitize_text(data.get('initial_note'), 1000)

    if not title or not description:
        return jsonify({'error': 'Incident title and description are required.'}), 400
    if severity not in ALLOWED_SEVERITIES:
        return jsonify({'error': 'Invalid incident severity.'}), 400
    if status not in ALLOWED_INCIDENT_STATUSES:
        return jsonify({'error': 'Invalid incident status.'}), 400

    notes = []
    if initial_note:
        notes.append(
            {
                'author': g.current_user['username'],
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'note': initial_note,
            }
        )

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            inc_id = insert_returning_id(
                cur,
                """
                INSERT INTO incidents (
                  alert_id, created_by, assigned_to, title, severity, status, description, investigation_notes_json
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    alert_id,
                    g.current_user['id'],
                    g.current_user['id'],
                    title,
                    severity,
                    status,
                    description,
                    json.dumps(notes),
                ),
            )
            cur.execute('SELECT * FROM incidents WHERE id = %s', (inc_id,))
            created = _hydrate_incident(cur.fetchone())
        conn.commit()
    finally:
        conn.close()

    log_audit_event(
        g.current_user['id'],
        g.current_user['username'],
        'INCIDENT_CREATE',
        'incidents',
        str(inc_id),
        f'Created incident [{severity}]: {title}',
        get_client_ip(),
    )
    return jsonify({'incident': created}), 201


@incidents_bp.patch('/<int:incident_id>')
@token_required
def update_incident(incident_id: int):
    data = request.get_json(silent=True) or {}
    next_status = data.get('status')
    next_severity = data.get('severity')
    new_note = sanitize_text(data.get('investigation_note'), 1500)

    if next_status and next_status not in ALLOWED_INCIDENT_STATUSES:
        return jsonify({'error': 'Invalid incident status.'}), 400
    if next_severity and next_severity not in ALLOWED_SEVERITIES:
        return jsonify({'error': 'Invalid incident severity.'}), 400

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute('SELECT * FROM incidents WHERE id = %s', (incident_id,))
            row = cur.fetchone()
            if not row:
                return jsonify({'error': 'Incident not found.'}), 404

            hydrated = _hydrate_incident(row)
            notes = list(hydrated['investigation_notes'])

            final_status = next_status or row['status']
            final_severity = next_severity or row['severity']

            if next_status and next_status != row['status']:
                notes.append(
                    {
                        'author': g.current_user['username'],
                        'timestamp': datetime.now(timezone.utc).isoformat(),
                        'note': f"Status transitioned from {row['status']} to {next_status}.",
                    }
                )

            if new_note:
                notes.append(
                    {
                        'author': g.current_user['username'],
                        'timestamp': datetime.now(timezone.utc).isoformat(),
                        'note': new_note,
                    }
                )

            cur.execute(
                """
                UPDATE incidents
                SET status = %s, severity = %s, investigation_notes_json = %s, updated_at = %s
                WHERE id = %s
                """,
                (final_status, final_severity, json.dumps(notes), datetime.now(timezone.utc), incident_id),
            )
            cur.execute('SELECT * FROM incidents WHERE id = %s', (incident_id,))
            updated = _hydrate_incident(cur.fetchone())
        conn.commit()
    finally:
        conn.close()

    log_audit_event(
        g.current_user['id'],
        g.current_user['username'],
        'INCIDENT_UPDATE',
        'incidents',
        str(incident_id),
        f'Updated incident #{incident_id} (status={final_status}).',
        get_client_ip(),
    )
    return jsonify({'incident': updated})

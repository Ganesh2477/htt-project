from models.db import get_db_connection


def log_audit_event(
    user_id,
    username: str,
    action: str,
    resource_type: str,
    resource_id: str = '',
    details: str = '',
    ip_address: str = '127.0.0.1',
):
    """Persist security audit record to audit_logs safely without breaking main request flow."""
    try:
        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO audit_logs (
                      user_id, username, action, resource_type, resource_id, details, ip_address
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        user_id,
                        (username or 'anonymous')[:64],
                        action[:100],
                        resource_type[:64],
                        str(resource_id or '')[:64],
                        details[:2000],
                        (ip_address or '127.0.0.1')[:64],
                    ),
                )
            conn.commit()
        finally:
            conn.close()
    except Exception:
        # Audit logging failure should not crash an operational endpoint
        pass

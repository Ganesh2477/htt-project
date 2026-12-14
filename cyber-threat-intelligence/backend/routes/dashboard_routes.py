from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from flask import Blueprint, jsonify, request
from models.db import get_active_engine_label, get_db_connection
from services.threat_intel_service import get_api_status
from utils.security import token_required
from utils.validators import ALLOWED_SEVERITIES

dashboard_bp = Blueprint('dashboard', __name__, url_prefix='/api/dashboard')


def _parse_ts(val) -> datetime:
    if isinstance(val, datetime):
        return val
    s = str(val).replace('Z', '+00:00')
    try:
        return datetime.fromisoformat(s)
    except ValueError:
        return datetime.now(timezone.utc)


@dashboard_bp.get('')
@token_required
def get_dashboard():
    severity = request.args.get('severity', 'All')
    range_param = request.args.get('range', '7d')
    source_mode = request.args.get('source_mode', 'All')

    where_clauses = ['1=1']
    params = []

    if severity in ALLOWED_SEVERITIES:
        where_clauses.append('severity = %s')
        params.append(severity)

    if source_mode == 'live':
        where_clauses.append('is_simulated = 0')
    elif source_mode == 'simulated':
        where_clauses.append('is_simulated = 1')

    days_map = {'24h': 1, '7d': 7, '30d': 30}
    if range_param in days_map:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days_map[range_param])
        where_clauses.append('detected_at >= %s')
        params.append(cutoff)

    where_sql = ' AND '.join(where_clauses)

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT
                  COUNT(*) AS total_threats,
                  SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END) AS critical_threats,
                  SUM(CASE WHEN indicator_type = 'IP' THEN 1 ELSE 0 END) AS suspicious_ips,
                  SUM(CASE WHEN indicator_type = 'URL' THEN 1 ELSE 0 END) AS malicious_urls,
                  SUM(CASE WHEN status IN ('Blocked', 'Mitigated') THEN 1 ELSE 0 END) AS threats_blocked,
                  SUM(CASE WHEN is_simulated = 0 THEN 1 ELSE 0 END) AS live_count
                FROM threats
                WHERE {where_sql}
                """,
                tuple(params),
            )
            t_stats = cur.fetchone() or {}

            cur.execute(
                """
                SELECT
                  COUNT(*) AS security_alerts,
                  SUM(CASE WHEN status = 'New' THEN 1 ELSE 0 END) AS open_alerts
                FROM security_alerts
                """
            )
            a_stats = cur.fetchone() or {}

            # Timeline rows aggregated portably in Python
            cur.execute(
                f"""
                SELECT detected_at, severity
                FROM threats
                WHERE {where_sql}
                ORDER BY detected_at ASC
                """,
                tuple(params),
            )
            buckets = OrderedDict()
            fmt = '%H:00' if range_param == '24h' else '%b %d'
            for r in cur.fetchall():
                label = _parse_ts(r['detected_at']).strftime(fmt)
                if label not in buckets:
                    buckets[label] = {'label': label, 'total': 0, 'critical': 0}
                buckets[label]['total'] += 1
                if r['severity'] in ('Critical', 'High'):
                    buckets[label]['critical'] += 1
            timeline = list(buckets.values())[-30:]

            # Severity distribution
            cur.execute(
                f"""
                SELECT severity, COUNT(*) AS count
                FROM threats
                WHERE {where_sql}
                GROUP BY severity
                """,
                tuple(params),
            )
            sev_map = {r['severity']: int(r['count']) for r in cur.fetchall()}
            severity_distribution = [
                {'severity': s, 'count': sev_map.get(s, 0)}
                for s in ['Critical', 'High', 'Medium', 'Low']
            ]

            # Category distribution
            cur.execute(
                f"""
                SELECT category, COUNT(*) AS count
                FROM threats
                WHERE {where_sql}
                GROUP BY category
                ORDER BY count DESC
                LIMIT 8
                """,
                tuple(params),
            )
            category_distribution = [
                {'category': r['category'], 'count': int(r['count'])}
                for r in cur.fetchall()
            ]

            # Geographic distribution
            cur.execute(
                f"""
                SELECT country_code, country, COUNT(*) AS count
                FROM threats
                WHERE {where_sql} AND country_code IS NOT NULL AND country_code <> ''
                GROUP BY country_code, country
                ORDER BY count DESC
                LIMIT 10
                """,
                tuple(params),
            )
            geo_distribution = [
                {
                    'country_code': r['country_code'],
                    'country': r['country'] or r['country_code'],
                    'count': int(r['count']),
                }
                for r in cur.fetchall()
            ]

            # Recent security events & live threat intel feed
            cur.execute(
                f"""
                SELECT id, indicator, indicator_type, category, severity, confidence,
                       country_code, description, source, is_simulated, status, detected_at
                FROM threats
                WHERE {where_sql}
                ORDER BY detected_at DESC
                LIMIT 12
                """,
                tuple(params),
            )
            recent_events = cur.fetchall()
    finally:
        conn.close()

    api_status = get_api_status()
    live_count = int(t_stats.get('live_count') or 0)
    data_mode = 'live' if (api_status['mode'].startswith('Live') and live_count > 0) else 'simulated'

    return jsonify(
        {
            'stats': {
                'total_threats': int(t_stats.get('total_threats') or 0),
                'critical_threats': int(t_stats.get('critical_threats') or 0),
                'suspicious_ips': int(t_stats.get('suspicious_ips') or 0),
                'malicious_urls': int(t_stats.get('malicious_urls') or 0),
                'security_alerts': int(a_stats.get('security_alerts') or 0),
                'open_alerts': int(a_stats.get('open_alerts') or 0),
                'threats_blocked': int(t_stats.get('threats_blocked') or 0),
            },
            'timeline': timeline,
            'severity_distribution': severity_distribution,
            'category_distribution': category_distribution,
            'geo_distribution': geo_distribution,
            'recent_events': recent_events[:8],
            'live_feed': recent_events,
            'data_mode': data_mode,
            'database_engine': get_active_engine_label(),
            'api_status': api_status,
            'generated_at': datetime.now(timezone.utc).isoformat(),
        }
    )

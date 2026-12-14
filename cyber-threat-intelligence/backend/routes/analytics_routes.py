from collections import OrderedDict
from datetime import datetime, timezone
from flask import Blueprint, jsonify, request
from models.db import get_db_connection
from utils.security import token_required

analytics_bp = Blueprint('analytics', __name__, url_prefix='/api/analytics')


def _parse_ts(val) -> datetime:
    if isinstance(val, datetime):
        return val
    s = str(val).replace('Z', '+00:00')
    try:
        return datetime.fromisoformat(s)
    except ValueError:
        return datetime.now(timezone.utc)


@analytics_bp.get('')
@token_required
def get_analytics():
    granularity = request.args.get('granularity', 'daily')
    start_date = (request.args.get('start_date') or '').strip()
    end_date = (request.args.get('end_date') or '').strip()

    clauses = ['1=1']
    params = []
    if start_date:
        clauses.append('detected_at >= %s')
        params.append(f'{start_date} 00:00:00')
    if end_date:
        clauses.append('detected_at <= %s')
        params.append(f'{end_date} 23:59:59')

    where_sql = ' AND '.join(clauses)

    if granularity == 'monthly':
        fmt = '%Y-%m'
    elif granularity == 'weekly':
        fmt = '%G-W%V'
    else:
        fmt = '%Y-%m-%d'

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT detected_at, status
                FROM threats
                WHERE {where_sql}
                ORDER BY detected_at ASC
                """,
                tuple(params),
            )
            buckets = OrderedDict()
            for r in cur.fetchall():
                period = _parse_ts(r['detected_at']).strftime(fmt)
                if period not in buckets:
                    buckets[period] = {'period': period, 'threats': 0, 'blocked': 0}
                buckets[period]['threats'] += 1
                if r['status'] in ('Blocked', 'Mitigated'):
                    buckets[period]['blocked'] += 1
            trends = list(buckets.values())[-60:]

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

            cur.execute(
                f"""
                SELECT category, COUNT(*) AS count
                FROM threats
                WHERE {where_sql}
                GROUP BY category
                ORDER BY count DESC
                LIMIT 10
                """,
                tuple(params),
            )
            category_distribution = [
                {'category': r['category'], 'count': int(r['count'])}
                for r in cur.fetchall()
            ]

            cur.execute(
                f"""
                SELECT indicator, indicator_type, category, severity,
                       MAX(confidence) AS confidence, COUNT(*) AS occurrences
                FROM threats
                WHERE {where_sql}
                GROUP BY indicator, indicator_type, category, severity
                ORDER BY occurrences DESC, confidence DESC
                LIMIT 10
                """,
                tuple(params),
            )
            top_indicators = cur.fetchall()
    finally:
        conn.close()

    return jsonify(
        {
            'granularity': granularity,
            'trends': trends,
            'severity_distribution': severity_distribution,
            'category_distribution': category_distribution,
            'top_indicators': top_indicators,
        }
    )

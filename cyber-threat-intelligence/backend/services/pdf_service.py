from datetime import datetime, timedelta, timezone
from pathlib import Path
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from config import Config
from models.db import get_db_connection


def generate_soc_pdf_report(title: str, days: int, generated_by: str) -> tuple[str, Path]:
    """Generate a professionally formatted SOC Intelligence PDF report in reports/."""
    Config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    ts_slug = datetime.now().strftime('%Y%m%d_%H%M%S')
    filename = f'SOC_Threat_Report_{ts_slug}.pdf'
    output_path = Config.REPORTS_DIR / filename

    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                  COUNT(*) AS total_threats,
                  SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END) AS critical_threats,
                  SUM(CASE WHEN indicator_type = 'IP' THEN 1 ELSE 0 END) AS ip_count,
                  SUM(CASE WHEN indicator_type = 'URL' THEN 1 ELSE 0 END) AS url_count,
                  SUM(CASE WHEN status IN ('Blocked', 'Mitigated') THEN 1 ELSE 0 END) AS blocked_count
                FROM threats
                WHERE detected_at >= %s
                """,
                (cutoff,),
            )
            stats = cur.fetchone() or {}

            cur.execute(
                """
                SELECT indicator, indicator_type, category, severity, confidence, source, detected_at
                FROM threats
                WHERE detected_at >= %s
                ORDER BY detected_at DESC
                LIMIT 12
                """,
                (cutoff,),
            )
            threats = cur.fetchall()

            cur.execute(
                """
                SELECT ip_address, country, classification, confidence_score, confidence_available, api_source, analyzed_at
                FROM ip_analysis
                ORDER BY analyzed_at DESC
                LIMIT 8
                """
            )
            ip_rows = cur.fetchall()

            cur.execute(
                """
                SELECT domain, classification, risk_score, api_source, analyzed_at
                FROM url_analysis
                ORDER BY analyzed_at DESC
                LIMIT 8
                """
            )
            url_rows = cur.fetchall()

            cur.execute(
                """
                SELECT title, category, severity, status, created_at
                FROM security_alerts
                ORDER BY created_at DESC
                LIMIT 10
                """
            )
            alerts = cur.fetchall()

            cur.execute(
                """
                SELECT id, title, severity, status, created_at
                FROM incidents
                ORDER BY created_at DESC
                LIMIT 8
                """
            )
            incidents = cur.fetchall()
    finally:
        conn.close()

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=40,
        bottomMargin=36,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        'SocTitle',
        parent=styles['Heading1'],
        fontSize=18,
        textColor=colors.HexColor('#0f172a'),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        'SocH2',
        parent=styles['Heading2'],
        fontSize=12,
        textColor=colors.HexColor('#0369a1'),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        'SocBody',
        parent=styles['Normal'],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor('#334155'),
    )

    def build_table(rows_data, col_widths=None):
        tbl = Table(rows_data, colWidths=col_widths, repeatRows=1)
        tbl.setStyle(
            TableStyle(
                [
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0f172a')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor('#38bdf8')),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, 0), 8),
                    ('FONTSIZE', (0, 1), (-1, -1), 7.5),
                    ('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#cbd5e1')),
                    ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')]),
                    ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                    ('TOPPADDING', (0, 0), (-1, -1), 4),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
                ]
            )
        )
        return tbl

    elements = [
        Paragraph(title, title_style),
        Paragraph(
            f'<b>Platform:</b> Real-Time Cyber Threat Intelligence &amp; Security Monitoring Platform (AegisPulse SOC)<br/>'
            f'<b>Generated By:</b> {generated_by} &nbsp;|&nbsp; '
            f'<b>Coverage Window:</b> Last {days} Days &nbsp;|&nbsp; '
            f'<b>Generated At:</b> {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}',
            body_style,
        ),
        Spacer(1, 10),
        Paragraph('1. Executive Threat Telemetry Summary', h2_style),
        build_table(
            [
                ['Metric', 'Value', 'Notes'],
                ['Total Threats Detected', str(stats.get('total_threats') or 0), f'Within last {days} days'],
                ['Critical Severity Threats', str(stats.get('critical_threats') or 0), 'High-priority triage'],
                ['Monitored IP Indicators', str(stats.get('ip_count') or 0), 'Suspicious/malicious IPs'],
                ['Monitored URL Indicators', str(stats.get('url_count') or 0), 'Phishing/malware URLs'],
                ['Threats Blocked / Mitigated', str(stats.get('blocked_count') or 0), 'Containment actions'],
            ],
            col_widths=[180, 90, 260],
        ),
        Spacer(1, 8),
        Paragraph('2. Detected Suspicious Indicators (Top 12)', h2_style),
    ]

    threat_table = [['Indicator', 'Type', 'Category', 'Severity', 'Conf.', 'Source']]
    for t in threats:
        threat_table.append([
            str(t['indicator'])[:38],
            t['indicator_type'],
            str(t['category'])[:20],
            t['severity'],
            f"{t['confidence']}%",
            str(t['source'])[:22],
        ])
    if len(threat_table) == 1:
        threat_table.append(['No records in window', '-', '-', '-', '-', '-'])
    elements.append(build_table(threat_table, col_widths=[155, 42, 95, 55, 40, 143]))

    elements.append(Spacer(1, 8))
    elements.append(Paragraph('3. IP Reputation Analysis Results', h2_style))
    ip_tbl = [['IP Address', 'Country', 'Classification', 'Confidence', 'Source']]
    for r in ip_rows:
        ip_tbl.append([
            r['ip_address'],
            str(r['country'] or 'N/A')[:20],
            r['classification'],
            f"{r['confidence_score']}%" if r.get('confidence_available') else 'N/A',
            str(r['api_source'])[:24],
        ])
    if len(ip_tbl) == 1:
        ip_tbl.append(['No IP analyses logged', '-', '-', '-', '-'])
    elements.append(build_table(ip_tbl, col_widths=[115, 95, 130, 65, 125]))

    elements.append(Spacer(1, 8))
    elements.append(Paragraph('4. URL Analysis Results', h2_style))
    url_tbl = [['Domain', 'Classification', 'Risk Score', 'Source']]
    for u in url_rows:
        url_tbl.append([
            str(u['domain'])[:34],
            u['classification'],
            f"{u['risk_score']}/100",
            str(u['api_source'])[:28],
        ])
    if len(url_tbl) == 1:
        url_tbl.append(['No URL analyses logged', '-', '-', '-'])
    elements.append(build_table(url_tbl, col_widths=[170, 145, 70, 145]))

    elements.append(Spacer(1, 8))
    elements.append(Paragraph('5. Security Alerts & Incident Summaries', h2_style))
    alert_tbl = [['Alert Title', 'Category', 'Severity', 'Status']]
    for a in alerts:
        alert_tbl.append([
            str(a['title'])[:44],
            a['category'],
            a['severity'],
            a['status'],
        ])
    if len(alert_tbl) == 1:
        alert_tbl.append(['No security alerts recorded', '-', '-', '-'])
    elements.append(build_table(alert_tbl, col_widths=[220, 135, 80, 95]))

    elements.append(Spacer(1, 8))
    inc_tbl = [['ID', 'Incident Title', 'Severity', 'Status', 'Created At']]
    for inc in incidents:
        inc_tbl.append([
            f"INC-{inc['id']}",
            str(inc['title'])[:42],
            inc['severity'],
            inc['status'],
            str(inc['created_at'])[:19],
        ])
    if len(inc_tbl) == 1:
        inc_tbl.append(['-', 'No incidents recorded', '-', '-', '-'])
    elements.append(build_table(inc_tbl, col_widths=[55, 225, 70, 80, 100]))

    elements.append(Spacer(1, 12))
    elements.append(
        Paragraph(
            '<i>Disclaimer: Records marked "Simulated Demo" originate from built-in demonstration '
            'feeds when external Threat Intelligence API keys are not configured.</i>',
            body_style,
        )
    )

    doc.build(elements)
    return filename, output_path

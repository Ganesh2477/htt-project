from datetime import datetime, timezone
from pathlib import Path
from flask import Blueprint, g, jsonify, request, send_from_directory
from werkzeug.utils import secure_filename
from config import Config
from services.audit_service import log_audit_event
from services.pdf_service import generate_soc_pdf_report
from utils.security import get_client_ip, token_required
from utils.validators import sanitize_text

reports_bp = Blueprint('reports', __name__, url_prefix='/api/reports')


@reports_bp.get('')
@token_required
def list_reports():
    Config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    files = []
    for path in sorted(Config.REPORTS_DIR.glob('*.pdf'), key=lambda p: p.stat().st_mtime, reverse=True):
        st = path.stat()
        files.append(
            {
                'filename': path.name,
                'size_bytes': st.st_size,
                'created_at': datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
            }
        )
    return jsonify({'reports': files})


@reports_bp.post('/generate')
@token_required
def generate_report():
    data = request.get_json(silent=True) or {}
    title = sanitize_text(data.get('title') or 'SOC Executive Cyber Threat Intelligence Report', 180)
    try:
        days = max(1, min(365, int(data.get('days', 30))))
    except (TypeError, ValueError):
        days = 30

    filename, _ = generate_soc_pdf_report(
        title=title,
        days=days,
        generated_by=f"{g.current_user['username']} ({g.current_user['role']})",
    )

    log_audit_event(
        g.current_user['id'],
        g.current_user['username'],
        'PDF_REPORT_GENERATE',
        'reports',
        filename,
        f'Generated PDF report "{title}" covering {days} days.',
        get_client_ip(),
    )
    return jsonify({'filename': filename, 'message': 'PDF report generated successfully.'}), 201


@reports_bp.get('/download/<filename>')
@token_required
def download_report(filename: str):
    safe_name = secure_filename(filename)
    if not safe_name.endswith('.pdf'):
        return jsonify({'error': 'Invalid report filename.'}), 400
    target = Config.REPORTS_DIR / safe_name
    if not target.exists():
        return jsonify({'error': 'Report file not found.'}), 404
    return send_from_directory(
        str(Config.REPORTS_DIR),
        safe_name,
        as_attachment=True,
        mimetype='application/pdf',
    )

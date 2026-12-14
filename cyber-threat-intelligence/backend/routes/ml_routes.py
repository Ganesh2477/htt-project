from flask import Blueprint, g, jsonify, request
from ml.classifier import classify_threat_indicators, get_model_metrics
from services.audit_service import log_audit_event
from utils.security import get_client_ip, token_required

ml_bp = Blueprint('ml', __name__, url_prefix='/api/ml')


@ml_bp.get('/metrics')
@token_required
def metrics():
    data = get_model_metrics()
    return jsonify({'metrics': data})


@ml_bp.post('/classify')
@token_required
def classify():
    payload = request.get_json(silent=True) or {}
    prediction = classify_threat_indicators(payload)
    log_audit_event(
        g.current_user['id'],
        g.current_user['username'],
        'ML_CLASSIFY',
        'ml_model',
        prediction['predicted_label'],
        f"Predicted class={prediction['predicted_label']} (risk={prediction['risk_score']}, anomaly={prediction['is_anomaly']})",
        get_client_ip(),
    )
    return jsonify({'prediction': prediction})

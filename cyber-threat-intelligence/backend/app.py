from flask import Flask, jsonify
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from config import Config
from routes.alerts_routes import alerts_bp
from routes.analytics_routes import analytics_bp
from routes.analyzer_routes import analyzer_bp
from routes.auth_routes import auth_bp
from routes.dashboard_routes import dashboard_bp
from routes.incidents_routes import incidents_bp
from routes.ml_routes import ml_bp
from routes.reports_routes import reports_bp
from routes.settings_routes import settings_bp
from routes.threats_routes import threats_bp


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)

    CORS(
        app,
        resources={r'/api/*': {'origins': Config.CORS_ORIGINS}},
        supports_credentials=True,
    )

    limiter = Limiter(
        key_func=get_remote_address,
        app=app,
        default_limits=[Config.RATE_LIMIT_DEFAULT],
        storage_uri='memory://',
    )

    # Apply stricter rate limits on auth and analyzer blueprints
    limiter.limit(Config.RATE_LIMIT_AUTH)(auth_bp)
    limiter.limit(Config.RATE_LIMIT_ANALYZE)(analyzer_bp)

    for bp in (
        auth_bp,
        dashboard_bp,
        threats_bp,
        analyzer_bp,
        ml_bp,
        alerts_bp,
        analytics_bp,
        incidents_bp,
        reports_bp,
        settings_bp,
    ):
        app.register_blueprint(bp)

    @app.errorhandler(404)
    def not_found(_err):
        return jsonify({'error': 'Requested API endpoint does not exist.'}), 404

    @app.errorhandler(429)
    def rate_limited(_err):
        return jsonify({'error': 'Rate limit exceeded. Please wait before retrying.'}), 429

    @app.errorhandler(500)
    def internal_error(_err):
        return jsonify({'error': 'An internal server error occurred.'}), 500

    return app


app = create_app()


if __name__ == '__main__':
    from models.db import init_database
    from models.seed import seed_initial_data

    init_database()
    seed_initial_data()
    app.run(host='127.0.0.1', port=Config.PORT, debug=Config.FLASK_DEBUG)

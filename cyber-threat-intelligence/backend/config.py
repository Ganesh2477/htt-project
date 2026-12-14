import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent

load_dotenv(PROJECT_ROOT / '.env')
load_dotenv(BASE_DIR / '.env')


class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'dev-soc-secret-change-in-production-9f4e2a')
    JWT_SECRET_KEY = os.getenv('JWT_SECRET_KEY', 'dev-soc-jwt-secret-change-in-production-7c1b8d')
    JWT_EXPIRATION_HOURS = int(os.getenv('JWT_EXPIRATION_HOURS', '24'))

    PORT = int(os.getenv('PORT', '5000'))
    FLASK_DEBUG = os.getenv('FLASK_DEBUG', '0') == '1'

    CORS_ORIGINS = [
        origin.strip()
        for origin in os.getenv(
            'CORS_ORIGINS', 'http://localhost:5173,http://127.0.0.1:5173'
        ).split(',')
        if origin.strip()
    ]

    # Database Configuration (PostgreSQL primary + Zero-Config SQLite fallback)
    DB_ENGINE = os.getenv('DB_ENGINE', 'auto').strip().lower()
    DATABASE_URL = os.getenv('DATABASE_URL', '').strip()
    DB_HOST = os.getenv('DB_HOST', '127.0.0.1')
    DB_PORT = int(os.getenv('DB_PORT', '5432'))
    DB_USER = os.getenv('DB_USER', 'postgres')
    DB_PASSWORD = os.getenv('DB_PASSWORD', '')
    DB_NAME = os.getenv('DB_NAME', 'cyber_threat_intel')
    SQLITE_PATH = os.getenv('SQLITE_PATH', str(BASE_DIR / 'soc_local.db'))

    # External Threat Intelligence APIs (never exposed to frontend)
    VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY', '').strip()
    ABUSEIPDB_API_KEY = os.getenv('ABUSEIPDB_API_KEY', '').strip()
    ALIENVAULT_OTX_API_KEY = os.getenv('ALIENVAULT_OTX_API_KEY', '').strip()
    ENABLE_DEMO_FALLBACK = os.getenv('ENABLE_DEMO_FALLBACK', 'true').lower() == 'true'

    # Rate Limiting
    RATE_LIMIT_DEFAULT = os.getenv('RATE_LIMIT_DEFAULT', '180 per minute')
    RATE_LIMIT_AUTH = os.getenv('RATE_LIMIT_AUTH', '20 per minute')
    RATE_LIMIT_ANALYZE = os.getenv('RATE_LIMIT_ANALYZE', '40 per minute')

    REPORTS_DIR = PROJECT_ROOT / 'reports'
    ML_ARTIFACTS_DIR = BASE_DIR / 'ml' / 'artifacts'

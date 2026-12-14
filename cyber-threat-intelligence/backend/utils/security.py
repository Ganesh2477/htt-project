from datetime import datetime, timedelta, timezone
from functools import wraps
import jwt
from flask import current_app, g, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash


def hash_password(plain_password: str) -> str:
    return generate_password_hash(plain_password)


def verify_password(password_hash: str, plain_password: str) -> bool:
    return check_password_hash(password_hash, plain_password)


def create_access_token(user: dict) -> str:
    now = datetime.now(timezone.utc)
    exp = now + timedelta(hours=current_app.config['JWT_EXPIRATION_HOURS'])
    payload = {
        'sub': str(user['id']),
        'username': user['username'],
        'email': user['email'],
        'role': user['role'],
        'iat': now,
        'exp': exp,
    }
    return jwt.encode(payload, current_app.config['JWT_SECRET_KEY'], algorithm='HS256')


def decode_access_token(token: str) -> dict:
    return jwt.decode(
        token,
        current_app.config['JWT_SECRET_KEY'],
        algorithms=['HS256'],
    )


def get_client_ip() -> str:
    forwarded = request.headers.get('X-Forwarded-For', '')
    if forwarded:
        return forwarded.split(',')[0].strip()[:64]
    return (request.remote_addr or '127.0.0.1')[:64]


def token_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get('Authorization', '')
        token = None
        if auth_header.startswith('Bearer '):
            token = auth_header.split(' ', 1)[1].strip()

        if not token:
            return jsonify({'error': 'Authentication required. Missing Bearer token.'}), 401

        try:
            payload = decode_access_token(token)
            g.current_user = {
                'id': int(payload['sub']),
                'username': payload['username'],
                'email': payload['email'],
                'role': payload['role'],
            }
        except jwt.ExpiredSignatureError:
            return jsonify({'error': 'Session token has expired. Please sign in again.'}), 401
        except (jwt.InvalidTokenError, KeyError, ValueError):
            return jsonify({'error': 'Invalid authentication token.'}), 401

        return fn(*args, **kwargs)

    return wrapper

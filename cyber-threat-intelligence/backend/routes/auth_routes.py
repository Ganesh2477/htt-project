from flask import Blueprint, g, jsonify, request
from models.db import get_db_connection, insert_returning_id
from services.audit_service import log_audit_event
from utils.security import (
    create_access_token,
    get_client_ip,
    hash_password,
    token_required,
    verify_password,
)
from utils.validators import (
    sanitize_text,
    validate_email,
    validate_password,
    validate_username,
)

auth_bp = Blueprint('auth', __name__, url_prefix='/api/auth')


@auth_bp.post('/register')
def register():
    data = request.get_json(silent=True) or {}
    username = sanitize_text(data.get('username'), 64)
    email = sanitize_text(data.get('email'), 120).lower()
    full_name = sanitize_text(data.get('full_name'), 120)
    password = data.get('password') or ''
    role = sanitize_text(data.get('role') or 'SOC Analyst', 50)
    if role not in {'SOC Analyst', 'Threat Intel Analyst', 'Incident Responder'}:
        role = 'SOC Analyst'

    if not full_name:
        return jsonify({'error': 'Full name is required.'}), 400
    if not validate_username(username):
        return jsonify({'error': 'Username must be 3-32 characters (letters, numbers, _, ., -).'}), 400
    if not validate_email(email):
        return jsonify({'error': 'Valid email address is required.'}), 400
    ok_pw, pw_err = validate_password(password)
    if not ok_pw:
        return jsonify({'error': pw_err}), 400

    pw_hash = hash_password(password)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                'SELECT id FROM users WHERE username = %s OR email = %s LIMIT 1',
                (username, email),
            )
            if cur.fetchone():
                return jsonify({'error': 'An account with this username or email already exists.'}), 409

            user_id = insert_returning_id(
                cur,
                """
                INSERT INTO users (username, email, full_name, password_hash, role)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (username, email, full_name, pw_hash, role),
            )
            cur.execute(
                'SELECT id, username, email, full_name, role, created_at FROM users WHERE id = %s',
                (user_id,),
            )
            user = cur.fetchone()
        conn.commit()
    finally:
        conn.close()

    token = create_access_token(user)
    log_audit_event(
        user['id'],
        user['username'],
        'USER_REGISTER',
        'users',
        str(user['id']),
        f"Registered new analyst account ({role}).",
        get_client_ip(),
    )
    return jsonify({'token': token, 'user': user}), 201


@auth_bp.post('/login')
def login():
    data = request.get_json(silent=True) or {}
    identifier = sanitize_text(data.get('identifier') or data.get('email') or '', 120)
    password = data.get('password') or ''

    if not identifier or not password:
        return jsonify({'error': 'Email/username and password are required.'}), 400

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, username, email, full_name, password_hash, role, is_active, created_at
                FROM users
                WHERE email = %s OR username = %s
                LIMIT 1
                """,
                (identifier.lower(), identifier),
            )
            row = cur.fetchone()
    finally:
        conn.close()

    if not row or not verify_password(row['password_hash'], password):
        log_audit_event(
            None,
            identifier[:64],
            'LOGIN_FAILED',
            'auth',
            '',
            f'Failed login attempt for identifier {identifier}.',
            get_client_ip(),
        )
        return jsonify({'error': 'Invalid credentials.'}), 401

    if not row['is_active']:
        return jsonify({'error': 'Account is disabled. Contact SOC administrator.'}), 403

    created_at_val = row.get('created_at')
    if hasattr(created_at_val, 'isoformat'):
        created_at_val = created_at_val.isoformat()
    user = {
        'id': row['id'],
        'username': row['username'],
        'email': row['email'],
        'full_name': row['full_name'],
        'role': row['role'],
        'created_at': created_at_val,
    }
    token = create_access_token(user)
    log_audit_event(
        user['id'],
        user['username'],
        'USER_LOGIN',
        'auth',
        str(user['id']),
        'Analyst authenticated successfully.',
        get_client_ip(),
    )
    return jsonify({'token': token, 'user': user})


@auth_bp.post('/logout')
@token_required
def logout():
    u = g.current_user
    log_audit_event(
        u['id'],
        u['username'],
        'USER_LOGOUT',
        'auth',
        str(u['id']),
        'Analyst signed out.',
        get_client_ip(),
    )
    return jsonify({'message': 'Signed out successfully.'})


@auth_bp.get('/me')
@token_required
def me():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                'SELECT id, username, email, full_name, role, created_at FROM users WHERE id = %s LIMIT 1',
                (g.current_user['id'],),
            )
            user = cur.fetchone()
    finally:
        conn.close()
    if not user:
        return jsonify({'error': 'User not found.'}), 404
    return jsonify({'user': user})


@auth_bp.patch('/profile')
@token_required
def update_profile():
    data = request.get_json(silent=True) or {}
    full_name = sanitize_text(data.get('full_name'), 120)
    role = sanitize_text(data.get('role'), 50)
    if not full_name:
        return jsonify({'error': 'Full name cannot be empty.'}), 400
    if role not in {'SOC Analyst', 'Threat Intel Analyst', 'Incident Responder', 'Admin'}:
        role = g.current_user['role']

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                'UPDATE users SET full_name = %s, role = %s WHERE id = %s',
                (full_name, role, g.current_user['id']),
            )
            cur.execute(
                'SELECT id, username, email, full_name, role, created_at FROM users WHERE id = %s',
                (g.current_user['id'],),
            )
            user = cur.fetchone()
        conn.commit()
    finally:
        conn.close()

    log_audit_event(
        g.current_user['id'],
        g.current_user['username'],
        'PROFILE_UPDATE',
        'users',
        str(g.current_user['id']),
        f'Updated full_name/role to {full_name} ({role}).',
        get_client_ip(),
    )
    return jsonify({'user': user})


@auth_bp.post('/change-password')
@token_required
def change_password():
    data = request.get_json(silent=True) or {}
    current_pw = data.get('current_password') or ''
    new_pw = data.get('new_password') or ''

    ok_pw, pw_err = validate_password(new_pw)
    if not ok_pw:
        return jsonify({'error': pw_err}), 400

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute('SELECT password_hash FROM users WHERE id = %s', (g.current_user['id'],))
            row = cur.fetchone()
            if not row or not verify_password(row['password_hash'], current_pw):
                return jsonify({'error': 'Current password is incorrect.'}), 400
            cur.execute(
                'UPDATE users SET password_hash = %s WHERE id = %s',
                (hash_password(new_pw), g.current_user['id']),
            )
        conn.commit()
    finally:
        conn.close()

    log_audit_event(
        g.current_user['id'],
        g.current_user['username'],
        'PASSWORD_CHANGE',
        'users',
        str(g.current_user['id']),
        'Analyst changed account password.',
        get_client_ip(),
    )
    return jsonify({'message': 'Password updated successfully.'})


@auth_bp.get('/activity')
@token_required
def my_activity():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, action, resource_type, resource_id, details, ip_address, created_at
                FROM audit_logs
                WHERE user_id = %s
                ORDER BY created_at DESC
                LIMIT 25
                """,
                (g.current_user['id'],),
            )
            logs = cur.fetchall()
    finally:
        conn.close()
    return jsonify({'logs': logs})

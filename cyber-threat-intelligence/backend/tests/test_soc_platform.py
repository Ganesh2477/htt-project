import json
from unittest.mock import patch
import pytest
import requests

from app import create_app
from models.db import get_db_connection, init_database
from models.seed import seed_initial_data


@pytest.fixture(scope='module')
def client():
    init_database()
    seed_initial_data()
    flask_app = create_app()
    flask_app.config['TESTING'] = True
    with flask_app.test_client() as c:
        yield c


def _auth_header(token: str) -> dict:
    return {'Authorization': f'Bearer {token}'}


def test_01_database_connectivity_and_all_8_tables(client):
    res = client.get('/api/health')
    assert res.status_code == 200
    payload = res.get_json()
    assert payload['database']['connected'] is True

    expected_tables = {
        'users',
        'threats',
        'ip_analysis',
        'url_analysis',
        'security_alerts',
        'incidents',
        'threat_history',
        'audit_logs',
    }
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            if conn.engine == 'postgres':
                cur.execute(
                    "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
                )
            else:
                cur.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
            rows = cur.fetchall()
            found = {list(r.values())[0] for r in rows}
    finally:
        conn.close()
    assert expected_tables.issubset(found)


def test_02_user_registration_and_login(client):
    unique_user = 'pytest_analyst_01'
    unique_email = 'pytest_analyst_01@aegispulse.local'

    # Cleanup prior test user if exists
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute('DELETE FROM users WHERE email = %s OR username = %s', (unique_email, unique_user))
        conn.commit()
    finally:
        conn.close()

    # Registration validation failure (short password)
    bad_reg = client.post(
        '/api/auth/register',
        json={
            'full_name': 'Test Analyst',
            'username': unique_user,
            'email': unique_email,
            'password': '123',
        },
    )
    assert bad_reg.status_code == 400

    # Valid registration
    reg_res = client.post(
        '/api/auth/register',
        json={
            'full_name': 'Pytest SOC Analyst',
            'username': unique_user,
            'email': unique_email,
            'password': 'StrongPassword@2026',
            'role': 'SOC Analyst',
        },
    )
    assert reg_res.status_code == 201
    reg_data = reg_res.get_json()
    assert 'token' in reg_data
    assert reg_data['user']['username'] == unique_user

    # Wrong password login
    bad_login = client.post(
        '/api/auth/login',
        json={'identifier': unique_email, 'password': 'WrongPassword'},
    )
    assert bad_login.status_code == 401

    # Valid login
    login_res = client.post(
        '/api/auth/login',
        json={'identifier': unique_email, 'password': 'StrongPassword@2026'},
    )
    assert login_res.status_code == 200
    assert 'token' in login_res.get_json()


@pytest.fixture(scope='module')
def auth_token(client):
    res = client.post(
        '/api/auth/login',
        json={'identifier': 'analyst@aegispulse.local', 'password': 'Analyst@2026!'},
    )
    assert res.status_code == 200
    return res.get_json()['token']


def test_03_protected_routes_require_auth(client):
    res = client.get('/api/dashboard')
    assert res.status_code == 401


def test_04_dashboard_loading(client, auth_token):
    res = client.get('/api/dashboard', headers=_auth_header(auth_token))
    assert res.status_code == 200
    data = res.get_json()
    for key in (
        'total_threats',
        'critical_threats',
        'suspicious_ips',
        'malicious_urls',
        'security_alerts',
        'threats_blocked',
    ):
        assert key in data['stats']
    assert isinstance(data['timeline'], list)
    assert isinstance(data['severity_distribution'], list)
    assert isinstance(data['category_distribution'], list)
    assert isinstance(data['geo_distribution'], list)


def test_05_ip_validation_and_evidence_classification(client, auth_token):
    # Invalid IP rejected
    bad = client.post(
        '/api/ip/analyze',
        json={'ip_address': '999.999.999.999'},
        headers=_auth_header(auth_token),
    )
    assert bad.status_code == 400

    # Private RFC1918 IP never labeled malicious
    priv = client.post(
        '/api/ip/analyze',
        json={'ip_address': '192.168.1.50'},
        headers=_auth_header(auth_token),
    )
    assert priv.status_code == 200
    assert priv.get_json()['analysis']['classification'] == 'Private / Non-Routable'

    # Clean public IP never labeled malicious
    clean = client.post(
        '/api/ip/analyze',
        json={'ip_address': '8.8.8.8'},
        headers=_auth_header(auth_token),
    )
    assert clean.status_code == 200
    assert clean.get_json()['analysis']['classification'] == 'Clean / No Known Threat'


def test_06_url_validation_and_passive_classification(client, auth_token):
    # Reject dangerous non-http scheme
    bad = client.post(
        '/api/url/analyze',
        json={'url': 'javascript:alert(1)'},
        headers=_auth_header(auth_token),
    )
    assert bad.status_code == 400

    # Safe URL
    safe = client.post(
        '/api/url/analyze',
        json={'url': 'https://www.wikipedia.org/wiki/Information_security'},
        headers=_auth_header(auth_token),
    )
    assert safe.status_code == 200
    assert safe.get_json()['analysis']['classification'] == 'Safe (no known threat found)'

    # Suspicious/Malicious phishing pattern
    phish = client.post(
        '/api/url/analyze',
        json={'url': 'http://login-verify-paypal.security-check.xyz/auth?token=992'},
        headers=_auth_header(auth_token),
    )
    assert phish.status_code == 200
    assert phish.get_json()['analysis']['classification'] in {'Suspicious', 'Malicious'}


def test_07_ml_threat_classification_and_metrics(client, auth_token):
    metrics_res = client.get('/api/ml/metrics', headers=_auth_header(auth_token))
    assert metrics_res.status_code == 200
    metrics = metrics_res.get_json()['metrics']
    assert metrics['accuracy'] > 0.85
    assert metrics['test_samples'] > 100

    normal_res = client.post(
        '/api/ml/classify',
        json={
            'duration': 0,
            'protocol_type': 'tcp',
            'service': 'http',
            'flag': 'SF',
            'src_bytes': 240,
            'dst_bytes': 1850,
            'logged_in': 1,
            'count': 8,
            'srv_count': 8,
            'same_srv_rate': 1.0,
            'dst_host_count': 35,
            'dst_host_srv_count': 35,
        },
        headers=_auth_header(auth_token),
    )
    assert normal_res.status_code == 200
    assert normal_res.get_json()['prediction']['predicted_label'] == 'normal'

    dos_res = client.post(
        '/api/ml/classify',
        json={
            'duration': 0,
            'protocol_type': 'tcp',
            'service': 'private',
            'flag': 'S0',
            'src_bytes': 0,
            'dst_bytes': 0,
            'logged_in': 0,
            'count': 480,
            'srv_count': 14,
            'serror_rate': 1.0,
            'same_srv_rate': 0.03,
            'dst_host_count': 255,
            'dst_host_srv_count': 12,
            'dst_host_serror_rate': 1.0,
        },
        headers=_auth_header(auth_token),
    )
    assert dos_res.status_code == 200
    assert dos_res.get_json()['prediction']['predicted_label'] == 'dos'
    assert dos_res.get_json()['prediction']['risk_score'] >= 70


def test_08_security_alert_creation_and_workflow(client, auth_token):
    create_res = client.post(
        '/api/alerts',
        json={
            'title': 'Pytest Suspicious Outbound Connection',
            'category': 'Unusual Network Activity',
            'severity': 'High',
            'description': 'Automated pytest verification alert.',
        },
        headers=_auth_header(auth_token),
    )
    assert create_res.status_code == 201
    alert_id = create_res.get_json()['id']

    ack_res = client.patch(
        f'/api/alerts/{alert_id}',
        json={'status': 'Acknowledged'},
        headers=_auth_header(auth_token),
    )
    assert ack_res.status_code == 200

    res_res = client.patch(
        f'/api/alerts/{alert_id}',
        json={'status': 'Resolved'},
        headers=_auth_header(auth_token),
    )
    assert res_res.status_code == 200


def test_09_incident_management_workflow(client, auth_token):
    inc_res = client.post(
        '/api/incidents',
        json={
            'title': 'Pytest Incident Workflow',
            'severity': 'High',
            'status': 'New',
            'description': 'Testing full incident lifecycle.',
            'initial_note': 'Opened during automated test suite.',
        },
        headers=_auth_header(auth_token),
    )
    assert inc_res.status_code == 201
    inc_id = inc_res.get_json()['incident']['id']

    upd_res = client.patch(
        f'/api/incidents/{inc_id}',
        json={
            'status': 'Investigating',
            'investigation_note': 'Correlated logs and initiated containment.',
        },
        headers=_auth_header(auth_token),
    )
    assert upd_res.status_code == 200
    updated = upd_res.get_json()['incident']
    assert updated['status'] == 'Investigating'
    assert len(updated['investigation_notes']) >= 2


def test_10_pdf_generation_and_download(client, auth_token):
    gen_res = client.post(
        '/api/reports/generate',
        json={'title': 'Pytest SOC Verification Report', 'days': 30},
        headers=_auth_header(auth_token),
    )
    assert gen_res.status_code == 201
    filename = gen_res.get_json()['filename']
    assert filename.endswith('.pdf')

    dl_res = client.get(
        f'/api/reports/download/{filename}',
        headers=_auth_header(auth_token),
    )
    assert dl_res.status_code == 200
    assert dl_res.data.startswith(b'%PDF')


def test_11_analytics_and_global_search(client, auth_token):
    an_res = client.get('/api/analytics?granularity=daily', headers=_auth_header(auth_token))
    assert an_res.status_code == 200
    assert 'trends' in an_res.get_json()

    srch = client.get('/api/search?q=185.220', headers=_auth_header(auth_token))
    assert srch.status_code == 200
    assert 'results' in srch.get_json()


def test_12_api_error_handling_and_rate_limit_fallback(client, auth_token):
    with patch('services.threat_intel_service.Config.ABUSEIPDB_API_KEY', 'mock-key'), patch(
        'services.threat_intel_service.requests.get',
        side_effect=requests.Timeout('Simulated upstream timeout'),
    ):
        res = client.post(
            '/api/ip/analyze',
            json={'ip_address': '8.8.8.8'},
            headers=_auth_header(auth_token),
        )
        assert res.status_code == 200
        analysis = res.get_json()['analysis']
        assert analysis['is_simulated'] == 1
        assert analysis['classification'] == 'Clean / No Known Threat'

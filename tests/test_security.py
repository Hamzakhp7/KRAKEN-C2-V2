import logging
import re
import uuid
from types import SimpleNamespace

import flask
import pytest

import server


ALLOWED_ORIGIN = 'http://localhost:5000'


def csrf_token(response):
    html = response.get_data(as_text=True)
    match = re.search(r'name="csrf-token" content="([^"]+)"', html)
    assert match
    return match.group(1)


def login(client, password='test-admin-password'):
    page = client.get('/login', base_url=ALLOWED_ORIGIN)
    token = csrf_token(page)
    return client.post(
        '/login',
        json={'password': password},
        headers={
            'X-CSRFToken': token,
            'Origin': ALLOWED_ORIGIN,
        },
        base_url=ALLOWED_ORIGIN,
    )


def authenticated_client(client):
    response = login(client)
    assert response.status_code == 200
    return client


def test_login_success_and_failure(client):
    success = login(client)
    assert success.status_code == 200
    assert success.get_json()['success'] is True

    client2 = server.app.test_client()
    failure = login(client2, 'wrong-password')
    assert failure.status_code == 200
    assert failure.get_json()['success'] is False


def test_login_rate_limit_starts_at_fifth_attempt(client):
    statuses = []
    for attempt in range(6):
        page = client.get('/login', base_url=ALLOWED_ORIGIN)
        token = csrf_token(page)
        response = client.post(
            '/login',
            json={'password': f'wrong-{attempt}'},
            headers={
                'X-CSRFToken': token,
                'Origin': ALLOWED_ORIGIN,
            },
            base_url=ALLOWED_ORIGIN,
        )
        statuses.append(response.status_code)
    assert statuses == [200, 200, 200, 200, 200, 429]


def test_permanent_account_lockout_is_supported_in_memory(client):
    server.failed_login_attempts['127.0.0.1'] = 20
    response = login(client)
    assert response.status_code == 429
    assert response.get_json()['error_code'] == 'ACCOUNT_LOCKED'


def test_login_missing_or_invalid_csrf(client):
    missing = client.post(
        '/login',
        json={'password': 'test-admin-password'},
        headers={'Origin': ALLOWED_ORIGIN},
        base_url=ALLOWED_ORIGIN,
    )
    assert missing.status_code == 400
    assert missing.get_json()['error_code'] == 'CSRF_INVALID'

    page = client.get('/login', base_url=ALLOWED_ORIGIN)
    csrf_token(page)
    invalid = client.post(
        '/login',
        json={'password': 'test-admin-password'},
        headers={
            'X-CSRFToken': str(uuid.uuid4()),
            'Origin': ALLOWED_ORIGIN,
        },
        base_url=ALLOWED_ORIGIN,
    )
    assert invalid.status_code == 400
    assert invalid.get_json()['error_code'] == 'CSRF_INVALID'


def test_logout_get_is_not_allowed(client):
    response = client.get('/logout', base_url=ALLOWED_ORIGIN)
    assert response.status_code == 405


def test_logout_requires_csrf_and_invalidates_session(client):
    authenticated = authenticated_client(client)

    missing = authenticated.post(
        '/logout',
        headers={'Origin': ALLOWED_ORIGIN},
        base_url=ALLOWED_ORIGIN,
    )
    assert missing.status_code == 400

    page = authenticated.get('/', base_url=ALLOWED_ORIGIN)
    token = csrf_token(page)
    invalid = authenticated.post(
        '/logout',
        headers={
            'X-CSRFToken': str(uuid.uuid4()),
            'Origin': ALLOWED_ORIGIN,
        },
        base_url=ALLOWED_ORIGIN,
    )
    assert invalid.status_code == 400

    valid = authenticated.post(
        '/logout',
        headers={
            'X-CSRFToken': token,
            'Origin': ALLOWED_ORIGIN,
        },
        base_url=ALLOWED_ORIGIN,
    )
    assert valid.status_code == 302
    protected = authenticated.get('/dashboard', base_url=ALLOWED_ORIGIN)
    assert protected.status_code == 302


def test_session_rotation_and_idle_expiration(client):
    authenticated = authenticated_client(client)

    with authenticated.session_transaction() as flask_session:
        flask_session['stale_marker'] = True
        flask_session['auth'] = True
        flask_session['last_activity'] = 0

    expired = authenticated.get(
        '/api/handler/status',
        base_url=ALLOWED_ORIGIN,
    )
    assert expired.status_code == 401
    assert expired.get_json()['error_code'] == 'SESSION_EXPIRED'


def test_successful_login_rotates_session_fields(client):
    with client.session_transaction() as flask_session:
        flask_session['stale_marker'] = 'removed'

    response = login(client)
    assert response.status_code == 200

    with client.session_transaction() as flask_session:
        assert 'stale_marker' not in flask_session
        assert flask_session['auth'] is True
        assert flask_session['user'] == 'admin'
        assert 'last_activity' in flask_session
        assert 'login_time' in flask_session


def test_origin_validation_rejects_unknown_origin(client):
    page = client.get('/login', base_url=ALLOWED_ORIGIN)
    token = csrf_token(page)
    response = client.post(
        '/login',
        json={'password': 'test-admin-password'},
        headers={
            'X-CSRFToken': token,
            'Origin': 'https://evil.example',
        },
        base_url=ALLOWED_ORIGIN,
    )
    assert response.status_code == 403
    assert response.get_json()['error_code'] == 'ORIGIN_REJECTED'


def test_unauthenticated_websocket_is_rejected(app):
    socket = server.socketio.test_client(
        app,
        headers={'Origin': ALLOWED_ORIGIN},
    )
    assert socket.is_connected() is False


def test_authenticated_websocket_can_join_monitoring_room(app, client):
    authenticated_client(client)
    socket = server.socketio.test_client(
        app,
        flask_test_client=client,
        headers={'Origin': ALLOWED_ORIGIN},
    )
    assert socket.is_connected()
    socket.emit('join_session', {'session_id': '123'})
    rooms = server.socketio.server.manager.rooms.get('/', {})
    assert 'session_123' in rooms


def test_security_headers_and_template_loading(client):
    previous_env = server.FLASK_ENV
    server.FLASK_ENV = 'production'
    response = client.get('/login', base_url='https://localhost')
    server.FLASK_ENV = previous_env
    assert response.status_code == 200
    assert response.headers['X-Content-Type-Options'] == 'nosniff'
    assert response.headers['X-Frame-Options'] == 'DENY'
    assert response.headers['Referrer-Policy'] == 'no-referrer'
    assert 'camera=()' in response.headers['Permissions-Policy']
    assert 'Content-Security-Policy' in response.headers
    assert 'Strict-Transport-Security' in response.headers


def test_safe_error_response_and_not_found(client):
    response = client.get('/does-not-exist', base_url=ALLOWED_ORIGIN)
    assert response.status_code == 404
    body = response.get_json()
    assert body['success'] is False
    assert body['error_code']
    assert 'Traceback' not in str(body)
    assert 'str(e)' not in str(body)


def test_request_id_filter_inside_and_outside_request_context(app):
    record = logging.LogRecord(
        'test',
        logging.INFO,
        __file__,
        1,
        'message',
        (),
        None,
    )
    server.RequestIdFilter().filter(record)
    assert record.request_id
    uuid.UUID(record.request_id)

    with app.test_request_context('/login'):
        flask.g.request_id = str(uuid.uuid4())
        record = logging.LogRecord(
            'test',
            logging.INFO,
            __file__,
            1,
            'message',
            (),
            None,
        )
        server.RequestIdFilter().filter(record)
        assert record.request_id == flask.g.request_id


def test_defensive_monitoring_status_with_mocks(client):
    authenticated = authenticated_client(client)
    status = authenticated.get(
        '/api/handler/status',
        base_url=ALLOWED_ORIGIN,
    )
    assert status.status_code == 200
    assert 'active' in status.get_json()

    server.msf = SimpleNamespace(
        sessions=SimpleNamespace(list={}),
    )
    sessions = authenticated.get(
        '/api/sessions',
        base_url=ALLOWED_ORIGIN,
    )
    assert sessions.status_code == 200
    assert sessions.get_json()['count'] == 0

    system = authenticated.get(
        '/api/system/info',
        base_url=ALLOWED_ORIGIN,
    )
    assert system.status_code == 200
    assert 'msf_connected' in system.get_json()

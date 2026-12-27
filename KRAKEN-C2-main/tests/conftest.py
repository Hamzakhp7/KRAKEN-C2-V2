import os
import sys

import bcrypt
import pytest


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

os.environ['SECRET_KEY'] = 'test-secret-key-not-for-production'
os.environ['ADMIN_PASSWORD_HASH'] = bcrypt.hashpw(
    b'test-admin-password',
    bcrypt.gensalt(rounds=12),
).decode('utf-8')
os.environ['MSF_PASSWORD'] = 'test-msf-password'
os.environ['MSF_HOST'] = '127.0.0.1'
os.environ['MSF_PORT'] = '55553'
os.environ['FLASK_ENV'] = 'development'
os.environ['BIND_HOST'] = '127.0.0.1'
os.environ['PORT'] = '5000'
os.environ['ALLOWED_ORIGINS'] = (
    'http://localhost:5000,http://127.0.0.1:5000'
)
os.environ['RATELIMIT_STORAGE_URL'] = 'memory://'

import server


@pytest.fixture
def app():
    server.app.config.update(TESTING=True)
    server.app.config['WTF_CSRF_ENABLED'] = True
    server.failed_login_attempts.clear()
    if hasattr(server.limiter, 'reset'):
        server.limiter.reset()
    yield server.app
    server.failed_login_attempts.clear()
    if hasattr(server.limiter, 'reset'):
        server.limiter.reset()


@pytest.fixture
def client(app):
    return app.test_client()

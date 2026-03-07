"""Unit tests for auth_helpers module."""

import json
import os
import tempfile

import pytest
from flask import Flask

from dcm_pfsense_apt_manager.web.auth_helpers import (
    get_current_user,
    log_auth_event,
    login_required,
    role_required,
)


@pytest.fixture()
def app():
    """Minimal Flask app for testing auth helpers."""
    app = Flask(__name__)
    app.secret_key = 'test-secret'
    app.config['TESTING'] = True

    # Register a stub auth blueprint so url_for('auth.login') resolves
    from flask import Blueprint
    auth_bp = Blueprint('auth', __name__, url_prefix='/auth')

    @auth_bp.route('/login')
    def login():
        return 'login page'

    app.register_blueprint(auth_bp)

    @app.route('/protected')
    @login_required
    def protected():
        return 'ok'

    @app.route('/admin-only')
    @login_required
    @role_required('admin')
    def admin_only():
        return 'admin ok'

    @app.route('/current-user')
    def current_user_route():
        user = get_current_user()
        return json.dumps(user)

    return app


@pytest.fixture()
def client(app):
    return app.test_client()


class TestLoginRequired:
    def test_redirects_when_no_session(self, client):
        resp = client.get('/protected')
        assert resp.status_code == 302
        assert '/auth/login' in resp.headers['Location']

    def test_allows_access_with_session(self, client, app):
        with client.session_transaction() as sess:
            sess['user_id'] = 'admin'
            sess['username'] = 'admin'
            sess['role'] = 'admin'
        resp = client.get('/protected')
        assert resp.status_code == 200
        assert resp.data == b'ok'


class TestRoleRequired:
    def test_returns_403_for_wrong_role(self, client):
        with client.session_transaction() as sess:
            sess['user_id'] = 'viewer'
            sess['username'] = 'viewer'
            sess['role'] = 'read_only'
        resp = client.get('/admin-only')
        assert resp.status_code == 403
        data = resp.get_json()
        assert data['error'] == 'Forbidden'

    def test_allows_correct_role(self, client):
        with client.session_transaction() as sess:
            sess['user_id'] = 'admin'
            sess['username'] = 'admin'
            sess['role'] = 'admin'
        resp = client.get('/admin-only')
        assert resp.status_code == 200
        assert resp.data == b'admin ok'


class TestGetCurrentUser:
    def test_returns_none_without_session(self, client):
        resp = client.get('/current-user')
        assert json.loads(resp.data) is None

    def test_returns_user_dict_with_session(self, client):
        with client.session_transaction() as sess:
            sess['username'] = 'testuser'
            sess['role'] = 'read_only'
        resp = client.get('/current-user')
        data = json.loads(resp.data)
        assert data == {'username': 'testuser', 'role': 'read_only'}


class TestLogAuthEvent:
    def test_creates_log_entry(self, app):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, 'auth_events.log')
            # Patch config dir
            import dcm_pfsense_apt_manager.web.auth_helpers as mod
            orig_dir = 'config'
            mod_log_path = os.path.join(tmpdir, 'auth_events.log')

            with app.test_request_context(environ_base={'REMOTE_ADDR': '10.0.0.1'}):
                # Temporarily override the config dir
                old_makedirs = os.makedirs
                old_join = os.path.join

                def patched_join(*args):
                    if args == ('config', 'auth_events.log'):
                        return mod_log_path
                    if args == ('config',):
                        return tmpdir
                    return old_join(*args)

                original_join = os.path.join
                os.path.join = patched_join
                try:
                    log_auth_event('user_login', 'admin', {'info': 'test'})
                finally:
                    os.path.join = original_join

            with open(mod_log_path) as f:
                line = f.readline()
                entry = json.loads(line)

            assert entry['event_type'] == 'user_login'
            assert entry['username'] == 'admin'
            assert entry['source_ip'] == '10.0.0.1'
            assert entry['details'] == {'info': 'test'}
            assert entry['severity'] == 'info'
            assert 'timestamp' in entry

    def test_failed_login_has_warning_severity(self, app):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, 'auth_events.log')
            import dcm_pfsense_apt_manager.web.auth_helpers as mod

            with app.test_request_context(environ_base={'REMOTE_ADDR': '10.0.0.1'}):
                old_join = os.path.join

                def patched_join(*args):
                    if args == ('config', 'auth_events.log'):
                        return log_path
                    if args == ('config',):
                        return tmpdir
                    return old_join(*args)

                os.path.join = patched_join
                try:
                    log_auth_event('user_login_failed', 'baduser')
                finally:
                    os.path.join = old_join

            with open(log_path) as f:
                entry = json.loads(f.readline())

            assert entry['severity'] == 'warning'
            assert entry['event_type'] == 'user_login_failed'

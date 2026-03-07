"""
Shared pytest fixtures for the backend-concurrency-scaling test suite.

Provides reusable fixtures for TaskQueue, TaskExecutor, mock engines,
Flask test client, and hypothesis configuration.  Existing test files
retain their own local helpers — these fixtures are additive.
"""

import os
import base64
import tempfile
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from hypothesis import settings as hypothesis_settings

# ---------------------------------------------------------------------------
# Hypothesis configuration — default profile with max_examples=100
# ---------------------------------------------------------------------------

hypothesis_settings.register_profile(
    "default",
    max_examples=100,
)
hypothesis_settings.load_profile("default")

# ---------------------------------------------------------------------------
# Werkzeug 3.x compat: force pbkdf2 before any test imports the Flask app.
# Several test modules carry their own copy of this patch; having it here
# in conftest ensures it is applied early for every test session.
# ---------------------------------------------------------------------------

import werkzeug.security as _ws  # noqa: E402

_orig_gen = _ws.generate_password_hash


def _compat_gen(password, method="pbkdf2:sha256:1000", salt_length=16):
    return _orig_gen(password, method=method, salt_length=salt_length)


_ws.generate_password_hash = _compat_gen

# ---------------------------------------------------------------------------
# Imports that depend on the Werkzeug patch being in place
# ---------------------------------------------------------------------------

from dcm_pfsense_apt_manager.core.task_queue import TaskQueue, TaskType, TaskStatus  # noqa: E402
from dcm_pfsense_apt_manager.core.task_executor import TaskExecutor  # noqa: E402
from dcm_pfsense_apt_manager.web.app import app as flask_app  # noqa: E402

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

AUTH_HEADER = {
    "Authorization": "Basic " + base64.b64encode(b"admin:admin").decode(),
}

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def tmp_task_queue():
    """A fresh TaskQueue backed by a temporary JSON file.

    The file is cleaned up after the test.
    """
    fd, path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    os.unlink(path)  # queue creates the file on first persist
    q = TaskQueue(persist_path=path, max_size=100)
    yield q
    # Cleanup
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


@pytest.fixture()
def mock_monitoring_engine():
    """A MagicMock standing in for a MonitoringEngine instance.

    All expected methods return a successful SimpleNamespace by default.
    """
    engine = MagicMock()
    success = SimpleNamespace(success=True)
    engine.perform_scan.return_value = success
    engine.capture_baseline.return_value = success
    engine.enforce_baseline.return_value = success
    engine.start_monitoring.return_value = success
    engine.stop_monitoring.return_value = success
    return engine


@pytest.fixture()
def mock_engine_provider(mock_monitoring_engine):
    """A callable ``engine_provider(fw_id)`` that always returns the same mock engine."""
    return lambda fw_id: mock_monitoring_engine


@pytest.fixture()
def mock_engine_cache():
    """A MagicMock standing in for an EngineCache instance."""
    cache = MagicMock()
    cache.get_engine.return_value = MagicMock()
    cache.shutdown_all.return_value = None
    return cache


@pytest.fixture()
def task_executor(tmp_task_queue, mock_engine_provider):
    """A TaskExecutor wired to a temporary queue and mock engine provider.

    The executor is *not* started automatically — call ``executor.start()``
    in your test if you need the dispatch loop running.  It is shut down
    automatically after the test.
    """
    executor = TaskExecutor(
        task_queue=tmp_task_queue,
        engine_provider=mock_engine_provider,
        max_workers=4,
        task_timeout=300,
    )
    yield executor
    # Ensure clean shutdown even if the test didn't call it
    try:
        executor.shutdown(timeout=5)
    except Exception:
        pass


@pytest.fixture()
def flask_test_client(tmp_task_queue):
    """A Flask test client with a fresh TaskQueue injected into app config.

    All Blueprints are already registered on the app at import time.
    """
    flask_app.config["task_queue"] = tmp_task_queue
    flask_app.config["TESTING"] = True
    with flask_app.test_client() as client:
        yield client

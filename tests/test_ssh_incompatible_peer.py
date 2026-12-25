"""Regression tests for SSH IncompatiblePeer handling (nxc/protocols/ssh.py)."""
from importlib.util import module_from_spec, spec_from_file_location
from os.path import dirname, join
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from paramiko.ssh_exception import AuthenticationException, IncompatiblePeer, SSHException


@pytest.fixture(scope="module")
def ssh_module():
    ssh_path = join(dirname(dirname(__file__)), "nxc", "protocols", "ssh.py")
    spec = spec_from_file_location("protocol", ssh_path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_ssh_instance(ssh_module, monkeypatch, side_effect):
    clients = []

    def make_client():
        conn = MagicMock()
        conn.connect.side_effect = side_effect
        clients.append(conn)
        return conn

    monkeypatch.setattr(ssh_module.paramiko, "SSHClient", make_client)
    instance = ssh_module.ssh.__new__(ssh_module.ssh)
    instance.host = "127.0.0.1"
    instance.port = 2222
    instance.args = SimpleNamespace(key_file=None, ssh_timeout=5)
    instance.logger = MagicMock()
    instance.conn = None
    return instance, clients


@pytest.mark.parametrize(
    "message",
    [
        "Incompatible ssh peer (no acceptable kex algorithm)",
        "Incompatible ssh peer (no acceptable host key)",
    ],
)
def test_incompatible_peer_logs_failure_without_traceback(ssh_module, monkeypatch, message):
    instance, _ = make_ssh_instance(ssh_module, monkeypatch, IncompatiblePeer(message))

    result = ssh_module.ssh.plaintext_login(instance, "bob", "pw")

    assert result is False
    instance.logger.fail.assert_called_once_with(f"bob:pw Incompatible SSH peer: {message}")
    instance.logger.exception.assert_not_called()


def test_unknown_ssh_exception_still_logs_traceback(ssh_module, monkeypatch):
    err = SSHException("unexpected failure")
    instance, _ = make_ssh_instance(ssh_module, monkeypatch, err)

    result = ssh_module.ssh.plaintext_login(instance, "bob", "pw")

    assert result is False
    instance.logger.exception.assert_called_once_with(err)


def test_failed_login_closes_connection_and_recreates_client(ssh_module, monkeypatch):
    err = AuthenticationException("Authentication failed.")
    instance, clients = make_ssh_instance(ssh_module, monkeypatch, err)

    assert ssh_module.ssh.plaintext_login(instance, "bob", "pw1") is False
    assert ssh_module.ssh.plaintext_login(instance, "bob", "pw2") is False

    assert len(clients) == 2
    for conn in clients:
        conn.close.assert_called_once()
    assert instance.conn is None

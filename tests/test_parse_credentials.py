"""Regression tests for credential/jitter parsing (nxc/connection.py).

Four bugs were verified against the pre-fix code:

1. ``-u "DOMAIN\\user\\extra"`` crashed with ``ValueError: too many values
   to unpack``: the command-line branch split on ``\\`` without the
   ``len(...) == 2`` guard that the username-*file* branch already had.
   Multi-backslash values are now treated as a plain username, matching
   the file branch.

2. A blank line in an NTLM-hash file was appended as an empty-string
   hash credential (``len(line) == 0`` fell into the accept branch), so
   every hash file with blank separators sprayed a phantom empty hash.
   Blank lines are now skipped.

3. Same class for username files: a blank line produced an empty-string
   username entry. Blank lines are now skipped.

4. ``--jitter 5-2`` (reversed range) crashed with ``IndexError`` from
   ``random.choice(range(5, 2))``, and non-numeric or multi-dash values
   crashed with ``ValueError``. Invalid jitter values now log an error
   and the authentication proceeds unthrottled instead of crashing.
"""
from types import SimpleNamespace
from unittest.mock import MagicMock

from nxc.connection import connection


def make_conn(username, password=None, ntlm_hash=None):
    conn = connection.__new__(connection)
    conn.args = SimpleNamespace(
        username=username,
        password=password or [],
        hash=ntlm_hash or [],
        aesKey=None,
        domain=None,
        ignore_pw_decoding=False,
        no_bruteforce=False,
    )
    conn.domain = ""
    conn.logger = MagicMock()
    return conn


def test_username_multi_backslash_does_not_crash():
    conn = make_conn(username=["DOMAIN\\user\\extra"])
    domain, username, owned, secret, cred_type, data = conn.parse_credentials()
    assert username == ["DOMAIN\\user\\extra"]
    assert domain == [""]


def test_username_single_backslash_still_splits():
    conn = make_conn(username=["CORP\\alice"])
    domain, username, owned, secret, cred_type, data = conn.parse_credentials()
    assert username == ["alice"]
    assert domain == ["CORP"]


def test_hash_file_blank_lines_skipped(tmp_path):
    hash_file = tmp_path / "hashes.txt"
    hash_file.write_text("aad3b435b51404eeaad3b435b51404ee\n\n8846f7eaee8fb117ad06bdd830b7586c\n")
    conn = make_conn(username=["u"], ntlm_hash=[str(hash_file)])
    _, _, _, secret, cred_type, _ = conn.parse_credentials()
    assert secret == ["aad3b435b51404eeaad3b435b51404ee", "8846f7eaee8fb117ad06bdd830b7586c"]
    assert cred_type == ["hash", "hash"]


def test_username_file_blank_lines_skipped(tmp_path):
    user_file = tmp_path / "users.txt"
    user_file.write_text("alice\n\nbob\n")
    conn = make_conn(username=[str(user_file)])
    _, username, _, _, _, _ = conn.parse_credentials()
    assert username == ["alice", "bob"]


def _jitter_conn(jitter):
    conn = connection.__new__(connection)
    conn.args = SimpleNamespace(
        jitter=jitter,
        continue_on_success=False,
        protocol="smb",
    )
    conn.kerberos = False
    conn.logger = MagicMock()
    conn.over_fail_limit = MagicMock(return_value=False)
    conn.plaintext_login = MagicMock(return_value=True)
    return conn


def test_jitter_reversed_range_does_not_crash():
    conn = _jitter_conn("5-2")
    assert conn.try_credentials("", "alice", False, "pw", "plaintext") is True
    conn.plaintext_login.assert_called_once()


def test_jitter_malformed_does_not_crash():
    for bad in ("abc", "1-2-3", "5-"):
        conn = _jitter_conn(bad)
        assert conn.try_credentials("", "alice", False, "pw", "plaintext") is True


def test_jitter_valid_still_throttles(monkeypatch):
    conn = _jitter_conn("0")
    slept = []
    monkeypatch.setattr("nxc.connection.sleep", slept.append)
    assert conn.try_credentials("", "alice", False, "pw", "plaintext") is True
    assert slept == [0]

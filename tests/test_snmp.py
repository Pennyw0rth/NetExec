import asyncio
import ast
import inspect
import textwrap
from importlib.util import module_from_spec, spec_from_file_location
from os.path import dirname, join
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine

REPO_ROOT = dirname(dirname(__file__))


@pytest.fixture(scope="module")
def snmp_module():
    path = join(dirname(dirname(__file__)), "nxc", "protocols", "snmp.py")
    spec = spec_from_file_location("protocol", path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def secrets_module():
    path = join(dirname(dirname(__file__)), "nxc", "protocols", "snmp", "snmp_secrets.py")
    spec = spec_from_file_location("snmp_secrets", path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- credential builders --------------------------------------------------


def test_build_community_version_mapping(snmp_module):
    v1 = snmp_module.build_community("public", "1")
    v2c = snmp_module.build_community("public", "2c")
    assert str(v1.communityName) == "public"
    assert v1.message_processing_model == 0   # SNMPv1
    assert v2c.message_processing_model == 1  # SNMPv2c


def test_build_usm_security_levels(snmp_module):
    noauth = snmp_module.build_usm("bob")
    assert noauth.securityName == "bob"
    assert noauth.authentication_protocol == snmp_module.usmNoAuthProtocol
    assert noauth.privacy_protocol == snmp_module.usmNoPrivProtocol

    authnopriv = snmp_module.build_usm("bob", "authpass123", auth_proto="SHA")
    assert authnopriv.authentication_protocol == snmp_module.usmHMACSHAAuthProtocol
    assert authnopriv.privacy_protocol == snmp_module.usmNoPrivProtocol

    authpriv = snmp_module.build_usm("bob", "authpass123", "privpass123", "SHA", "AES")
    assert authpriv.privacy_protocol == snmp_module.usmAesCfb128Protocol


def test_build_usm_unknown_protocols_fall_back(snmp_module):
    # Unknown protocol names must not raise; they fall back to SHA/AES.
    usm = snmp_module.build_usm("bob", "authpass123", "privpass123", "BOGUS", "ALSO-BOGUS")
    assert usm.authentication_protocol == snmp_module.usmHMACSHAAuthProtocol
    assert usm.privacy_protocol == snmp_module.usmAesCfb128Protocol


# --- USM response classifier ----------------------------------------------


@pytest.mark.parametrize(
    ("err", "val", "expected"),
    [
        (None, "something", "success"),
        (None, None, "empty_response"),
        ("Unknown USM user", None, "unknown_user"),
        ("wrongDigest", None, "wrong_auth"),
        ("WrongDigest at SNMP engine", None, "wrong_auth"),
        ("unsupportedSecurityLevel", None, "unsupported_seclevel"),
        ("authorizationError", None, "need_more_security"),
        ("Request timed out", None, "timeout"),
        ("Ciphering services not available", None, "no_priv_crypto"),
        ("some other failure", None, "other:some other failure"),
    ],
)
def test_classify_usm(snmp_module, err, val, expected):
    assert snmp_module.classify_usm(err, val) == expected


# --- secret triage ---------------------------------------------------------


def test_scan_value_detects_credential_assignment(secrets_module):
    matches = secrets_module.scan_value("host password=Sup3rS3cret!")
    assert any(m.rule == "cred-assignment" for m in matches)
    # the raw match is kept; audit-policy masking is applied at render time
    assert any(m.value == "Sup3rS3cret!" for m in matches)


def test_scan_value_detects_private_key_and_aws(secrets_module):
    assert any(m.rule == "private-key" for m in secrets_module.scan_value("-----BEGIN RSA PRIVATE KEY-----"))
    assert any(m.rule == "aws-access-key" for m in secrets_module.scan_value("AKIAIOSFODNN7EXAMPLE"))


def test_scan_value_detects_snmp_community(secrets_module):
    assert any(m.rule == "snmp-community" for m in secrets_module.scan_value("rwcommunity s3cr3tCommunity 10.0.0.0/8"))


def test_scan_value_ignores_placeholders(secrets_module):
    # A placeholder value should not be reported as a real secret.
    assert secrets_module.scan_value("password=changeme") == []
    assert secrets_module.scan_value("password: none") == []


def test_scan_value_handles_empty_and_non_string(secrets_module):
    assert secrets_module.scan_value("") == []
    assert secrets_module.scan_value(None) == []
    assert secrets_module.scan_value(12345) == []


def test_scan_value_length_capped(secrets_module):
    # A huge value must not blow up: it is truncated before scanning. A secret
    # placed past the cap is simply not scanned (bounded work), one before it is.
    big = ("A" * (secrets_module.MAX_SCAN_LEN + 10000)) + " password=LateSecret9"
    # should return quickly and not raise
    assert secrets_module.scan_value(big) == []
    small = "password=EarlySecret9 " + ("A" * (secrets_module.MAX_SCAN_LEN + 10000))
    assert any(m.rule == "cred-assignment" for m in secrets_module.scan_value(small))


# --- OID labelling ---------------------------------------------------------


def test_oid_label_longest_prefix(secrets_module):
    assert secrets_module.oid_label("1.3.6.1.2.1.1.5.0") == "sysName"
    assert secrets_module.oid_label("1.3.6.1.4.1.8072.1.3.2.1.2.1") == "NET-SNMP-EXTEND"
    assert secrets_module.oid_label("9.9.9.9") == ""


def test_oid_is_sensitive(secrets_module):
    assert secrets_module.oid_is_sensitive("1.3.6.1.4.1.8072.1.3.2.3.1.1.5")  # EXTEND output
    assert secrets_module.oid_is_sensitive("1.3.6.1.4.1.77.1.2.25.1.1.0")     # lanmgr users
    assert not secrets_module.oid_is_sensitive("1.3.6.1.2.1.1.1.0")           # sysDescr


# --- walk hardening (hostile/buggy agent) ----------------------------------


class FakeOID:
    def __init__(self, text):
        self.text = text

    def __str__(self):
        return self.text


class FakeVal:
    def __init__(self, text):
        self.text = text

    def prettyPrint(self):
        return self.text


class EndOfMibView:
    """Named to match the real pysnmp end-of-MIB marker the walk guard checks for."""


def patch_transport(snmp_module, monkeypatch, rounds):
    """Patch the low-level pysnmp surface so walk_subtree runs against scripted rounds.

    `rounds` is a list of var_bind lists; each call to next_cmd/bulk_cmd pops one.
    """
    monkeypatch.setattr(snmp_module, "SnmpEngine", lambda: object())
    monkeypatch.setattr(snmp_module, "ContextData", lambda: object())
    monkeypatch.setattr(snmp_module, "ObjectIdentity", lambda oid: oid)
    monkeypatch.setattr(snmp_module, "ObjectType", lambda oid: oid)

    class FakeTransport:
        @staticmethod
        async def create(*_a, **_k):
            return object()

    monkeypatch.setattr(snmp_module, "UdpTransportTarget", FakeTransport)

    state = {"i": 0}

    async def fake_next(*_a, **_k):
        await asyncio.sleep(0)
        i = state["i"]
        state["i"] += 1
        if i < len(rounds):
            return None, 0, 0, rounds[i]
        return None, 0, 0, []

    monkeypatch.setattr(snmp_module, "next_cmd", fake_next)
    monkeypatch.setattr(snmp_module, "bulk_cmd", lambda *a, **k: fake_next(*a, **k))


def test_walk_stops_outside_subtree(snmp_module, monkeypatch):
    rounds = [
        [(FakeOID("1.3.6.1.2.1.1.1.0"), FakeVal("in"))],
        [(FakeOID("1.3.6.1.2.1.2.1.0"), FakeVal("out"))],  # left the 1.3.6.1.2.1.1 subtree
    ]
    patch_transport(snmp_module, monkeypatch, rounds)
    rows, err = asyncio.run(snmp_module.walk_subtree("h", 161, object(), "1.3.6.1.2.1.1", 1, 0, 5000, False))
    assert err is None
    assert [o for o, _ in rows] == ["1.3.6.1.2.1.1.1.0"]


def test_walk_stops_on_non_increasing_oid(snmp_module, monkeypatch):
    # A buggy/hostile agent repeating the same OID must not loop forever.
    rounds = [
        [(FakeOID("1.3.6.1.2.1.1.1.0"), FakeVal("a"))],
        [(FakeOID("1.3.6.1.2.1.1.1.0"), FakeVal("a-again"))],  # not strictly increasing
    ]
    patch_transport(snmp_module, monkeypatch, rounds)
    rows, err = asyncio.run(snmp_module.walk_subtree("h", 161, object(), "1.3.6.1.2.1.1", 1, 0, 5000, False))
    assert err is None
    assert len(rows) == 1


def test_walk_stops_on_end_of_mib(snmp_module, monkeypatch):
    rounds = [
        [(FakeOID("1.3.6.1.2.1.1.1.0"), FakeVal("a"))],
        [(FakeOID("1.3.6.1.2.1.1.2.0"), EndOfMibView())],
    ]
    patch_transport(snmp_module, monkeypatch, rounds)
    rows, err = asyncio.run(snmp_module.walk_subtree("h", 161, object(), "1.3.6.1.2.1.1", 1, 0, 5000, False))
    assert err is None
    assert len(rows) == 1


def test_walk_respects_max_rows(snmp_module, monkeypatch):
    # Each round returns one strictly-increasing in-subtree row; cap at 3.
    rounds = [[(FakeOID(f"1.3.6.1.2.1.1.1.{i}"), FakeVal(str(i)))] for i in range(100)]
    patch_transport(snmp_module, monkeypatch, rounds)
    rows, err = asyncio.run(snmp_module.walk_subtree("h", 161, object(), "1.3.6.1.2.1.1", 1, 0, 3, False))
    assert err is None
    assert len(rows) == 3


# ======================================================================== #
# Targeted regression tests for the seven review findings.
# ======================================================================== #


class FakeLogger:
    """Collects log lines per level so assertions can inspect what was emitted."""

    def __init__(self):
        self.msgs = {"success": [], "fail": [], "highlight": [], "display": [], "debug": []}

    def _record(self, level):
        return lambda m, *a, **k: self.msgs[level].append(str(m))

    def __getattr__(self, name):
        if name in ("success", "fail", "highlight", "display", "debug"):
            return self._record(name)
        raise AttributeError(name)


def make_snmp(snmp_module, db=None, **argkw):
    """A bare snmp instance (no base connection __init__) wired for unit testing."""
    inst = snmp_module.snmp.__new__(snmp_module.snmp)
    defaults = {
        "cred_id": [], "community": None, "brute": False, "snmp_version": None,
        "username": None, "v3_enum": None, "priv_key": None, "no_secret_scan": False,
        "continue_on_success": False, "auth_protocol": "SHA", "priv_protocol": "AES",
    }
    defaults.update(argkw)
    inst.args = SimpleNamespace(**defaults)
    inst.db = db
    inst.logger = FakeLogger()
    inst.host = "127.0.0.1"
    inst.port = 161
    inst.timeout = 1
    inst.retries = 0
    inst.snmp_version = None
    inst.auth_data = None
    inst.cred_label = ""
    inst.banner = ""
    inst.detected = {"1": False, "2c": False, "3": False}
    inst.mark_pwned = lambda: "(Pwn3d!)"
    inst.inc_failed_login = lambda *a, **k: None
    inst.over_fail_limit = lambda *a, **k: False
    return inst


@pytest.fixture
def snmp_db(tmp_path):
    """A freshly initialised SNMP database backed by a temp sqlite file."""
    from nxc.protocols.snmp.database import database
    engine = create_engine(f"sqlite:///{tmp_path / 'snmp.db'}")
    database.db_schema(engine)
    db = database(engine)
    yield db
    db.shutdown_db()


def called_names(func):
    """Set of simple names of every function/method called inside func's body."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(func)))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            target = node.func
            if isinstance(target, ast.Name):
                names.add(target.id)
            elif isinstance(target, ast.Attribute):
                names.add(target.attr)
    return names


# --- Finding 1: no reintroduced file-header docstrings ---------------------


@pytest.mark.parametrize("rel", [
    "nxc/protocols/snmp.py",
    "nxc/protocols/snmp/snmp_secrets.py",
    "nxc/protocols/snmp/database.py",
    "nxc/protocols/snmp/db_navigator.py",
    "nxc/protocols/snmp/proto_args.py",
    "tests/test_snmp.py",
])
def test_no_file_header_docstring(rel):
    with open(join(REPO_ROOT, rel), encoding="utf-8") as fh:
        src = fh.read()
    assert ast.get_docstring(ast.parse(src)) is None, f"{rel} has a file-header docstring"


# --- Finding 3: underscore-prefixed helpers/methods renamed ----------------


def test_module_helpers_renamed(snmp_module):
    for new in ("get_oid", "set_oid", "walk_subtree", "probe_v3_engine"):
        assert callable(getattr(snmp_module, new, None)), f"missing {new}"
    for old in ("_get", "_set", "_walk", "_probe_v3_engine", "_cb"):
        assert not hasattr(snmp_module, old), f"old name {old} still present"


def test_class_methods_renamed(snmp_module):
    cls = snmp_module.snmp
    for new in ("effective_version", "login_v12c", "login_v3", "v3_priv_stage",
                "communities", "link_cred", "check_write", "secret_scan",
                "walk_and_print", "stored_creds", "try_v3_stored"):
        assert callable(getattr(cls, new, None)), f"missing method {new}"
    for old in ("_effective_version", "_login_v12c", "_login_v3", "_v3_priv_stage",
                "_communities", "_link_cred", "_check_write", "_secret_scan", "_walk_and_print"):
        assert not hasattr(cls, old), f"old method {old} still present"
    # No single-underscore (non-dunder) callable defined on the class itself.
    own = [n for n, v in vars(cls).items() if callable(v)]
    assert [n for n in own if n.startswith("_") and not n.startswith("__")] == []


def test_db_navigator_cred_label_renamed():
    from nxc.protocols.snmp import db_navigator
    assert callable(getattr(db_navigator, "cred_label", None))
    assert not hasattr(db_navigator, "_cred_label")
    # columns: id, credtype, community, username, auth, priv, seclevel, pass, privpass
    v3_row = (1, "v3", None, "bob", "MD5", "AES", "authPriv", "authpass", "privpass")
    label = db_navigator.cred_label(v3_row)
    assert "pass=authpass" in label
    assert "privpass=privpass" in label
    community_row = (2, "community", "public", None, None, None, None, None, None)
    assert db_navigator.cred_label(community_row) == "public"


# --- Finding 4: setup probes v3 only; community probe lives in login -------


def test_setup_only_probes_v3(snmp_module):
    setup = called_names(snmp_module.snmp.create_conn_obj)
    assert "probe_v3_engine" in setup
    for not_in_setup in ("build_community", "get_oid", "login_v12c", "communities"):
        assert not_in_setup not in setup, f"{not_in_setup} must not run in create_conn_obj"


def test_community_probe_lives_in_login(snmp_module):
    login = called_names(snmp_module.snmp.login_v12c)
    for in_login in ("communities", "build_community", "get_oid"):
        assert in_login in login, f"{in_login} should run in login_v12c"
    assert "probe_v3_engine" not in login  # the engine probe is setup-only


# --- Finding 5: raw match kept; masked only at render via process_secret ---


def test_secret_scan_audit_off_shows_raw(snmp_module, monkeypatch):
    import nxc.config as cfg
    monkeypatch.setattr(cfg, "audit_mode", False)
    inst = make_snmp(snmp_module)
    inst.secret_scan("GET sysContact", "contact password=Sup3rS3cret!")
    hits = inst.logger.msgs["highlight"]
    assert any("Sup3rS3cret!" in h for h in hits), "raw secret should be shown when audit mode off"


def test_secret_scan_audit_on_masks(snmp_module, monkeypatch):
    import nxc.config as cfg
    monkeypatch.setattr(cfg, "audit_mode", "*")
    monkeypatch.setattr(cfg, "reveal_chars_of_pwd", 0)
    inst = make_snmp(snmp_module)
    inst.secret_scan("GET sysContact", "contact password=Sup3rS3cret!")
    hits = inst.logger.msgs["highlight"]
    assert hits, "a secret should still be detected under audit mode"
    assert all("Sup3rS3cret!" not in h for h in hits), "raw secret must never be shown when audit mode on"
    assert any("*" in h for h in hits)


def test_secret_scan_disabled_emits_nothing(snmp_module):
    inst = make_snmp(snmp_module, no_secret_scan=True)
    inst.secret_scan("GET sysContact", "password=Sup3rS3cret!")
    assert inst.logger.msgs["highlight"] == []


# --- Finding 6: -id stored credential is actually used ---------------------


def test_stored_creds_selects_exact_id(snmp_module, snmp_db):
    snmp_db.add_credential("community", community="public")
    c2 = snmp_db.add_credential("community", community="private")
    inst = make_snmp(snmp_module, snmp_db, cred_id=[c2])
    rows = inst.stored_creds()
    assert [r.id for r in rows] == [c2]
    assert rows[0].community == "private"


def test_stored_creds_bad_id_returns_nothing(snmp_module, snmp_db):
    # get_credentials() falls back to returning ALL rows for an invalid id;
    # stored_creds must still select nothing so there is no silent wrong-cred use.
    snmp_db.add_credential("community", community="public")
    inst = make_snmp(snmp_module, snmp_db, cred_id=[99999])
    assert inst.stored_creds() == []


def test_stored_community_used_not_public_fallback(snmp_module, snmp_db):
    cid = snmp_db.add_credential("community", community="s3cretRW")
    inst = make_snmp(snmp_module, snmp_db, cred_id=[cid])
    comms = inst.communities()
    assert comms[0] == "s3cretRW"       # stored cred drives the probe...
    assert "public" not in comms        # ...instead of the public fallback


def test_stored_v3_sets_effective_version_3(snmp_module, snmp_db):
    cid = snmp_db.add_credential("v3", username="v3user", security_level="noAuthNoPriv")
    inst = make_snmp(snmp_module, snmp_db, cred_id=[cid])
    assert inst.effective_version() == "3"


def test_try_v3_stored_uses_credential_on_success(snmp_module, snmp_db, monkeypatch):
    snmp_db.add_host("127.0.0.1", 161, version="3")
    cid = snmp_db.add_credential(
        "v3", username="v3full", auth_protocol="SHA", priv_protocol="AES",
        security_level="authPriv", password="authpass123", priv_password="privpass123",
    )
    cred = snmp_db.get_credentials(cid)[0]

    captured = {}

    async def fake_get_oid(*args, **kwargs):
        await asyncio.sleep(0)
        captured["auth"] = args[2]
        return None, FakeVal("ok")

    monkeypatch.setattr(snmp_module, "get_oid", fake_get_oid)

    inst = make_snmp(snmp_module, snmp_db)
    assert inst.try_v3_stored(cred) is True
    assert inst.snmp_version == "3"
    assert inst.cred_label == "v3full"
    # the USM used for the request was built from the stored row, not "public".
    assert captured["auth"].securityName == "v3full"
    host_id = snmp_db.get_hosts("127.0.0.1")[0].id
    assert snmp_db.get_loggedin_relations(cid, host_id), "a loggedin relation should be recorded"


def test_try_v3_stored_failure_reports_and_no_link(snmp_module, snmp_db, monkeypatch):
    snmp_db.add_host("127.0.0.1", 161, version="3")
    cid = snmp_db.add_credential("v3", username="nope", security_level="authNoPriv", password="bad")
    cred = snmp_db.get_credentials(cid)[0]

    async def fake_get_oid(*args, **kwargs):
        await asyncio.sleep(0)
        return "Unknown USM user", None

    monkeypatch.setattr(snmp_module, "get_oid", fake_get_oid)

    inst = make_snmp(snmp_module, snmp_db)
    assert inst.try_v3_stored(cred) is False
    assert inst.logger.msgs["fail"], "a failure should be reported"
    host_id = snmp_db.get_hosts("127.0.0.1")[0].id
    assert not snmp_db.get_loggedin_relations(cid, host_id), "no relation on failed login"


# --- Finding 7: v3 passphrases persisted; distinct keys not merged ---------


def test_v3_authnopriv_passphrase_persists(snmp_db):
    cid = snmp_db.add_credential(
        "v3", username="v3authonly", auth_protocol="MD5",
        security_level="authNoPriv", password="authonlypass1",
    )
    row = snmp_db.get_credentials(cid)[0]
    assert row.credtype == "v3"
    assert row.username == "v3authonly"
    assert row.password == "authonlypass1"
    assert row.priv_password is None


def test_v3_authpriv_passphrases_persist(snmp_db):
    cid = snmp_db.add_credential(
        "v3", username="v3full", auth_protocol="SHA", priv_protocol="AES",
        security_level="authPriv", password="authpass123", priv_password="privpass123",
    )
    row = snmp_db.get_credentials(cid)[0]
    assert row.password == "authpass123"
    assert row.priv_password == "privpass123"


def test_credentials_not_collapsed_by_passphrase(snmp_db):
    # Same user + same protocol but different passphrases must stay distinct.
    a = snmp_db.add_credential("v3", username="bob", auth_protocol="MD5", security_level="authNoPriv", password="p1")
    b = snmp_db.add_credential("v3", username="bob", auth_protocol="MD5", security_level="authNoPriv", password="p2")
    assert a != b
    # An identical re-add is idempotent (returns the existing id).
    a_again = snmp_db.add_credential("v3", username="bob", auth_protocol="MD5", security_level="authNoPriv", password="p1")
    assert a_again == a
    rows = {r.id: r.password for r in snmp_db.get_credentials()}
    assert rows[a] == "p1"
    assert rows[b] == "p2"

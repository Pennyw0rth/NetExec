"""Tests for the helpers used by the gpos module (nxc/helpers/ldap.py, nxc/helpers/smb.py, smb.download_folder)."""

from importlib.util import module_from_spec, spec_from_file_location
from os.path import dirname, join
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from nxc.helpers import ldap as ldap_helper
from nxc.helpers import smb as smb_helper


@pytest.fixture(scope="module")
def smb_class():
    smb_path = join(dirname(dirname(__file__)), "nxc", "protocols", "smb.py")
    spec = spec_from_file_location("protocol", smb_path)
    assert spec is not None
    assert spec.loader is not None
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.smb


def make_connection(**overrides):
    values = {
        "host": "10.0.0.1",
        "remoteName": "dc01.corp.local",
        "domain": "corp.local",
        "username": "user",
        "password": "pass",
        "lmhash": "",
        "nthash": "",
        "aesKey": "",
        "kdcHost": "10.0.0.1",
        "kerberos": False,
        "use_kcache": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_parse_ldap_timestamp_converts_generalized_time():
    assert ldap_helper.parse_ldap_timestamp("20240603160917.0Z") == "2024-06-03 16:09:17 UTC"


def test_parse_ldap_timestamp_logs_and_returns_input_on_failure():
    with patch.object(ldap_helper, "nxc_logger") as logger:
        assert ldap_helper.parse_ldap_timestamp("not-a-timestamp") == "not-a-timestamp"
    logger.debug.assert_called_once()
    assert "not-a-timestamp" in logger.debug.call_args.args[0]


def test_connect_to_ldap_uses_ntlm_login():
    with patch.object(ldap_helper.ldap_impacket, "LDAPConnection") as ldap_class:
        result = ldap_helper.connect_to_ldap(make_connection(), "DC=corp,DC=local")
    ldap_class.assert_called_once_with(url="ldap://dc01.corp.local", baseDN="DC=corp,DC=local", dstIp="10.0.0.1")
    ldap_connection = ldap_class.return_value
    assert result is ldap_connection
    ldap_connection.login.assert_called_once_with(user="user", password="pass", domain="corp.local", lmhash="", nthash="")
    ldap_connection.kerberosLogin.assert_not_called()


def test_connect_to_ldap_uses_kerberos_login():
    connection = make_connection(kerberos=True, password=None, aesKey=None, use_kcache=True)
    with patch.object(ldap_helper.ldap_impacket, "LDAPConnection") as ldap_class:
        ldap_helper.connect_to_ldap(connection)
    ldap_connection = ldap_class.return_value
    ldap_connection.kerberosLogin.assert_called_once_with("user", "", "corp.local", "", "", "", kdcHost="10.0.0.1", useCache=True)
    ldap_connection.login.assert_not_called()


def test_query_ldap_gpos_maps_results_by_guid():
    entries = [{
        "cn": "{31b2f340-016d-11d2-945f-00c04fb984f9}",
        "displayName": "Default Domain Policy",
        "gPCFileSysPath": r"\\corp.local\sysvol\corp.local\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}",
        "versionNumber": "3",
        "whenCreated": "20240603160917.0Z",
        "whenChanged": "20240604160917.0Z",
    }]
    with patch.object(ldap_helper, "connect_to_ldap") as connect, patch.object(ldap_helper, "parse_result_attributes", return_value=entries):
        gpo_map = ldap_helper.query_ldap_gpos(make_connection(), MagicMock())
    assert gpo_map is not None
    connect.return_value.search.assert_called_once()
    assert connect.return_value.search.call_args.kwargs["searchBase"] == "CN=Policies,CN=System,DC=corp,DC=local"
    assert gpo_map["{31B2F340-016D-11D2-945F-00C04FB984F9}"]["displayName"] == "Default Domain Policy"
    assert gpo_map["{31B2F340-016D-11D2-945F-00C04FB984F9}"]["versionNumber"] == "3"


def test_query_ldap_gpos_returns_none_when_bind_fails():
    logger = MagicMock()
    with patch.object(ldap_helper, "connect_to_ldap", side_effect=Exception("invalidCredentials")):
        assert ldap_helper.query_ldap_gpos(make_connection(), logger) is None
    assert "invalidCredentials" in logger.debug.call_args.args[0]


def test_get_share_security_descriptor_uses_nxc_rpc_connection():
    connection = make_connection()
    with (
        patch.object(smb_helper, "NXCRPCConnection") as rpc_class,
        patch.object(smb_helper.srvs, "hNetrpGetFileSecurity", return_value=b"raw") as get_security,
        patch.object(smb_helper.ldaptypes, "SR_SECURITY_DESCRIPTOR") as descriptor,
    ):
        rpc = rpc_class.return_value.__enter__.return_value
        result = smb_helper.get_share_security_descriptor(connection, "SYSVOL", "corp.local/Policies/{GUID}")
    rpc_class.assert_called_once_with(connection)
    rpc.connect.assert_called_once_with(r"\srvsvc", smb_helper.srvs.MSRPC_UUID_SRVS)
    assert get_security.call_args.args[:3] == (rpc.connect.return_value, "SYSVOL\x00", "\\corp.local\\Policies\\{GUID}\x00")
    descriptor.assert_called_once_with(b"raw")
    assert result is descriptor.return_value


def test_get_share_security_descriptor_closes_rpc_connection_on_error():
    with (
        patch.object(smb_helper, "NXCRPCConnection") as rpc_class,
        patch.object(smb_helper.srvs, "hNetrpGetFileSecurity", side_effect=Exception("STATUS_ACCESS_DENIED")),
        pytest.raises(Exception, match="STATUS_ACCESS_DENIED"),
    ):
        smb_helper.get_share_security_descriptor(make_connection(), "SYSVOL", "corp.local\\Policies\\{GUID}")
    rpc_class.return_value.__exit__.assert_called_once()


def make_smb_instance(smb_class):
    file_item = MagicMock()
    file_item.get_longname.return_value = "GPT.INI"
    file_item.is_directory.return_value = False
    instance = smb_class.__new__(smb_class)
    instance.logger = MagicMock()
    instance.hostname = "DC01"
    instance.args = SimpleNamespace(share="C$", append_host=False)
    instance.conn = MagicMock()
    instance.conn.listPath.return_value = [file_item]
    return instance


def test_download_folder_uses_share_argument(smb_class, tmp_path):
    instance = make_smb_instance(smb_class)
    instance.download_folder("corp.local\\Policies\\{GUID}", str(tmp_path), silent=True, share="SYSVOL")
    assert instance.conn.listPath.call_args.args[0] == "SYSVOL"
    assert instance.conn.getFile.call_args.args[:2] == ("SYSVOL", "corp.local\\Policies\\{GUID}\\GPT.INI")
    assert instance.args.share == "C$"


def test_download_folder_defaults_to_share_from_arguments(smb_class, tmp_path):
    instance = make_smb_instance(smb_class)
    instance.download_folder("corp.local\\Policies\\{GUID}", str(tmp_path), silent=True)
    assert instance.conn.listPath.call_args.args[0] == "C$"
    assert instance.conn.getFile.call_args.args[0] == "C$"

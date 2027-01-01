"""Tests for the helpers used by the gpos module (nxc/helpers/ldap.py, nxc/helpers/smb.py, smb.download_folder)."""

from importlib.util import module_from_spec, spec_from_file_location
from os.path import dirname, join
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from impacket.dcerpc.v5.rpcrt import DCERPCException
from impacket.smbconnection import SessionError

from nxc.helpers import ldap as ldap_helper
from nxc.helpers import smb as smb_helper
from nxc.modules import gpos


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
        "targetDomain": "corp.local",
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
        result = ldap_helper.connect_to_ldap(make_connection())
    ldap_class.assert_called_once_with(url="ldap://dc01.corp.local", dstIp="10.0.0.1")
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
    root_dse = [{"defaultNamingContext": "DC=corp,DC=local"}]
    # The credential domain is not the domain of the target, so the base DN must come from the root DSE
    connection = make_connection(domain="OTHER")
    with patch.object(ldap_helper, "connect_to_ldap") as connect, patch.object(ldap_helper, "parse_result_attributes", side_effect=[root_dse, entries]):
        gpo_map = ldap_helper.query_ldap_gpos(connection, MagicMock())
    assert gpo_map is not None
    search = connect.return_value.search
    assert search.call_count == 2
    assert search.call_args.kwargs["searchBase"] == "CN=Policies,CN=System,DC=corp,DC=local"
    assert len(search.call_args.kwargs["searchControls"]) == 1
    connect.return_value.close.assert_called_once()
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


def test_download_folder_returns_true_when_all_files_are_downloaded(smb_class, tmp_path):
    instance = make_smb_instance(smb_class)
    assert instance.download_folder("corp.local\\Policies\\{GUID}", str(tmp_path), silent=True, share="SYSVOL") is True


def test_download_folder_returns_false_when_a_file_fails(smb_class, tmp_path):
    instance = make_smb_instance(smb_class)
    instance.conn.getFile.side_effect = Exception("STATUS_ACCESS_DENIED")
    assert instance.download_folder("corp.local\\Policies\\{GUID}", str(tmp_path), silent=True, share="SYSVOL") is False
    instance.logger.fail.assert_not_called()


def test_download_folder_returns_false_when_listing_fails(smb_class, tmp_path):
    instance = make_smb_instance(smb_class)
    instance.conn.listPath.side_effect = SessionError(0xC0000022)
    assert instance.download_folder("corp.local\\Policies\\{GUID}", str(tmp_path), silent=True, share="SYSVOL") is False


GPO_GUIDS = ["{31B2F340-016D-11D2-945F-00C04FB984F9}", "{6AC1786C-016F-11D2-945F-00C04FB984F9}"]


def make_gpos_run(tmp_path, options, **connection_overrides):
    """Return a configured gpos module, a context and a connection that lists two GPO folders on SYSVOL."""
    items = []
    for name in GPO_GUIDS:
        item = MagicMock()
        item.get_longname.return_value = name
        item.is_directory.return_value = True
        items.append(item)
    connection = make_connection(conn=MagicMock(), download_folder=MagicMock(return_value=True), **connection_overrides)
    connection.conn.listPath.return_value = items
    context = MagicMock()
    module = gpos.NXCModule()
    module.options(context, {"DEST": str(tmp_path / "dest"), **options})
    return module, context, connection


def run_gpos(tmp_path, module, context, connection):
    with patch.object(gpos, "query_ldap_gpos", return_value=None), patch.object(gpos, "NXC_PATH", str(tmp_path / "nxc")):
        module.on_login(context, connection)


def test_gpos_uses_target_domain_and_separates_downloads_by_domain(tmp_path):
    module, context, connection = make_gpos_run(tmp_path, {}, domain="OTHER")
    run_gpos(tmp_path, module, context, connection)
    assert connection.conn.listPath.call_args.args == ("SYSVOL", "corp.local\\Policies\\*")
    first_call = connection.download_folder.call_args_list[0]
    assert first_call.args == (f"corp.local\\Policies\\{GPO_GUIDS[0]}", tmp_path / "dest" / "corp.local" / GPO_GUIDS[0])
    assert first_call.kwargs == {"recursive": True, "silent": True, "share": "SYSVOL"}
    assert (tmp_path / "nxc" / "modules" / "gpos" / "corp.local" / "10.0.0.1" / "gpos.json").is_file()


def test_gpos_reports_incomplete_download(tmp_path):
    module, context, connection = make_gpos_run(tmp_path, {})
    connection.download_folder.side_effect = [False, True]
    run_gpos(tmp_path, module, context, connection)
    assert context.log.fail.call_count == 1
    assert GPO_GUIDS[0] in context.log.fail.call_args.args[0]
    success_messages = [call.args[0] for call in context.log.success.call_args_list]
    assert not any(GPO_GUIDS[0] in message and "downloaded" in message for message in success_messages)
    assert any(GPO_GUIDS[1] in message and "downloaded" in message for message in success_messages)


def test_gpos_stops_when_sysvol_cannot_be_listed(tmp_path):
    module, context, connection = make_gpos_run(tmp_path, {})
    connection.conn.listPath.side_effect = SessionError(0xC00000CC)
    with patch.object(gpos, "query_ldap_gpos") as query:
        module.on_login(context, connection)
    context.log.fail.assert_called_once()
    query.assert_not_called()
    connection.download_folder.assert_not_called()


def test_gpos_permission_error_on_one_gpo_does_not_stop_the_others(tmp_path):
    module, context, connection = make_gpos_run(tmp_path, {"LIST_PERMISSIONS": "True", "DOWNLOAD": "False"})
    parsed = {"owner": {"sid": "", "name": ""}, "group": {"sid": "", "name": ""}, "aces": []}
    with (
        patch.object(gpos, "LSAQuery") as lsa_class,
        patch.object(gpos, "get_share_security_descriptor", side_effect=[DCERPCException("rpc_s_access_denied"), MagicMock()]) as get_descriptor,
        patch.object(gpos, "parse_dacl_aces", return_value=parsed) as parse,
    ):
        run_gpos(tmp_path, module, context, connection)
    lsa_class.assert_called_once()
    lsa_class.return_value.dce.disconnect.assert_called_once()
    assert get_descriptor.call_count == 2
    parse.assert_called_once()
    assert context.log.fail.call_count == 1
    assert GPO_GUIDS[0] in context.log.fail.call_args.args[0]
    assert context.log.success.call_args.args[0] == "GPOs Found: 2"


def test_gpos_sanitizes_server_supplied_domain_in_local_paths(tmp_path):
    module, context, connection = make_gpos_run(tmp_path, {}, targetDomain="..\\../../evil")
    run_gpos(tmp_path, module, context, connection)
    # The remote path keeps the name the server reported, the local paths must stay in their base folders
    assert connection.conn.listPath.call_args.args == ("SYSVOL", "..\\../../evil\\Policies\\*")
    download_dest = connection.download_folder.call_args_list[0].args[1]
    assert download_dest == tmp_path / "dest" / ".._.._.._evil" / GPO_GUIDS[0]
    assert (tmp_path / "nxc" / "modules" / "gpos" / ".._.._.._evil" / "10.0.0.1" / "gpos.json").is_file()
    assert not (tmp_path / "evil").exists()


def test_gpos_resolves_well_known_sids_without_lsa_lookup(tmp_path):
    module, context, connection = make_gpos_run(tmp_path, {"LIST_PERMISSIONS": "True", "DOWNLOAD": "False", "NAME": "Unknown"})
    resolved = []

    def parse(sd, sid_resolver):
        resolved.extend([sid_resolver("S-1-5-18"), sid_resolver("S-1-5-21-1-2-3-1104")])
        return {"owner": {"sid": "", "name": ""}, "group": {"sid": "", "name": ""}, "aces": []}

    with patch.object(gpos, "LSAQuery") as lsa_class, patch.object(gpos, "get_share_security_descriptor"), patch.object(gpos, "parse_dacl_aces", side_effect=parse):
        lsa_class.return_value.lookup_sids.return_value = ["CORP\\alice"]
        run_gpos(tmp_path, module, context, connection)
    assert resolved[:2] == ["Local System", "CORP\\alice"]
    assert all(call.args == (["S-1-5-21-1-2-3-1104"],) for call in lsa_class.return_value.lookup_sids.call_args_list)


def test_gpos_all_props_shows_ldap_properties(tmp_path):
    module, context, connection = make_gpos_run(tmp_path, {"ALL_PROPS": "True", "DOWNLOAD": "False"})
    ldap_map = {
        GPO_GUIDS[0]: {
            "displayName": "Default Domain Policy",
            "gPCFileSysPath": "\\\\corp.local\\sysvol\\corp.local\\Policies\\" + GPO_GUIDS[0],
            "versionNumber": "3",
            "whenCreated": "20240603160917.0Z",
            "whenChanged": "20240604160917.0Z",
        }
    }
    with patch.object(gpos, "query_ldap_gpos", return_value=ldap_map), patch.object(gpos, "NXC_PATH", str(tmp_path / "nxc")):
        module.on_login(context, connection)
    highlights = [call.args[0] for call in context.log.highlight.call_args_list]
    assert "Version: 3" in highlights
    assert "Created: 2024-06-03 16:09:17 UTC" in highlights
    assert "gPCFileSysPath: \\\\corp.local\\sysvol\\corp.local\\Policies\\" + GPO_GUIDS[0] in highlights

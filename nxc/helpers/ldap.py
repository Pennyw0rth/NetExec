from datetime import UTC, datetime
from impacket.ldap import ldap as ldap_impacket
from impacket.ldap import ldapasn1 as ldapasn1_impacket
from nxc.logger import nxc_logger
from nxc.parsers.ldap_results import parse_result_attributes


def parse_ldap_timestamp(ts):
    """Convert LDAP generalized time (e.g., '20240603160917.0Z')
    to a human-readable string
    """
    if not ts:
        return ""
    try:
        cleaned = ts.replace(".0Z", "").replace("Z", "")
        dt = datetime.strptime(cleaned, "%Y%m%d%H%M%S").replace(tzinfo=UTC)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, TypeError) as e:
        nxc_logger.debug(f"Could not convert LDAP timestamp '{ts}': {e}")
        return ts


def connect_to_ldap(connection, base_dn=""):
    """Open an LDAP connection to the target with the credentials of the current connection.

    Args:
        connection: An NXC connection object with host, remoteName, username, password, etc.
        base_dn: Optional base DN for the LDAP connection.

    Returns:
        An authenticated impacket LDAPConnection.
    """
    ldap_connection = ldap_impacket.LDAPConnection(url=f"ldap://{connection.remoteName}", baseDN=base_dn, dstIp=connection.host)
    if connection.kerberos:
        ldap_connection.kerberosLogin(
            connection.username,
            connection.password or "",
            connection.domain,
            connection.lmhash,
            connection.nthash,
            connection.aesKey or "",
            kdcHost=connection.kdcHost,
            useCache=bool(connection.use_kcache),
        )
    else:
        ldap_connection.login(
            user=connection.username,
            password=connection.password or "",
            domain=connection.domain,
            lmhash=connection.lmhash,
            nthash=connection.nthash,
        )
    return ldap_connection


def query_ldap_gpos(connection, logger):
    """Query LDAP for GPO metadata
    Returns dict of {GUID: {displayName, ...}} or None on failure

    This function is standalone so it can be reused by other modules
    (e.g., a future list_gpos LDAP module)
    """
    search_filter = "(objectClass=groupPolicyContainer)"
    attributes = ["cn", "displayName", "gPCFileSysPath", "versionNumber", "whenCreated", "whenChanged"]

    try:
        logger.debug(f"Connecting to LDAP at ldap://{connection.remoteName} for GPO metadata")
        ldap_connection = connect_to_ldap(connection)
        root_dse = ldap_connection.search(scope=ldapasn1_impacket.Scope("baseObject"), attributes=["defaultNamingContext"], sizeLimit=0)
        base_dn = parse_result_attributes(root_dse)[0]["defaultNamingContext"]

        search_base = f"CN=Policies,CN=System,{base_dn}"
        logger.debug(f"Searching LDAP: base={search_base}, filter={search_filter}")
        resp = ldap_connection.search(
            searchFilter=search_filter,
            attributes=attributes,
            searchBase=search_base,
            sizeLimit=0,
            searchControls=[ldapasn1_impacket.SimplePagedResultsControl(criticality=True, size=1000)],
        )

        gpo_map = {}
        for attrs in parse_result_attributes(resp):
            guid = attrs.get("cn", "").upper()
            if guid:
                if not guid.startswith("{"):
                    guid = f"{{{guid}}}"
                gpo_map[guid] = {
                    "displayName": attrs.get("displayName", "Unknown"),
                    "gPCFileSysPath": attrs.get("gPCFileSysPath", ""),
                    "versionNumber": attrs.get("versionNumber", "0"),
                    "whenCreated": attrs.get("whenCreated", ""),
                    "whenChanged": attrs.get("whenChanged", ""),
                }

        logger.debug(f"LDAP returned {len(gpo_map)} GPOs")
        return gpo_map

    except Exception as e:
        logger.debug(f"LDAP GPO query failed: {e}")
        return None

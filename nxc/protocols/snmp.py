import asyncio
import contextlib

from nxc.config import process_secret
from nxc.connection import connection
from nxc.helpers.misc import decode_text, parse_argument
from nxc.logger import NXCAdapter
from nxc.protocols.snmp.snmp_secrets import scan_value, oid_label, oid_is_sensitive

from pysnmp.hlapi.v3arch.asyncio import (
    SnmpEngine, CommunityData, UsmUserData, UdpTransportTarget, ContextData,
    ObjectType, ObjectIdentity, OctetString, Integer, Unsigned32,
    get_cmd, set_cmd, next_cmd, bulk_cmd,
    usmNoAuthProtocol, usmNoPrivProtocol,
    usmHMACMD5AuthProtocol, usmHMACSHAAuthProtocol, usmHMAC128SHA224AuthProtocol, usmHMAC192SHA256AuthProtocol,
    usmDESPrivProtocol, usmAesCfb128Protocol, usmAesCfb192Protocol, usmAesCfb256Protocol,
)

# --------------------------------------------------------------------------- #
# Well-known OIDs
# --------------------------------------------------------------------------- #
OID = {
    "sysDescr": "1.3.6.1.2.1.1.1.0",
    "sysObjectID": "1.3.6.1.2.1.1.2.0",
    "sysUpTime": "1.3.6.1.2.1.1.3.0",
    "sysContact": "1.3.6.1.2.1.1.4.0",
    "sysName": "1.3.6.1.2.1.1.5.0",
    "sysLocation": "1.3.6.1.2.1.1.6.0",
    "sysServices": "1.3.6.1.2.1.1.7.0",
    "system": "1.3.6.1.2.1.1",
    "ifDescr": "1.3.6.1.2.1.2.2.1.2",
    "ifTable": "1.3.6.1.2.1.2.2.1",
    "ipAddrTable": "1.3.6.1.2.1.4.20.1",
    "ipRouteTable": "1.3.6.1.2.1.4.21.1",
    "ipNetToMediaTable": "1.3.6.1.2.1.4.22.1",
    "tcpConnTable": "1.3.6.1.2.1.6.13.1",
    "udpTable": "1.3.6.1.2.1.7.5.1",
    "hrSWRunName": "1.3.6.1.2.1.25.4.2.1.2",
    "hrSWInstalledName": "1.3.6.1.2.1.25.6.3.1.2",
    "hrStorageDescr": "1.3.6.1.2.1.25.2.3.1.3",
    "lanmgrUserName": "1.3.6.1.4.1.77.1.2.25.1.1",
    "nsExtendConfigCommand": "1.3.6.1.4.1.8072.1.3.2.1.2",
    "nsExtendOutput1Line": "1.3.6.1.4.1.8072.1.3.2.3.1.1",
    "extNames": "1.3.6.1.4.1.2021.8.1.2",
    "extCommand": "1.3.6.1.4.1.2021.8.1.3",
    "extOutput": "1.3.6.1.4.1.2021.8.1.101",
}

# Default community wordlist - the usual suspects across pentests/CTFs.
DEFAULT_COMMUNITIES = [
    "public", "private", "community", "manager", "admin", "cisco",
    "default", "write", "read", "security", "snmpd", "snmp", "all",
    "monitor", "internal", "access", "guest", "test",
]

AUTH_PROTOCOLS = {
    "MD5": usmHMACMD5AuthProtocol,
    "SHA": usmHMACSHAAuthProtocol,
    "SHA224": usmHMAC128SHA224AuthProtocol,
    "SHA256": usmHMAC192SHA256AuthProtocol,
}
PRIV_PROTOCOLS = {
    "DES": usmDESPrivProtocol,
    "AES": usmAesCfb128Protocol,
    "AES192": usmAesCfb192Protocol,
    "AES256": usmAesCfb256Protocol,
}

# IANA enterprise number -> vendor guess (decoded from a v3 engineID).
ENTERPRISE_VENDORS = {
    8072: "Net-SNMP", 2021: "UCD-SNMP (legacy Net-SNMP)", 311: "Microsoft (Windows SNMP)",
    9: "Cisco", 2636: "Juniper", 789: "NetApp", 171: "D-Link", 4526: "Netgear",
    43: "3Com", 674: "Dell", 11: "Hewlett-Packard", 232: "HP (Compaq)",
}


# --------------------------------------------------------------------------- #
# Low-level SNMP primitives (asyncio, pysnmp hlapi v3arch). Each coroutine is
# driven with asyncio.run() on its own fresh event loop - safe because NetExec
# drives one target per worker thread.
# --------------------------------------------------------------------------- #
def build_community(community, version):
    """CommunityData for v1 (mpModel=0) or v2c (mpModel=1)."""
    return CommunityData(community, mpModel=0 if version == "1" else 1)


def build_usm(user, authkey=None, privkey=None, auth_proto="SHA", priv_proto="AES"):
    """UsmUserData at the right security level for the keys supplied."""
    auth_protocol = AUTH_PROTOCOLS.get((auth_proto or "SHA").upper(), usmHMACSHAAuthProtocol)
    priv_protocol = PRIV_PROTOCOLS.get((priv_proto or "AES").upper(), usmAesCfb128Protocol)
    if authkey and privkey:
        return UsmUserData(user, authkey, privkey, authProtocol=auth_protocol, privProtocol=priv_protocol)
    if authkey:
        return UsmUserData(user, authkey, authProtocol=auth_protocol, privProtocol=usmNoPrivProtocol)
    return UsmUserData(user, authProtocol=usmNoAuthProtocol, privProtocol=usmNoPrivProtocol)


async def get_oid(host, port, auth, oid, timeout, retries):  # ruff: ignore[async-function-with-timeout]
    """Single GET. Returns (error_str_or_None, value_or_None)."""
    engine = SnmpEngine()
    target = await UdpTransportTarget.create((host, port), timeout=timeout, retries=retries)
    try:
        error_indication, error_status, _, var_binds = await get_cmd(
            engine, auth, target, ContextData(), ObjectType(ObjectIdentity(oid))
        )
    except Exception as e:
        return str(e), None
    if error_indication:
        return str(error_indication), None
    if error_status:
        return error_status.prettyPrint(), None
    for _name, val in var_binds:
        return None, val
    return "no response", None


async def set_oid(host, port, auth, oid, value_obj, timeout, retries):  # ruff: ignore[async-function-with-timeout]
    """Single SET. Returns (error_str_or_None, value_or_None)."""
    engine = SnmpEngine()
    target = await UdpTransportTarget.create((host, port), timeout=timeout, retries=retries)
    try:
        error_indication, error_status, _, var_binds = await set_cmd(
            engine, auth, target, ContextData(), ObjectType(ObjectIdentity(oid), value_obj)
        )
    except Exception as e:
        return str(e), None
    if error_indication:
        return str(error_indication), None
    if error_status:
        return error_status.prettyPrint(), None
    for _name, val in var_binds:
        return None, val
    return "no response", None


async def walk_subtree(host, port, auth, base_oid, timeout, retries, max_rows, use_bulk, max_reps=25):  # ruff: ignore[async-function-with-timeout]
    """Walk a subtree with GETNEXT (or GETBULK). Returns (rows, error_or_None).

    Hardened against a hostile/buggy agent: the number of protocol rounds is
    bounded, the row count is hard-capped (max_rows), and the walk stops the
    moment a returned OID leaves the requested subtree, stops strictly
    increasing (loop guard), or is an end-of-MIB/exception marker.
    """
    results = []
    engine = SnmpEngine()
    target = await UdpTransportTarget.create((host, port), timeout=timeout, retries=retries)
    ctx = ContextData()
    base = str(base_oid).lstrip(".")
    current = ObjectType(ObjectIdentity(base_oid))
    last_tuple = None
    rounds = 0
    max_rounds = max_rows + 100

    while len(results) < max_rows and rounds < max_rounds:
        rounds += 1
        try:
            if use_bulk:
                error_indication, error_status, _, var_binds = await bulk_cmd(engine, auth, target, ctx, 0, max_reps, current)
            else:
                error_indication, error_status, _, var_binds = await next_cmd(engine, auth, target, ctx, current)
        except Exception as e:
            return results, str(e)
        if error_indication:
            return results, str(error_indication)
        if error_status:
            return results, error_status.prettyPrint()
        if not var_binds:
            break

        stop = False
        for var_bind in var_binds:
            name, val = var_bind[0], var_bind[1]
            if val.__class__.__name__ in ("EndOfMibView", "NoSuchObject", "NoSuchInstance"):
                stop = True
                break
            oid_str = str(name).lstrip(".")
            if not (oid_str == base or oid_str.startswith(base + ".")):
                stop = True
                break
            try:
                this_tuple = tuple(int(x) for x in oid_str.split("."))
            except ValueError:
                stop = True
                break
            if last_tuple is not None and this_tuple <= last_tuple:
                # Non-increasing OID: agent bug or a deliberate walk-loop; bail out.
                stop = True
                break
            last_tuple = this_tuple
            results.append((oid_str, val))
            if len(results) >= max_rows:
                break
        if stop:
            break
        current = ObjectType(ObjectIdentity(".".join(str(x) for x in last_tuple)))
    return results, None


async def probe_v3_engine(host, port, timeout, retries):  # ruff: ignore[async-function-with-timeout]
    """Unauthenticated SNMPv3 engine discovery via a Report PDU (no creds)."""
    engine = SnmpEngine()
    captured = {}

    def capture(snmp_engine, execpoint, variables, cb_ctx):
        captured.update(variables)

    engine.observer.register_observer(capture, "rfc3414.processIncomingMsg")
    target = await UdpTransportTarget.create((host, port), timeout=timeout, retries=retries)
    auth = UsmUserData("nxc-engine-discovery", authProtocol=usmNoAuthProtocol, privProtocol=usmNoPrivProtocol)
    with contextlib.suppress(Exception):
        await get_cmd(engine, auth, target, ContextData(), ObjectType(ObjectIdentity(OID["sysDescr"])))
    return captured


def pp(val):
    """Best-effort printable rendering of an SNMP value."""
    try:
        return val.prettyPrint()
    except Exception:
        return str(val)


def value_text(val):
    """Decode an OCTET STRING to text for secret scanning (raw bytes, not hex)."""
    if hasattr(val, "asOctets"):
        with contextlib.suppress(Exception):
            return decode_text(val.asOctets())
    return pp(val)


def classify_usm(err, val):
    """Map a USM error/response to a state (shared by v3 enum + brute)."""
    if err is None and val is not None:
        return "success"
    if err is None:
        return "empty_response"
    low = err.lower()
    if "ciphering services not available" in low:
        return "no_priv_crypto"
    if "unknown usm user" in low:
        return "unknown_user"
    if "wrongdigest" in low or "wrong snmp pdu digest" in low:
        return "wrong_auth"
    if "unsupportedsecuritylevel" in low or "unsupported snmp security level" in low:
        return "unsupported_seclevel"
    if "authorizationerror" in low:
        return "need_more_security"
    if "timed out" in low or "timeout" in low:
        return "timeout"
    return f"other:{err}"


class snmp(connection):
    def __init__(self, args, db, host):
        self.protocol = "SNMP"
        self.auth_data = None
        self.cred_label = ""
        self.banner = ""
        self.engine_id = None
        self.vendor = None
        self.snmp_version = None
        self.detected = {"1": False, "2c": False, "3": False}
        self.timeout = getattr(args, "snmp_timeout", 2)
        self.retries = getattr(args, "snmp_retries", 1)
        super().__init__(args, db, host)

    def proto_logger(self):
        self.logger = NXCAdapter(
            extra={
                "protocol": "SNMP",
                "host": self.host,
                "port": self.port,
                "hostname": self.hostname,
            }
        )

    def create_conn_obj(self):
        """Fingerprint the service with unauthenticated SNMPv3 engine discovery.

        Community (v1/v2c) and USM (v3) authentication are attempted in the login
        methods, not here. Return True when there is something to attempt: a v3
        engine answered, a v1/v2c community login will run (the default is the
        "public" community), or explicit v3 users / stored credentials were given.
        """
        captured = asyncio.run(probe_v3_engine(self.host, self.port, min(self.timeout, 2), 0))
        engine_id_obj = captured.get("securityEngineId")
        if engine_id_obj is not None:
            self.detected["3"] = True
            engine_id_bytes = engine_id_obj.asOctets()
            self.engine_id = engine_id_bytes.hex()
            if len(engine_id_bytes) >= 4 and engine_id_bytes[0] & 0x80:
                enterprise_id = int.from_bytes(engine_id_bytes[:4], "big") & 0x7FFFFFFF
                self.vendor = ENTERPRISE_VENDORS.get(enterprise_id, f"enterprise {enterprise_id}")

        return bool(self.detected["3"] or self.effective_version() in ("1", "2c") or self.args.username or self.args.v3_enum or self.args.cred_id)

    def enum_host_info(self):
        versions = ", ".join(v for v in ("1", "2c", "3") if self.detected[v]) or "unknown"
        self.db.add_host(self.host, self.port, version=versions, engineid=self.engine_id, banner=self.banner or None)

    def print_host_info(self):
        versions = "/".join(f"v{v}" for v in ("1", "2c", "3") if self.detected[v]) or "none confirmed"
        line = f"SNMP ({versions})"
        if self.engine_id:
            line += f" engineID:{self.engine_id}"
        if self.vendor:
            line += f" ({self.vendor})"
        self.logger.display(line)
        if self.banner:
            self.logger.display(f"Banner: {self.banner}")

    # ------------------------------------------------------------------ #
    # Login / credential handling
    # ------------------------------------------------------------------ #
    def stored_creds(self):
        """Database credential rows selected with -id (community and/or v3 rows)."""
        rows = []
        for cred_id in self.args.cred_id or []:
            rows.extend(c for c in self.db.get_credentials(cred_id) if str(c.id) == str(cred_id))
        return rows

    def effective_version(self):
        if self.args.snmp_version:
            return self.args.snmp_version
        if self.args.username or self.args.v3_enum or self.args.priv_key:
            return "3"
        if any(cred.credtype == "v3" for cred in self.stored_creds()):
            return "3"
        return "2c"

    def login(self):
        # SNMPv3 username enumeration is a pre-auth technique: run it before any
        # authentication attempt. login() is the first point in the base
        # proto_flow where the module gets control after host info is printed.
        if self.args.v3_enum:
            self.v3_user_enum()
        version = self.effective_version()
        if version == "3":
            return self.login_v3()
        return self.login_v12c(version)

    def communities(self):
        # Community strings come from stored -id credentials and --community (plus
        # the --brute wordlist). -p/--password is reserved for SNMPv3 auth
        # passphrases, per NetExec's convention that -p is for user/password auth.
        communities = [cred.community for cred in self.stored_creds() if cred.credtype == "community" and cred.community]
        if self.args.community:
            communities.extend(parse_argument(self.args.community))
        if self.args.brute:
            communities.extend(DEFAULT_COMMUNITIES)
        if not communities:
            communities = ["public"]
        # de-dupe, preserve order
        seen = set()
        return [c for c in communities if not (c in seen or seen.add(c))]

    def login_v12c(self, version):
        communities = self.communities()
        self.logger.debug(f"Trying {len(communities)} community string(s) as SNMPv{version}")
        found = False
        for community in communities:
            if self.over_fail_limit(community):
                break
            err, val = asyncio.run(get_oid(self.host, self.port, build_community(community, version), OID["sysDescr"], self.timeout, self.retries))
            if err is None and val is not None:
                found = True
                self.auth_data = build_community(community, version)
                self.cred_label = community
                self.snmp_version = version
                self.detected[version] = True
                self.logger.success(f"{process_secret(community)} (SNMPv{version})")
                if not self.banner:
                    self.banner = pp(val)
                    self.db.add_host(self.host, self.port, version=version, banner=self.banner)
                    self.logger.display(f"Banner: {self.banner}")
                cred_id = self.db.add_credential("community", community=community)
                host_rows = self.db.get_hosts(self.host)
                if host_rows:
                    self.db.add_loggedin_relation(cred_id, host_rows[0].id)
                if not self.args.continue_on_success:
                    return True
            else:
                self.inc_failed_login(community)
                self.logger.fail(f"{process_secret(community)} (SNMPv{version})")
        return found

    def try_v3_stored(self, cred):
        """Authenticate with a stored SNMPv3 credential selected via -id."""
        auth = build_usm(cred.username, cred.password, cred.priv_password, cred.auth_protocol or "SHA", cred.priv_protocol or "AES")
        err, val = asyncio.run(get_oid(self.host, self.port, auth, OID["sysDescr"], self.timeout, self.retries))
        if classify_usm(err, val) != "success":
            self.logger.fail(f"{cred.username} [stored id {cred.id}] - SNMPv3 login failed")
            self.inc_failed_login(cred.username)
            return False
        self.auth_data = auth
        self.cred_label = cred.username
        self.snmp_version = "3"
        self.logger.success(f"{cred.username} ({cred.security_level or 'v3'}) [stored id {cred.id}] {self.mark_pwned()}")
        self.link_cred(cred.id)
        return True

    def login_v3(self):
        found = False
        for cred in self.stored_creds():
            if cred.credtype == "v3" and self.try_v3_stored(cred):
                found = True
                if not self.args.continue_on_success:
                    return True

        users = list(self.args.username or [])
        if not users:
            if found:
                return True
            # A pure --v3-enum run (no -u) already did its work pre-login; don't nag.
            if not self.args.v3_enum:
                self.logger.fail("SNMPv3 requires a username (-u) or a stored credential (-id)")
            return found
        authkeys = list(self.args.password or [])
        privkeys = list(self.args.priv_key or [])
        auth_proto = self.args.auth_protocol
        priv_proto = self.args.priv_protocol

        for user in users:
            if self.over_fail_limit(user):
                break
            # noAuthNoPriv when no passphrase supplied at all
            auth_candidates = authkeys or [None]
            auth_hit = None
            for authkey in auth_candidates:
                auth = build_usm(user, authkey, None, auth_proto, priv_proto)
                err, val = asyncio.run(get_oid(self.host, self.port, auth, OID["sysDescr"], self.timeout, self.retries))
                outcome = classify_usm(err, val)
                if outcome == "success":
                    if authkey:
                        self.auth_data = auth
                        self.cred_label = f"{user}:{authkey}"
                        self.snmp_version = "3"
                        self.logger.success(f"{user}:{process_secret(authkey)} ({auth_proto}) authNoPriv {self.mark_pwned()}")
                        cred_id = self.db.add_credential("v3", username=user, auth_protocol=auth_proto, security_level="authNoPriv", password=authkey)
                        self.link_cred(cred_id)
                        found = True
                    else:
                        self.auth_data = auth
                        self.cred_label = user
                        self.snmp_version = "3"
                        self.logger.success(f"{user} noAuthNoPriv (no credentials required) {self.mark_pwned()}")
                        cred_id = self.db.add_credential("v3", username=user, security_level="noAuthNoPriv")
                        self.link_cred(cred_id)
                        found = True
                    if not self.args.continue_on_success:
                        return True
                    break
                if outcome == "need_more_security":
                    auth_hit = authkey
                    break
                if outcome == "unknown_user":
                    self.logger.fail(f"{user} - unknown SNMPv3 user")
                    self.inc_failed_login(user)
                    break
                if outcome == "wrong_auth":
                    self.logger.fail(f"{user}:{process_secret(authkey)} ({auth_proto}) wrong auth passphrase/protocol")
                    self.inc_failed_login(user)
                else:
                    self.logger.debug(f"{user} auth probe -> {outcome}")

            if auth_hit is not None:
                if not privkeys:
                    self.logger.fail(f"{user}:{process_secret(auth_hit)} auth correct but priv required - supply --priv-key to crack it")
                    continue
                if self.v3_priv_stage(user, auth_hit, auth_proto, privkeys, priv_proto):
                    found = True
                    if not self.args.continue_on_success:
                        return True
        return found

    def v3_priv_stage(self, user, authkey, auth_proto, privkeys, priv_proto):
        crypto_warned = False
        for privkey in privkeys:
            auth = build_usm(user, authkey, privkey, auth_proto, priv_proto)
            err, val = asyncio.run(get_oid(self.host, self.port, auth, OID["sysDescr"], self.timeout, self.retries))
            outcome = classify_usm(err, val)
            if outcome == "success":
                self.auth_data = auth
                self.cred_label = f"{user}:{authkey}:{privkey}"
                self.snmp_version = "3"
                self.logger.success(f"{user}:{process_secret(authkey)}:{process_secret(privkey)} ({auth_proto}/{priv_proto}) authPriv")
                cred_id = self.db.add_credential("v3", username=user, auth_protocol=auth_proto, priv_protocol=priv_proto, security_level="authPriv", password=authkey, priv_password=privkey)
                self.link_cred(cred_id)
                return True
            if outcome == "no_priv_crypto":
                if not crypto_warned:
                    self.logger.fail(f"{user}: auth correct, but the installed cryptography is too old for pysnmp's priv backend - pip install 'cryptography>=47.0.0'")
                    crypto_warned = True
            elif outcome == "timeout":
                self.logger.fail(f"{user} priv='{process_secret(privkey)}' ({priv_proto}) wrong priv passphrase/protocol")
            else:
                self.logger.debug(f"{user} priv probe -> {outcome}")
        return False

    def link_cred(self, cred_id):
        host_rows = self.db.get_hosts(self.host)
        if host_rows and cred_id is not None:
            self.db.add_loggedin_relation(cred_id, host_rows[0].id)

    def v3_user_enum(self):
        """Unauthenticated SNMPv3 username enumeration (blind USM probe)."""
        userlist = parse_argument(self.args.v3_enum)
        self.logger.display(f"Enumerating {len(userlist)} SNMPv3 username(s) (unauthenticated)")
        for user in userlist:
            auth = build_usm(user)
            err, val = asyncio.run(get_oid(self.host, self.port, auth, OID["sysDescr"], self.timeout, self.retries))
            outcome = classify_usm(err, val)
            if outcome == "unknown_user":
                self.logger.debug(f"{user} - does not exist")
            elif outcome == "success":
                self.logger.success(f"Valid SNMPv3 user: {user} (noAuthNoPriv - no credentials required)")
                self.db.add_credential("v3", username=user, security_level="noAuthNoPriv")
            else:
                self.logger.success(f"Valid SNMPv3 user: {user} (requires auth - run with -u {user} -p <wordlist>)")
                self.db.add_credential("v3", username=user, security_level="unknown")

    def check_write(self, auth):
        """Non-destructive write-access probe.

        Reads sysName, then writes back the *exact same octets* that were read.
        This exercises the SET path (so a writable credential is detected) while
        leaving the agent's state byte-for-byte unchanged - it is only performed
        when the operator explicitly asks for it via --write-test, never silently
        on a plain login. Returns (probed, writable).
        """
        err, val = asyncio.run(get_oid(self.host, self.port, auth, OID["sysName"], self.timeout, self.retries))
        if err is not None or val is None:
            return False, False
        # Restore the original value as raw octets so no data is altered even if it
        # was not valid UTF-8; fall back to the value object itself if needed.
        try:
            restore = OctetString(hexValue=val.asOctets().hex())
        except Exception:
            restore = val
        set_err, _ = asyncio.run(set_oid(self.host, self.port, auth, OID["sysName"], restore, self.timeout, self.retries))
        return True, set_err is None

    # ------------------------------------------------------------------ #
    # Actions (called by the base call_cmd_args() for each matching arg)
    # ------------------------------------------------------------------ #
    def secret_scan(self, where, val):
        if self.args.no_secret_scan:
            return
        for match in scan_value(value_text(val)):
            self.logger.highlight(f"  [secret:{match.severity}] {match.name} in {where}: {process_secret(match.value)}")

    def walk_and_print(self, base_oid, label, scan=True):
        use_bulk = self.args.bulk and self.snmp_version in ("2c", "3")
        rows, err = asyncio.run(walk_subtree(self.host, self.port, self.auth_data, base_oid, self.timeout, self.retries, self.args.max_rows, use_bulk))
        if err and not rows:
            self.logger.fail(f"{label}: {err}")
            return
        if not rows:
            self.logger.display(f"{label}: no data")
            return
        self.logger.display(f"{label} ({len(rows)} row(s)):")
        for oid, val in rows:
            name = oid_label(oid)
            prefix = f"{name} " if name else ""
            self.logger.highlight(f"  {prefix}{oid} = {pp(val)}")
            if scan:
                self.secret_scan(label, val)
            if oid_is_sensitive(oid):
                self.logger.highlight(f"  [!] {oid} exposes command-execution / account data")

    def system(self):
        self.walk_and_print(OID["system"], "System")

    def interfaces(self):
        self.walk_and_print(OID["ifTable"], "Interfaces")

    def network(self):
        self.walk_and_print(OID["ipAddrTable"], "IP addresses")
        self.walk_and_print(OID["ipNetToMediaTable"], "ARP table")
        self.walk_and_print(OID["ipRouteTable"], "Routes")

    def ports(self):
        self.walk_and_print(OID["tcpConnTable"], "TCP connections")
        self.walk_and_print(OID["udpTable"], "UDP listeners")

    def processes(self):
        self.walk_and_print(OID["hrSWRunName"], "Processes")

    def software(self):
        self.walk_and_print(OID["hrSWInstalledName"], "Installed software")

    def storage(self):
        self.walk_and_print(OID["hrStorageDescr"], "Storage")

    def users(self):
        self.walk_and_print(OID["lanmgrUserName"], "Local users (LAN Manager)")

    def extend(self):
        self.logger.display("NET-SNMP EXTEND / UCD exec entries (command-execution exposure):")
        self.walk_and_print(OID["nsExtendConfigCommand"], "EXTEND commands")
        self.walk_and_print(OID["nsExtendOutput1Line"], "EXTEND output")
        self.walk_and_print(OID["extCommand"], "UCD exec commands")
        self.walk_and_print(OID["extOutput"], "UCD exec output")

    def enum(self):
        self.system()
        self.interfaces()
        self.network()
        self.processes()
        self.software()
        self.users()

    def get(self):
        err, val = asyncio.run(get_oid(self.host, self.port, self.auth_data, self.args.get, self.timeout, self.retries))
        if err is not None:
            self.logger.fail(f"GET {self.args.get}: {err}")
            return
        self.logger.highlight(f"{self.args.get} = {pp(val)}")
        self.secret_scan(f"GET {self.args.get}", val)

    def walk(self):
        self.walk_and_print(self.args.walk, f"Walk {self.args.walk}")

    def write_test(self):
        probed, writable = self.check_write(self.auth_data)
        if not probed:
            self.logger.fail("Write test: could not read sysName to run the probe")
            return
        if writable:
            self.admin_privs = True
            self.logger.success(f"Write access confirmed (RW) - the credential can SET OIDs {self.mark_pwned()}")
        else:
            self.logger.fail("No write access with this credential (read-only)")

    def snmp_set(self):
        oid, type_char, value = self.args.snmp_set
        type_char = type_char.lower()
        if type_char in ("s", "string"):
            value_obj = OctetString(value)
        elif type_char in ("i", "int", "integer"):
            try:
                value_obj = Integer(int(value))
            except ValueError:
                self.logger.fail(f"SET: '{value}' is not an integer")
                return
        elif type_char in ("u", "unsigned"):
            try:
                value_obj = Unsigned32(int(value))
            except ValueError:
                self.logger.fail(f"SET: '{value}' is not an unsigned integer")
                return
        else:
            self.logger.fail(f"SET: unknown type '{type_char}' (use s/i/u)")
            return
        err, val = asyncio.run(set_oid(self.host, self.port, self.auth_data, oid, value_obj, self.timeout, self.retries))
        if err is not None:
            self.logger.fail(f"SET {oid}: {err}")
            return
        self.logger.success(f"SET {oid} = {pp(val)}")

    def disconnect(self):
        # SNMP over UDP is connectionless; nothing to tear down.
        return

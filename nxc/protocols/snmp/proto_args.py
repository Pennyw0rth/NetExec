from nxc.helpers.args import DisplayDefaultsNotNone


def proto_args(parser, parents):
    snmp_parser = parser.add_parser("snmp", help="own stuff using SNMP", parents=parents, formatter_class=DisplayDefaultsNotNone)
    snmp_parser.add_argument("--port", type=int, default=161, help="SNMP port (UDP)")
    snmp_parser.add_argument("--snmp-version", choices=["1", "2c", "3"], dest="snmp_version", help="Force SNMP version (default: auto - v2c, or v3 when -u is given)")
    snmp_parser.add_argument("--timeout-snmp", type=int, default=2, dest="snmp_timeout", help="Per-request SNMP timeout in seconds")
    snmp_parser.add_argument("--retries", type=int, default=1, dest="snmp_retries", help="Per-request SNMP retransmit count")

    cgroup = snmp_parser.add_argument_group("Community (SNMP v1/v2c)")
    cgroup.add_argument("--community", nargs="+", metavar="COMMUNITY", help="Community string(s) or file(s) to try for SNMP v1/v2c")
    cgroup.add_argument("--brute", action="store_true", help="Brute force the built-in default community wordlist")

    v3group = snmp_parser.add_argument_group("SNMPv3 (USM)")
    v3group.add_argument("--auth-protocol", choices=["MD5", "SHA", "SHA224", "SHA256"], default="SHA", dest="auth_protocol", help="SNMPv3 authentication protocol")
    v3group.add_argument("--priv-protocol", choices=["DES", "AES", "AES192", "AES256"], default="AES", dest="priv_protocol", help="SNMPv3 privacy (encryption) protocol")
    v3group.add_argument("--priv-key", nargs="+", metavar="PRIVKEY", dest="priv_key", help="SNMPv3 privacy passphrase(s) (authPriv). Auth passphrase(s) come from -p")
    v3group.add_argument("--v3-enum", nargs="+", metavar="USER", dest="v3_enum", help="Unauthenticated SNMPv3 username enumeration (user(s) or file(s) of usernames)")

    egroup = snmp_parser.add_argument_group("Enumeration")
    egroup.add_argument("--enum", action="store_true", help="Run the common read enumeration (system, interfaces, network, processes, software, users)")
    egroup.add_argument("--system", action="store_true", help="Enumerate the system group (sysDescr/Name/Contact/Location/...)")
    egroup.add_argument("--interfaces", action="store_true", help="Enumerate network interfaces (IF-MIB)")
    egroup.add_argument("--network", action="store_true", help="Enumerate IP addresses, routes and the ARP table")
    egroup.add_argument("--ports", action="store_true", help="Enumerate listening TCP/UDP ports")
    egroup.add_argument("--processes", action="store_true", help="Enumerate running processes (HOST-RESOURCES-MIB)")
    egroup.add_argument("--software", action="store_true", help="Enumerate installed software (HOST-RESOURCES-MIB)")
    egroup.add_argument("--storage", action="store_true", help="Enumerate storage/disks (HOST-RESOURCES-MIB)")
    egroup.add_argument("--users", action="store_true", help="Enumerate local user accounts (LAN Manager MIB)")
    egroup.add_argument("--extend", action="store_true", help="Enumerate NET-SNMP EXTEND / UCD exec entries (command execution exposure)")
    egroup.add_argument("--get", metavar="OID", help="GET a single OID")
    egroup.add_argument("--walk", metavar="OID", nargs="?", const="1.3.6.1.2.1", help="Walk an OID subtree (default: mib-2). Uses GETBULK with --bulk")
    egroup.add_argument("--bulk", action="store_true", help="Use GETBULK instead of GETNEXT when walking (faster on large tables; v2c/v3 only)")
    egroup.add_argument("--max-rows", type=int, default=5000, dest="max_rows", help="Maximum rows a single walk will return (resource-exhaustion cap)")
    egroup.add_argument("--no-secret-scan", action="store_true", dest="no_secret_scan", help="Disable secret triage of enumerated values")

    wgroup = snmp_parser.add_argument_group("Write abuse")
    wgroup.add_argument("--write-test", action="store_true", dest="write_test", help="Safely test write access (rewrites sysName with its own current value - agent state is left byte-for-byte unchanged)")
    wgroup.add_argument("--set", nargs=3, metavar=("OID", "TYPE", "VALUE"), dest="snmp_set", help="SET an OID. TYPE is one of s(tring)/i(nteger)/u(nsigned)")
    return parser

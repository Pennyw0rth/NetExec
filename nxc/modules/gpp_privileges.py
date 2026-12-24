import re
from io import BytesIO
from impacket.ldap import ldap as ldap_impacket
from impacket.ldap import ldapasn1 as ldapasn1_impacket
from nxc.helpers.misc import CATEGORY
from nxc.parsers.ldap_results import parse_result_attributes
from nxc.protocols.ldap.constants import WELL_KNOWN_SIDS


class NXCModule:
    """
    Module to retrieve privileges assigned via Group Policy Objects (GPOs) by parsing GptTmpl.inf files
    and resolving SIDs using LDAP.
    """

    name = "gpp_privileges"
    description = "Extracts privileges assigned via GPOs and resolves SIDs via LDAP."
    supported_protocols = ["smb"]
    category = CATEGORY.ENUMERATION

    def options(self, context, module_options):
        """NO_LDAP      If set to True, disables LDAP queries for resolving SIDs."""
        self.no_ldap = module_options.get("NO_LDAP", False)

    def on_login(self, context, connection):
        self.context = context
        try:
            connection.conn.listPath("SYSVOL", "*")
        except Exception as e:
            self.context.log.fail(f"Failed to list shares: {e}")
            return

        self.context.log.display("Searching for GptTmpl.inf files")
        paths = connection.spider("SYSVOL", pattern=["GptTmpl.inf"])

        if not paths:
            self.context.log.warning("No GptTmpl.inf files found in SYSVOL.")
            return

        for path in paths:
            if "6AC1786C-016F-11D2-945F-00C04fB984F9" in path:  # Default Domain Policy
                self.context.log.success(f"Found Default Domain Policy GptTmpl.inf: {path}")
            else:
                self.context.log.info(f"Found GptTmpl.inf: {path}")

            buf = BytesIO()
            connection.conn.getFile("SYSVOL", path, buf.write)

            try:
                content = buf.getvalue().decode("utf-16le")
            except UnicodeDecodeError as e:
                self.context.log.error(f"Failed to decode {path} as UTF-16LE: {e}")
                continue

            privileges = self.extract_privileges(content)
            if privileges:
                ldap_connection = None
                base_dn = None
                if not self.no_ldap:
                    ldap_connection = self.initialize_ldap_connection(connection)
                    base_dn = self.get_basedn(ldap_connection)

                self.context.log.success(f"Privileges extracted from {path}:")
                for privilege, sids in privileges.items():
                    resolved_sids = [self.resolve_sid(sid, ldap_connection, base_dn) for sid in sids]
                    self.context.log.highlight(f"{privilege}: {', '.join(resolved_sids)}")

                if ldap_connection:
                    ldap_connection.close()

    def get_basedn(self, ldap_connection):
        root = ldap_connection.search(
                        scope=ldapasn1_impacket.Scope("baseObject"),
                        attributes=["defaultNamingContext"],
                        sizeLimit=0,
                    )
        return parse_result_attributes(root)[0]["defaultNamingContext"]

    def extract_privileges(self, content):
        """Parses the content of GptTmpl.inf to extract privilege rights."""
        privileges = {}
        in_priv_section = False

        for line in content.splitlines():
            if line.strip() == "[Privilege Rights]":
                in_priv_section = True
                continue
            if in_priv_section and line.strip() == "":
                break
            if in_priv_section:
                match = re.match(r"^(.*?)\s*=\s*(.*)$", line)
                if match:
                    privilege, sids = match.groups()
                    privileges[privilege] = [sid.strip("*") for sid in sids.split(",")]

        return privileges

    def initialize_ldap_connection(self, connection):
        """
        Initializes an LDAP connection using impacket with LDAPS first, then falls back to plaintext LDAP if LDAPS fails.
        Attempts to retrieve the base DN from the Root DSE or derive it from the domain name.
        """
        ldap_connection = None
        try:
            ldap_connection = ldap_impacket.LDAPConnection(url=f"ldap://{connection.remoteName}", dstIp=connection.host)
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
            self.context.log.success("Connected to LDAP.")
        except Exception as e:
            self.context.log.fail(f"LDAP connection failed: {e}")
            return None
        return ldap_connection

    def resolve_sid(self, sid, ldap_connection, base_dn):
        """Resolves a SID to a human-readable name using well-known mappings or LDAP queries."""
        if sid in WELL_KNOWN_SIDS:
            return WELL_KNOWN_SIDS[sid]

        if ldap_connection:
            try:
                resp = ldap_connection.search(
                    searchBase=base_dn,
                    searchFilter=f"(objectSid={sid})",
                    attributes=["sAMAccountName"],
                )
                parsed_result = parse_result_attributes(resp)
                if parsed_result and "sAMAccountName" in parsed_result[0]:
                    return f"{parsed_result[0]['sAMAccountName']}"
                else:
                    self.context.log.warning(f"SID {sid} not found in LDAP. Returning raw SID.")

            except ldap_impacket.LDAPSearchError:
                self.context.log.warning(f"SID {sid} not found in LDAP. Returning raw SID.")
            except ldap_impacket.LDAPFilterSyntaxError:
                self.context.log.warning(f"Invalid LDAP filter syntax for SID {sid}. Returning raw SID.")
            except Exception as e:
                self.context.log.error(f"Failed while resolving SID {sid} via LDAP: {e}")
        else:
            self.context.log.warning(f"LDAP connection not established. Returning raw SID: {sid}")

        return sid

from contextlib import suppress

from impacket.dcerpc.v5 import samr
from impacket.ldap.ldap import LDAPSessionError, MODIFY_REPLACE
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.dn import escape_rdn

from nxc.helpers.misc import CATEGORY
from nxc.helpers.rpc import NXCRPCConnection
from nxc.parsers.ldap_results import parse_result_attributes


class NXCModule:
    """
    Manage Active Directory users over the network as an administrator via SMB or LDAP.
    SMB manages local users on member servers. LDAP creates users in CN=Users.
    Use DELETE=True with either protocol to remove the named user.

        netexec ldap TARGET_HOST -u LOGIN_USERNAME -p LOGIN_PASSWORD -M add-user -o NAME=NEW_USER PASSWORD=NEW_PASSWORD
        netexec smb TARGET_HOST -u LOGIN_USERNAME -p LOGIN_PASSWORD -M add-user -o NAME=NEW_USER DELETE=True
    """

    name = "add-user"
    description = "Add or delete domain users via SMB or LDAP, or local users via SMB"
    supported_protocols = ["smb", "ldap"]
    category = CATEGORY.PRIVILEGE_ESCALATION

    def options(self, context, module_options):
        """
        NAME        Username to add or delete (required).
        PASSWORD    New user's password (required for add).
        DELETE      Set to True to delete the named user.
        """
        self.user_name = module_options.get("NAME")
        self.user_password = module_options.get("PASSWORD")
        self.delete = module_options.get("DELETE", "False").lower() == "true"

        if not self.user_name:
            context.log.fail("NAME option is required")
            return False
        if self.delete and self.user_password:
            context.log.fail("PASSWORD cannot be combined with DELETE=True")
            return False
        if not self.delete and not self.user_password:
            context.log.fail("PASSWORD option is required when adding a user")
            return False

    def on_login(self, context, connection):
        if connection.args.protocol == "smb":
            account = self.samr_user(context, connection)
        else:
            account = self.ldap_user(context, connection)
        if account is None:
            return

        domain, scope = account
        action = "deleted" if self.delete else "added"
        context.log.highlight(f"Successfully {action} {scope} user '{self.user_name}'")
        try:
            if self.delete:
                rows = context.db.get_user(domain, self.user_name)
                context.db.remove_credentials([row[0] for row in rows])
            else:
                context.db.add_credential("plaintext", domain, self.user_name, self.user_password)
        except Exception as e:
            context.log.fail(f"User {action}, but the credential database update failed ({e})")

    def report_failure(self, context, e, created):
        if created:
            context.log.fail(f"User '{self.user_name}' was created but remains disabled and needs cleanup ({e})")
        else:
            action = "delete" if self.delete else "add"
            context.log.fail(f"Failed to {action} user '{self.user_name}' ({e})")

    def samr_user(self, context, connection):
        server_handle = domain_handle = user_handle = None
        with NXCRPCConnection(connection) as rpc:
            try:
                dce = rpc.connect(r"\samr", samr.MSRPC_UUID_SAMR)
                access = samr.SAM_SERVER_ENUMERATE_DOMAINS | samr.SAM_SERVER_LOOKUP_DOMAIN
                server_handle = samr.hSamrConnect5(dce, f"\\\\{connection.conn.getRemoteName()}\x00", access)["ServerHandle"]
                domains = samr.hSamrEnumerateDomainsInSamServer(dce, server_handle)["Buffer"]["Buffer"]
                account_domains = [entry["Name"] for entry in domains if entry["Name"].lower() != "builtin"]
                if len(account_domains) != 1:
                    context.log.fail("Could not select one account domain on the SMB target")
                    return None

                account_domain = account_domains[0]
                sid = samr.hSamrLookupDomainInSamServer(dce, server_handle, account_domain)["DomainId"]
                access = samr.DOMAIN_LOOKUP if self.delete else samr.DOMAIN_CREATE_USER
                domain_handle = samr.hSamrOpenDomain(dce, server_handle, access, sid)["DomainHandle"]
                if self.delete:
                    rid = samr.hSamrLookupNamesInDomain(dce, domain_handle, [self.user_name])["RelativeIds"]["Element"][0]
                    user_handle = samr.hSamrOpenUser(dce, domain_handle, samr.DELETE, rid)["UserHandle"]
                    samr.hSamrDeleteUser(dce, user_handle)
                    user_handle = None
                else:
                    # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/a98d7fbb-1735-4fbf-b41a-ef363c899002
                    request = samr.SamrCreateUser2InDomain()
                    request["DomainHandle"] = domain_handle
                    request["Name"] = self.user_name
                    request["AccountType"] = samr.USER_NORMAL_ACCOUNT
                    request["DesiredAccess"] = samr.USER_ALL_ACCESS
                    user_handle = dce.request(request)["UserHandle"]
                    samr.hSamrSetNTInternal1(dce, user_handle, self.user_password)
                    info = samr.hSamrQueryInformationUser2(dce, user_handle, samr.USER_INFORMATION_CLASS.UserControlInformation)["Buffer"]
                    if info["Control"]["UserAccountControl"] & samr.USER_ACCOUNT_DISABLED:
                        info["Control"]["UserAccountControl"] &= ~samr.USER_ACCOUNT_DISABLED
                        samr.hSamrSetInformationUser2(dce, user_handle, info)
            except Exception as e:
                self.report_failure(context, e, created=not self.delete and user_handle is not None)
                return None
            finally:
                for handle in (user_handle, domain_handle, server_handle):
                    if handle is not None:
                        with suppress(Exception):
                            samr.hSamrCloseHandle(rpc.dce, handle)

        if connection.isdc is None:
            return account_domain, f"{account_domain} SAMR"
        return (connection.targetDomain, "domain") if connection.isdc else (connection.hostname, "local")

    def ldap_user(self, context, connection):
        ldap = connection.ldap_connection
        if self.delete:
            name = escape_filter_chars(self.user_name)
            user_filter = f"(&(objectCategory=person)(objectClass=user)(sAMAccountName={name}))"
            entries = parse_result_attributes(connection.search(user_filter, ["distinguishedName"], baseDN=connection.baseDN))
            if len(entries) != 1:
                context.log.fail(f"Expected one LDAP user named '{self.user_name}', found {len(entries)}")
                return None
            dn = entries[0]["distinguishedName"]
        else:
            dn = f"CN={escape_rdn(self.user_name)},CN=Users,{connection.baseDN}"

        created = False
        try:
            if self.delete:
                ldap.delete(dn)
            else:
                ldap.add(dn, ["top", "person", "organizationalPerson", "user"], {"cn": self.user_name, "sAMAccountName": self.user_name})
                created = True
                # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/6e803168-f140-4d23-b2d3-c3a8ab5917d2
                password = f'"{self.user_password}"'.encode("utf-16-le")
                ldap.modify(dn, {"unicodePwd": [(MODIFY_REPLACE, password)]})
                ldap.modify(dn, {
                    "userAccountControl": [(MODIFY_REPLACE, 0x200)],
                    "pwdLastSet": [(MODIFY_REPLACE, -1)],
                })
        except LDAPSessionError as e:
            self.report_failure(context, e, created)
            return None
        return connection.targetDomain, "domain"

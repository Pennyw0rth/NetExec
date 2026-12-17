import base64

from nxc.helpers.misc import CATEGORY


class NXCModule:
    """
    Enumerate Active Directory / realm integration on Linux over SSH.
    Useful for domain pivoting from Unix jump hosts, RODC-adjacent systems, and SSSD caches.

    Module by meisterlos
    """

    name = "linux-ad-join"
    description = "Enumerate realm/SSSD/Kerberos domain join state on Linux hosts."
    supported_protocols = ["ssh"]
    category = CATEGORY.ENUMERATION

    def options(self, context, module_options):
        """No options available"""

    def on_login(self, context, connection):
        if getattr(connection, "server_os_platform", "") != "Linux":
            context.log.display("Target is not Linux; skipping linux-ad-join")
            return

        # Single remote script: tools, realm, krb5, keytabs, ticket cache, sssd hint
        payload = r"""
set +e
echo '=== realm / adcli ==='
command -v realm >/dev/null && realm list 2>/dev/null
command -v adcli >/dev/null && adcli info 2>/dev/null | head -20
echo '=== krb5.conf (realm) ==='
test -r /etc/krb5.conf && grep -E '^(default_realm|dns_lookup_realm|domain_realm)' /etc/krb5.conf 2>/dev/null
echo '=== keytabs ==='
find /etc /var /opt -maxdepth 4 -type f \( -name '*.keytab' -o -name 'krb5.keytab' \) -readable 2>/dev/null | head -30
echo '=== klist ==='
klist 2>/dev/null | head -15
echo '=== sssd ==='
test -d /var/lib/sss && ls -la /var/lib/sss/db 2>/dev/null | head -10
test -r /etc/sssd/sssd.conf && grep -E '^(domains|id_provider|ldap_uri|ad_domain)' /etc/sssd/sssd.conf 2>/dev/null | head -20
echo '=== winbind / samba ==='
test -r /etc/samba/smb.conf && grep -E '^(workgroup|realm|security|idmap)' /etc/samba/smb.conf 2>/dev/null | head -15
"""
        script = "\n".join(line.rstrip() for line in payload.strip().splitlines())
        encoded = base64.b64encode(script.encode()).decode()
        output = connection.execute(f"echo {encoded} | base64 -d | /bin/bash 2>&1")
        if not output:
            context.log.fail("No domain join indicators returned (empty output)")
            return

        context.log.success("Linux AD / realm integration:")
        for line in output.replace("\r\n", "\n").splitlines():
            stripped = line.rstrip()
            if stripped:
                context.log.display(stripped)

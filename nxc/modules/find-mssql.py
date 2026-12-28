from nxc.helpers.misc import CATEGORY
from nxc.parsers.ldap_results import parse_result_attributes


class NXCModule:
    """
    Discover MSSQL instances registered in Active Directory through their MSSQLSvc SPNs.
    The OUTPUT file lists them as hostname:PORT and can be passed straight to nxc mssql.

    References:
      https://github.com/SpecterOps/MSSQLHound
      https://github.com/CompassSecurity/mssqlrelay
    """

    name = "find-mssql"
    description = "Find MSSQL instances via MSSQLSvc SPNs"
    supported_protocols = ["ldap"]
    category = CATEGORY.ENUMERATION

    def options(self, context, module_options):
        """
        OUTPUT    Write the instances with a TCP port as hostname:PORT to a file

        Examples
        --------
        netexec ldap $DC-IP -u $username -p $password -M find-mssql
        netexec ldap $DC-IP -u $username -p $password -M find-mssql -o OUTPUT=mssql_hosts.txt
        netexec mssql mssql_hosts.txt -u $username -p $password
        """
        self.output = module_options.get("OUTPUT")

    def on_login(self, context, connection):
        resp = connection.search("(servicePrincipalName=MSSQLSvc/*)", ["sAMAccountName", "servicePrincipalName"])

        # (hostname, port or instance name) -> service accounts
        instances = {}
        for account in parse_result_attributes(resp):
            spns = account["servicePrincipalName"]
            for spn in spns if isinstance(spns, list) else [spns]:
                service, _, target = spn.partition("/")
                if service.lower() != "mssqlsvc":
                    continue
                host, _, port = target.partition(":")
                instances.setdefault((host.lower(), port or "1433"), set()).add(account["sAMAccountName"])

        if not instances:
            context.log.fail("No MSSQLSvc SPNs found")
            return

        context.log.success(f"Found {len(instances)} MSSQL instances via SPNs")
        targets = []
        for (host, port), accounts in sorted(instances.items()):
            resolved = connection.resolver(host)
            ip = resolved["host"] if resolved else "unresolved"
            if port.isdigit():
                targets.append(f"{host}:{port}")
                context.log.highlight(f"{host}:{port} ({ip}) (accounts: {', '.join(sorted(accounts))})")
            else:
                context.log.highlight(f"{host}\\{port} ({ip}) (accounts: {', '.join(sorted(accounts))}) (named instance, port lookup requires SQL Browser)")

        if self.output:
            with open(self.output, "w") as f:
                f.writelines(f"{target}\n" for target in targets)
            context.log.success(f"Instances saved to {self.output}")

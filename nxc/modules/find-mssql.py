from argparse import ArgumentParser, Namespace
from concurrent.futures import ThreadPoolExecutor
from os.path import join as path_join

from nxc.config import nxc_workspace
from nxc.database import create_db_engine
from nxc.helpers.misc import CATEGORY
from nxc.loaders.protocolloader import ProtocolLoader
from nxc.parsers.ldap_results import parse_result_attributes
from nxc.paths import WORKSPACE_DIR


class NXCModule:
    """
    Discover MSSQL instances registered in Active Directory through their MSSQLSvc SPNs.
    With QUERY=True each instance is checked for liveness using the nxc mssql protocol (no authentication is attempted).

    References:
      https://github.com/SpecterOps/MSSQLHound
      https://github.com/CompassSecurity/mssqlrelay
    """

    name = "find-mssql"
    description = "Find MSSQL instances via MSSQLSvc SPNs and optionally check which ones are live"
    supported_protocols = ["ldap"]
    category = CATEGORY.ENUMERATION

    def options(self, context, module_options):
        """
        QUERY     Connect to each discovered instance to check whether it is live (default: False)
        OUTPUT    Write the instances as hostname:PORT to a file, only the live ones if QUERY=True

        Examples
        --------
        netexec ldap $DC-IP -u $username -p $password -M find-mssql
        netexec ldap $DC-IP -u $username -p $password -M find-mssql -o QUERY=True
        netexec ldap $DC-IP -u $username -p $password -M find-mssql -o QUERY=True OUTPUT=mssql_hosts.txt
        """
        self.query = module_options.get("QUERY", "false").lower() in ["true", "1", "yes"]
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
            ip = resolved["host"] if resolved else None
            if port.isdigit():
                targets.append((host, ip, int(port)))
                context.log.highlight(f"{host}:{port} ({ip or 'unresolved'}) (accounts: {', '.join(sorted(accounts))})")
            else:
                context.log.highlight(f"{host}\\{port} ({ip or 'unresolved'}) (accounts: {', '.join(sorted(accounts))}) (named instance, port lookup requires SQL Browser)")

        if self.query:
            context.log.display(f"Checking {len(targets)} instances with a TCP port for liveness")
            self.context = context
            loader = ProtocolLoader()
            paths = loader.get_protocols()["mssql"]
            self.mssql = loader.load_protocol(paths["path"]).mssql
            self.db = loader.load_protocol(paths["dbpath"]).database(create_db_engine(path_join(WORKSPACE_DIR, nxc_workspace, "mssql.db")))
            mssql_defaults = loader.load_protocol(paths["argspath"]).proto_args(ArgumentParser().add_subparsers(), []).choices["mssql"].parse_args([])
            # Start from the mssql defaults so every mssql arg exists, then strip every credential so the mssql protocol only connects and prints host info
            self.mssql_args = {
                **vars(connection.args),
                **vars(mssql_defaults),
                "protocol": "mssql",
                "username": [], "password": [], "cred_id": [],
                "kerberos": False, "use_kcache": False, "aesKey": None,
                "pfx_cert": None, "pfx_base64": None, "pem_cert": None,
                "module": None,
            }
            # Each stale SPN can take the full mssql timeout, so probe in parallel. An LDAP module usually runs against a single DC, which keeps the extra threads bounded
            with ThreadPoolExecutor(max_workers=connection.args.threads) as executor:
                targets = [target for target, live in zip(targets, executor.map(self.is_live, targets), strict=True) if live]

        if self.output:
            with open(self.output, "w") as f:
                f.writelines(f"{host}:{port}\n" for host, _, port in targets)
            context.log.success(f"Instances saved to {self.output}")

    def is_live(self, target):
        host, ip, port = target
        if ip and self.mssql(Namespace(**{**self.mssql_args, "port": port}), self.db, ip).version:
            self.context.log.success(f"{host}:{port} ({ip}) is live")
            return True
        self.context.log.fail(f"{host}:{port} ({ip or 'unresolved'}) is not reachable")
        return False

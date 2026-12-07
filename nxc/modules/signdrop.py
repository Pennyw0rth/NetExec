from impacket.dcerpc.v5 import rrp
from impacket.dcerpc.v5.rpcrt import DCERPCException
from nxc.helpers.misc import CATEGORY
from nxc.helpers.rpc import NXCRPCConnection

REG_KEY = "SYSTEM\\CurrentControlSet\\Services\\CLFS\\Authentication"
REG_VAL = "Mode"
MIN_BUILD = 26100  # Windows 11 25H2 / Server 2025


class NXCModule:
    name = "signdrop"
    description = "Check if target is vulnerable to SignDrop (CLFS LPE zero-day, no CVE, no patch)"
    supported_protocols = ["smb"]
    category = CATEGORY.ENUMERATION

    def __init__(self):
        self.context = None
        self.module_options = None

    def options(self, context, module_options):
        """SignDrop: enumerate CLFS Authentication Mode registry key.
        No options required. Works with any authenticated (non-admin) user.
        """
        pass

    def on_login(self, context, connection):
        build = connection.server_os_build
        if build is not None and build < MIN_BUILD:
            context.log.display(f"Not affected (build {build} < {MIN_BUILD})")
            return

        try:
            connection.trigger_winreg()
            dce = NXCRPCConnection(connection).connect(r"\winreg", rrp.MSRPC_UUID_RRP)
        except Exception as e:
            context.log.fail(f"Cannot connect to RemoteRegistry: {e}")
            return

        try:
            root = rrp.hOpenLocalMachine(dce)["phKey"]

            try:
                key = rrp.hBaseRegOpenKey(dce, root, REG_KEY)["phkResult"]
            except DCERPCException:
                context.log.display("Not vulnerable (CLFS Authentication key absent)")
                return

            try:
                _, mode = rrp.hBaseRegQueryValue(dce, key, REG_VAL)
            except DCERPCException:
                context.log.display("Not vulnerable (Mode value not found)")
                return

            mode = int(mode)
            if mode in (0, 1):
                label = "enforced" if mode == 0 else "learning"
                context.log.highlight(f"VULNERABLE to SignDrop : CLFS Authentication Mode={mode} ({label})")
            else:
                context.log.display(f"Not vulnerable (CLFS Authentication Mode={mode})")

        except Exception as e:
            context.log.fail(f"Registry read error: {e}")
        finally:
            try:
                dce.disconnect()
            except Exception:
                pass

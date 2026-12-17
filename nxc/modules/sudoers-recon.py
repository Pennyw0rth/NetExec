from nxc.helpers.misc import CATEGORY


class NXCModule:
    """
    Enumerate sudo configuration and writable sudoers drop-ins on Linux.

    Module by meisterlos
    """

    name = "sudoers-recon"
    description = (
        "Run sudo -l, highlight NOPASSWD, and find world-writable sudoers.d files."
    )
    supported_protocols = ["ssh"]
    category = CATEGORY.PRIVILEGE_ESCALATION

    def options(self, context, module_options):
        """No options available"""

    def on_login(self, context, connection):
        if getattr(connection, "server_os_platform", "") != "Linux":
            context.log.display("Target is not Linux; skipping sudoers-recon")
            return

        context.log.display("sudo -l (current user):")
        sudo_l = connection.execute("sudo -ln 2>&1")
        if sudo_l:
            for line in sudo_l.splitlines():
                context.log.highlight(line.rstrip())
                if "NOPASSWD" in line:
                    context.log.success(f"NOPASSWD rule: {line.rstrip()}")

        payload = (
            "find /etc/sudoers /etc/sudoers.d -type f 2>/dev/null | while IFS= read -r f; do "
            "perm=$(stat -c '%a' \"$f\" 2>/dev/null); "
            'echo "$perm $f"; done; '
            "find /etc/sudoers.d -type f -writable 2>/dev/null"
        )
        output = connection.execute(f'/bin/bash -c "{payload}"')
        if output:
            context.log.display("Sudoers file permissions / writable drop-ins:")
            for line in output.splitlines():
                if line.strip():
                    context.log.highlight(line.rstrip())
        else:
            context.log.info("Could not enumerate sudoers permissions")

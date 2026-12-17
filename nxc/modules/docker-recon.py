from nxc.helpers.misc import CATEGORY


class NXCModule:
    """
    Enumerate Docker access (group membership, socket) on Linux over SSH.

    Module by meisterlos
    """

    name = "docker-recon"
    description = "Check docker group membership and Docker socket permissions."
    supported_protocols = ["ssh"]
    category = CATEGORY.ENUMERATION

    def options(self, context, module_options):
        """No options available"""

    def on_login(self, context, connection):
        if getattr(connection, "server_os_platform", "") != "Linux":
            context.log.display("Target is not Linux; skipping docker-recon")
            return

        payload = (
            "id; groups 2>/dev/null; "
            "command -v docker >/dev/null && docker version --format '{{.Server.Version}}' 2>/dev/null || true; "
            "for s in /var/run/docker.sock /run/docker.sock; do "
            '[ -e "$s" ] && stat -c \'%a %U:%G %n\' "$s"; done'
        )
        output = connection.execute(f'/bin/bash -c "{payload}"')
        if not output:
            context.log.fail("No docker recon output")
            return

        context.log.success("Docker recon:")
        for line in output.splitlines():
            stripped = line.rstrip()
            if stripped:
                context.log.display(stripped)
                if stripped.startswith("666") and "sock" in stripped:
                    context.log.highlight(stripped)

from nxc.helpers.misc import CATEGORY


class NXCModule:
    """
    Map SSH trust relationships via authorized_keys and known_hosts on Linux.

    Module by meisterlos
    """

    name = "ssh-trust-recon"
    description = (
        "List authorized_keys and known_hosts files for lateral movement mapping."
    )
    supported_protocols = ["ssh"]
    category = CATEGORY.ENUMERATION

    def __init__(self):
        self.search_path = "/home /root"

    def options(self, context, module_options):
        r"""
        SEARCH_PATH    Space-separated roots (default: "/home /root")
        SHOW_ENTRIES   If true, print non-comment lines from each file (default: false)
        """
        self.show_entries = False
        if "SEARCH_PATH" in module_options:
            self.search_path = module_options["SEARCH_PATH"]
        if "SHOW_ENTRIES" in module_options:
            self.show_entries = str(module_options["SHOW_ENTRIES"]).lower() in (
                "1",
                "true",
                "yes",
            )

    def on_login(self, context, connection):
        if getattr(connection, "server_os_platform", "") != "Linux":
            context.log.display("Target is not Linux; skipping ssh-trust-recon")
            return

        find_cmd = (
            f"find {self.search_path} -type f \\( -name authorized_keys -o -name known_hosts "
            "-o -path '*/.ssh/authorized_keys' -o -path '*/.ssh/known_hosts' \\) "
            "-readable 2>/dev/null"
        )
        output = connection.execute(f'/bin/bash -c "{find_cmd}"')
        if not output:
            context.log.fail("No authorized_keys or known_hosts files found")
            return

        paths = [line.rstrip() for line in output.splitlines() if line.strip()]
        context.log.success(f"Found {len(paths)} trust file(s):")
        for path in paths:
            context.log.highlight(path)
            if not self.show_entries:
                continue
            cat_payload = f"sed 's/^[[:space:]]*//' \"{path}\" 2>/dev/null | grep-v '^##' | grep -v '^$'"
            entries = connection.execute(f'/bin/bash -c "{cat_payload}"')
            if entries:
                for entry in entries.splitlines():
                    context.log.display(f"  {entry[:200]}")

from nxc.helpers.args import DisplayDefaultsNotNone


def proto_args(parser, parents):
    telnet_parser = parser.add_parser("telnet", help="own stuff using TELNET", parents=parents, formatter_class=DisplayDefaultsNotNone)
    telnet_parser.add_argument("--port", type=int, default=23, help="TELNET port")
    telnet_parser.add_argument("--telnet-timeout", type=int, default=15, help="TELNET connection/read timeout")
    telnet_parser.add_argument("--login-wait", type=int, default=12, help="seconds to wait for the login prompt")

    cgroup = telnet_parser.add_argument_group("Command Execution")
    cgroup.add_argument("--get-output-timeout", type=int, default=30, help="seconds to wait for command output")
    cgroup.add_argument("--no-output", action="store_true", help="do not retrieve command output")
    cgroup.add_argument("-x", metavar="COMMAND", dest="execute", help="execute the specified command")

    return parser

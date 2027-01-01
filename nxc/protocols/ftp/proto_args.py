from argparse import BooleanOptionalAction
from nxc.helpers.args import DisplayDefaultsNotNone


def proto_args(parser, parents):
    ftp_parser = parser.add_parser("ftp", help="own stuff using FTP", parents=parents, formatter_class=DisplayDefaultsNotNone)
    ftp_parser.add_argument("--port", type=int, default=21, help="FTP port")
    ftp_parser.add_argument("--ftp-timeout", type=int, default=10, help="FTP connection and transfer timeout in seconds")

    cgroup = ftp_parser.add_argument_group("File Operations")
    cgroup.add_argument("--ls", metavar="DIRECTORY", nargs="?", const=".", help="List all files (including hidden) in the directory")
    cgroup.add_argument("--tree", metavar="DIRECTORY", nargs="?", const=".", help="Recursively list all files and directories under DIRECTORY")
    cgroup.add_argument("--cat", metavar="FILE", help="Display the contents of a file. Example: --cat /path/to/file")
    cgroup.add_argument("--get", metavar="FILE", help="Download a file")
    cgroup.add_argument("--get-folder", action="append", nargs=2, metavar=("REMOTE_DIR", "LOCAL_DIR"), help="Recursively download a remote directory, ex: /pub/data data")
    cgroup.add_argument("--recursive", default=True, action=BooleanOptionalAction, help="Recursively download subdirectories with --get-folder")
    cgroup.add_argument("--ignore-empty-folders", default=False, action="store_true", help="Ignore empty folders when downloading with --get-folder")
    cgroup.add_argument("--put", metavar=("LOCAL_FILE", "REMOTE_FILE"), nargs=2, help="Upload a file")
    cgroup.add_argument("--max-recurse-depth", type=int, default=50, help="Maximum directory depth to descend when using --tree/--get-folder")
    cgroup.add_argument("--max-file-size", type=int, default=100, metavar="MB", help="Skip files larger than this with --get-folder, 0 for no limit")
    cgroup.add_argument("--max-total-size", type=int, default=1024, metavar="MB", help="Stop --get-folder after downloading this much in total, 0 for no limit")
    return parser

from io import BytesIO
import os
from pathlib import Path
import re
from nxc.config import process_secret
from nxc.connection import connection
from nxc.helpers.logger import highlight
from nxc.helpers.path import sanitize_path_component
from nxc.logger import NXCAdapter
from ftplib import FTP, error_perm, error_temp

# Hard ceiling on recursion depth, independent of --max-recurse-depth, so a hostile
# or misbehaving server can't force unbounded recursion even if a larger value is passed
MAX_RECURSE_DEPTH_CEILING = 500
# Hard cap on the number of entries a single recursive walk will process, to bound
# memory/time usage against a server that returns an extremely large or crafted listing
MAX_RECURSE_ENTRIES = 50000

# Unix `ls -l` style LIST output, e.g.:
#   drwxr-xr-x    2 user     group        4096 Jan 01 00:00 dirname
#   lrwxrwxrwx    1 user     group          10 Jan 01 00:00 link -> target
UNIX_LIST_RE = re.compile(r"^(?P<type>[-dlbcps])[-rwxXsStT]{9}\s+\d+\s+\S+\s+\S+\s+\d+\s+\w+\s+\d+\s+[\d:]+\s+(?P<name>.+)$")
# Windows/IIS style LIST output, e.g.:
#   12-02-26  08:40AM       <DIR>          dirname
#   12-02-26  08:40AM                 1234 filename
WINDOWS_LIST_RE = re.compile(r"^\d{2}-\d{2}-\d{2,4}\s+\d{2}:\d{2}(?:AM|PM)\s+(?P<size><DIR>|\d+)\s+(?P<name>.+)$")


def parse_list_line(line):
    """Parse a single LIST response line (Unix 'ls -l' or Windows/IIS format).

    Returns an (name, is_dir) tuple, or None if the line could not be parsed.
    """
    match = UNIX_LIST_RE.match(line)
    if match:
        name = match.group("name")
        entry_type = match.group("type")
        if entry_type == "l" and " -> " in name:
            # Symlinks are rendered as "name -> target"; we only want the link's own name.
            # LIST gives us no reliable way to tell whether the target is a directory, so
            # treat it as a directory candidate: listing/downloading it will try to descend
            # into it, which safely resolves the question (and a symlink to a file just
            # fails to list and is skipped, same as any other entry we can't descend into)
            name = name.split(" -> ", 1)[0]
            return name, True
        return name, entry_type == "d"

    match = WINDOWS_LIST_RE.match(line)
    if match:
        return match.group("name"), match.group("size") == "<DIR>"

    return None


class ftp(connection):
    def __init__(self, args, db, host):
        self.protocol = "FTP"
        self.welcome_banner = ""

        super().__init__(args, db, host)

    def proto_logger(self):
        self.logger = NXCAdapter(
            extra={
                "protocol": "FTP",
                "host": self.host,
                "port": self.port,
                "hostname": self.hostname,
            }
        )

    def enum_host_info(self):
        welcome = self.conn.getwelcome()
        self.logger.debug(f"Welcome result: {welcome}")
        self.welcome_banner = " - ".join(line.removeprefix("220").lstrip() for line in welcome.splitlines())
        self.logger.debug(f"Remote version: {self.welcome_banner}")

    def print_host_info(self):
        self.logger.display(f"Banner: {self.welcome_banner}")

    def create_conn_obj(self):
        self.conn = FTP()
        try:
            self.conn.connect(host=self.host, port=self.port)
        except Exception as e:
            self.logger.debug(f"Error connecting to FTP host: {e}")
            return False
        return True

    def plaintext_login(self, username, password):
        if not self.conn.sock:
            self.create_conn_obj()
        try:
            self.logger.debug(self.conn.sock)
            resp = self.conn.login(user=username, passwd=password)
            self.logger.debug(f"Response: {resp}")
        except Exception as e:
            self.logger.fail(f"{username}:{process_secret(password)} (Response:{e})")
            return False

        # 230 is "User logged in, proceed" response, ftplib raises an exception on failed login
        if "230" in resp:
            self.logger.debug(f"Host: {self.host} Port: {self.port}")
            self.db.add_host(self.host, self.port, self.welcome_banner)

            cred_id = self.db.add_credential(username, password)

            host_id = self.db.get_hosts(self.host)[0].id
            self.db.add_loggedin_relation(cred_id, host_id)

            if username in ["anonymous", ""]:
                self.logger.success(f"{username}:{process_secret(password)} {highlight('- Anonymous Login!')}")
            else:
                self.logger.success(f"{username}:{process_secret(password)}")

        if self.args.ls:
            # If the default directory is specified, then we will list the current directory
            if self.args.ls == ".":
                files = self.list_directory_full()
                # If files is false, then we encountered an exception
                if not files:
                    return False
                # If there are files, then we can list the files
                self.logger.display("Directory Listing")
                for file in files:
                    self.logger.highlight(file)
            else:
                # If the default directory is not specified, then we will list the specified directory
                self.logger.display(f"Directory Listing for {self.args.ls}")
                # Change to the specified directory
                try:
                    self.conn.cwd(self.args.ls)
                except error_perm as error_message:
                    self.logger.fail(f"Failed to change directory. Response: ({error_message})")
                    self.conn.close()
                    return False
                # List the files in the specified directory
                files = self.list_directory_full()
                for file in files:
                    self.logger.highlight(file)

        if self.args.tree:
            target_dir = self.args.tree
            self.logger.display(f"Recursive directory listing for {target_dir}")
            for entry in self.list_tree(target_dir):
                self.logger.highlight(entry)

        if self.args.get:
            self.get_file(f"{self.args.get}")

        if self.args.put:
            self.put_file(self.args.put[0], self.args.put[1])

        if not self.args.continue_on_success:
            return True

    def disconnect(self):
        self.conn.close()

    def list_directory_full(self):
        # in the future we can use mlsd/nlst if we want, but this gives a full output like `ls -la`
        # ftplib's "dir" prints directly to stdout, and "nlst" only returns the folder name, not full details
        files = []
        try:
            self.conn.retrlines("LIST -a", callback=files.append)
        except error_perm as error_message:
            self.logger.fail(f"Failed to list directory. Response: ({error_message})")
            self.conn.close()
            return False
        except error_temp as e:
            self.logger.fail(e)
            self.conn.close()
            return False
        return files

    def list_entries(self, path):
        """List (name, is_dir) tuples for the given remote directory path.

        Prefers MLSD (RFC 3659), which gives a structured type=dir/file listing, and
        falls back to parsing LIST output (Unix and Windows/IIS formats) for servers
        that don't support MLSD. Caps how many entries a single directory's listing can
        contribute, so one hostile/crafted directory with a huge number of entries can't
        exhaust memory before the caller's own total-entry cap ever gets a chance to apply.
        """
        entries = []
        try:
            for name, facts in self.conn.mlsd(path):
                if len(entries) >= MAX_RECURSE_ENTRIES:
                    self.logger.debug(f"MLSD listing of {path} exceeded {MAX_RECURSE_ENTRIES} entries, truncating")
                    break
                entry_type = facts.get("type", "")
                if name in (".", "..") or entry_type in ("cdir", "pdir"):
                    continue
                entries.append((name, entry_type == "dir"))
            return entries
        except Exception as e:
            # Any failure (unsupported command, malformed response, ...) falls back to LIST
            self.logger.debug(f"MLSD unavailable for {path} ({e}), falling back to LIST")

        # retrlines has no early-abort hook, so once truncated we keep draining the data
        # connection (discarding lines) rather than buffering them, to stay bounded in
        # memory while still letting the underlying FTP transfer finish cleanly
        lines = []

        def collect(line):
            if len(lines) < MAX_RECURSE_ENTRIES:
                lines.append(line)

        self.conn.retrlines(f"LIST {path}", callback=collect)

        if len(lines) >= MAX_RECURSE_ENTRIES:
            self.logger.debug(f"LIST listing of {path} exceeded {MAX_RECURSE_ENTRIES} entries, truncating")

        for line in lines:
            parsed = parse_list_line(line)
            if parsed is None:
                self.logger.debug(f"Could not parse LIST line: {line!r}")
                continue
            name, is_dir = parsed
            if name in (".", ".."):
                continue
            entries.append((name, is_dir))
        return entries

    def list_tree(self, remote_dir, rel_parts=(), depth=0, entry_count=None):
        """Recursively list remote_dir (an explicit remote path), returning display lines.

        Every directory is addressed by its full remote path (built from remote_dir and the
        raw entry names returned by the server) rather than by changing the connection's
        working directory, so no cwd state is tracked or restored.

        FTP's LIST/MLSD responses give no reliable, cross-server way to detect a symlink
        loop, so the real guard against a pathological/hostile tree is a hard depth cap
        (self.args.max_recurse_depth, itself capped) plus a hard cap on the total number of
        entries processed. One subdirectory that can't be listed doesn't abort its siblings.
        """
        if entry_count is None:
            entry_count = [0]

        max_depth = min(getattr(self.args, "max_recurse_depth", 50) or 50, MAX_RECURSE_DEPTH_CEILING)
        if depth > max_depth:
            self.logger.debug(f"Max recursion depth ({max_depth}) reached under {remote_dir}, not descending further")
            return []

        remote_path = "/".join((remote_dir.rstrip("/"), *rel_parts)) if rel_parts else remote_dir
        try:
            entries = self.list_entries(remote_path)
        except Exception as e:
            self.logger.fail(f"Failed to list {remote_path}: {e}")
            return []

        lines = []
        for name, is_dir in entries:
            entry_count[0] += 1
            if entry_count[0] > MAX_RECURSE_ENTRIES:
                self.logger.fail(f"Recursive listing exceeded {MAX_RECURSE_ENTRIES} entries, aborting the remainder to bound resource use")
                return lines

            entry_rel = (*rel_parts, name)
            path = "/".join(entry_rel)
            lines.append(f"{path}/" if is_dir else path)
            if is_dir:
                lines.extend(self.list_tree(remote_dir, entry_rel, depth + 1, entry_count))
        return lines

    def download_folder(self, remote_dir, dest, rel_parts=(), depth=0, entry_count=None):
        """Recursively download remote_dir (an explicit remote path) into dest.

        Mirrors list_tree's explicit-path addressing (no cwd tracking) and depth/entry
        guards. Every path component used to build a local filesystem path is sanitized
        with sanitize_path_component() and the resulting path is double-checked to stay
        under dest, since remote directory/file names are attacker-controlled input from
        the FTP server. One entry that can't be downloaded or created doesn't abort the
        rest of the tree - it's logged and skipped.
        """
        if entry_count is None:
            entry_count = [0]

        max_depth = min(getattr(self.args, "max_recurse_depth", 50) or 50, MAX_RECURSE_DEPTH_CEILING)
        if depth > max_depth:
            self.logger.debug(f"Max recursion depth ({max_depth}) reached under {remote_dir}, not descending further")
            return True

        remote_path = "/".join((remote_dir.rstrip("/"), *rel_parts)) if rel_parts else remote_dir
        try:
            entries = self.list_entries(remote_path)
        except Exception as e:
            self.logger.fail(f"Failed to list {remote_path}: {e}")
            return False

        destination_path = Path(dest).resolve()
        local_dir = Path(dest, *(sanitize_path_component(part) for part in rel_parts))
        resolved_dir = local_dir.resolve()
        if resolved_dir != destination_path and destination_path not in resolved_dir.parents:
            self.logger.fail(f"Path traversal detected under {remote_path}, skipping")
            return False

        if not entries and self.args.ignore_empty_folders:
            self.logger.debug(f"Skipping empty folder {remote_path}")
            return True

        try:
            os.makedirs(local_dir, exist_ok=True)
        except OSError as e:
            self.logger.fail(f"Failed to create local directory {local_dir}: {e}")
            return False

        for name, is_dir in entries:
            entry_count[0] += 1
            if entry_count[0] > MAX_RECURSE_ENTRIES:
                self.logger.fail(f"Recursive download exceeded {MAX_RECURSE_ENTRIES} entries, aborting the remainder to bound resource use")
                return False

            entry_rel = (*rel_parts, name)
            if is_dir:
                if self.args.recursive:
                    self.download_folder(remote_dir, dest, entry_rel, depth + 1, entry_count)
                continue

            local_path = Path(local_dir, sanitize_path_component(name))
            resolved = local_path.resolve()
            if destination_path not in resolved.parents:
                self.logger.fail(f"Path traversal detected in {name!r}, skipping")
                continue

            try:
                self.get_file(f"{remote_path}/{name}", dest_path=str(local_path), ensure_binary=False)
            except Exception as e:
                self.logger.fail(f"Failed to download {remote_path}/{name}: {e}")
        return True

    def get_folder(self):
        for remote_dir, dest in self.args.get_folder:
            try:
                if self.conn.encoding == "utf-8":
                    self.conn.sendcmd("TYPE I")
            except Exception as e:
                self.logger.fail(f"Failed to set binary transfer mode: {e}")
                continue
            if self.download_folder(remote_dir, dest):
                self.logger.success(f"Folder '{remote_dir}' was downloaded to '{dest}'")

    def get_file(self, filename, dest_path=None, ensure_binary=True):
        # dest_path lets callers (e.g. the recursive downloader) choose exactly where the
        # file lands locally; otherwise it's dropped in the cwd under its remote basename
        try:
            if dest_path is None:
                downloaded_file = filename.split("/")[-1]
            else:
                downloaded_file = dest_path
                parent_dir = os.path.dirname(downloaded_file)
                if parent_dir:
                    os.makedirs(parent_dir, exist_ok=True)
            # Check if the current connection is ASCII (ASCII does not support .size())
            if ensure_binary and self.conn.encoding == "utf-8":
                # Switch the connection to binary
                self.conn.sendcmd("TYPE I")
            # Attempt to download the file
            with open(downloaded_file, "wb") as f:
                self.conn.retrbinary(f"RETR {filename}", f.write)
        except error_perm as error_message:
            self.logger.fail(f"Failed to download the file. Response: ({error_message})")
            return False
        except FileNotFoundError:
            self.logger.fail("Failed to download the file. Response: (No such file or directory.)")
            return False
        except OSError as e:
            self.logger.fail(f"Failed to download the file. Local filesystem error: {e}")
            return False
        # Check if the file was downloaded
        if os.path.isfile(downloaded_file):
            self.logger.success(f"Downloaded: {filename}")
            return True
        else:
            self.logger.fail(f"Failed to download: {filename}")
            return False

    def put_file(self, local_file, remote_file):
        try:
            # Attempt to upload the file
            with open(local_file, "rb") as f:
                self.conn.storbinary(f"STOR {remote_file}", f)
        except error_perm as error_message:
            self.logger.fail(f"Failed to upload file. Response: ({error_message})")
            return False
        except FileNotFoundError:
            self.logger.fail(f"Failed to upload file. {local_file} does not exist locally.")
            return False
        # Check if the file was uploaded
        if self.conn.size(remote_file) is not None:
            self.logger.success(f"Uploaded: {local_file} to {remote_file}")
        else:
            self.logger.fail(f"Failed to upload: {local_file} to {remote_file}")

    def cat(self):
        # Extract the filename from the path
        remote_file = self.args.cat
        try:
            # Check if the current connection is ASCII (ASCII does not support .size())
            if self.conn.encoding == "utf-8":
                # Switch the connection to binary
                self.conn.sendcmd("TYPE I")
            # Attempt to get the file content
            buf = BytesIO()
            self.conn.retrbinary(f"RETR {remote_file}", buf.write)
        except error_perm as error_message:
            self.logger.fail(f"Failed to get file content. Response: ({error_message})")
            return False
        except FileNotFoundError:
            self.logger.fail("Failed to get file content. Response: (No such file or directory.)")
            return False

        try:
            for line in buf.getvalue().decode().splitlines():
                self.logger.highlight(line)
        except UnicodeDecodeError as e:
            self.logger.fail(f"File is not in UTF-8: {e}")

    def supported_commands(self):
        raw_supported_commands = self.conn.sendcmd("HELP")
        supported_commands = [item for sublist in (x.split() for x in raw_supported_commands.split("\n")[1:-1]) for item in sublist]
        self.logger.debug(f"Supported commands: {supported_commands}")
        return supported_commands

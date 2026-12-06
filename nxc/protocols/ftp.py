import contextlib
from io import BytesIO
import os
import tempfile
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
DEFAULT_RECURSE_DEPTH = 50
MIB = 1024 * 1024
# list_entries() marker for a symlink that points to a directory. It is truthy, so it still
# reads as "a directory", but --tree/--get-folder don't descend into it: following directory
# links would download the same content twice (link and real path) and loop on links like "x -> ."
SYMLINK_DIR = "symlink-dir"


class DownloadLimitExceeded(Exception):
    """Raised from a RETR write callback once a file exceeds its byte budget."""


def display_safe(text):
    """Escape control characters in server-supplied text before it reaches the terminal."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in str(text))


def parse_mlsd_line(line):
    """Parse one MLSD line ("fact=value;fact=value; name") into (name, facts), as ftplib.mlsd does."""
    facts_found, _, name = line.rstrip("\r\n").partition(" ")
    facts = {}
    for fact in facts_found[:-1].split(";"):
        key, _, value = fact.partition("=")
        facts[key.lower()] = value
    return name, facts


# Unix `ls -l` style LIST output, e.g.:
#   drwxr-xr-x    2 user     group        4096 Jan 01 00:00 dirname
#   lrwxrwxrwx    1 user     group          10 Jan 01 00:00 link -> target
UNIX_LIST_RE = re.compile(r"^(?P<type>[-dlbcps])[-rwxXsStT]{9}[.+@]?\s+\d+\s+\S+\s+\S+\s+\d+\s+\w+\s+\d+\s+[\d:]+\s+(?P<name>.+)$")
# Windows/IIS style LIST output, e.g.:
#   12-02-26  08:40AM       <DIR>          dirname
#   12-02-26  08:40AM                 1234 filename
WINDOWS_LIST_RE = re.compile(r"^\d{2}-\d{2}-\d{2,4}\s+\d{2}:\d{2}(?:AM|PM)\s+(?P<size><DIR>|\d+)\s+(?P<name>.+)$")


def parse_list_line(line):
    """Parse a single LIST response line (Unix 'ls -l' or Windows/IIS format).

    Returns a (name, is_dir) tuple, or None if the line could not be parsed. is_dir is
    None for symlinks: LIST doesn't say whether the target is a directory, so the caller
    has to resolve it.
    """
    match = UNIX_LIST_RE.match(line)
    if match:
        name = match.group("name")
        entry_type = match.group("type")
        if entry_type == "l" and " -> " in name:
            # Symlinks are rendered as "name -> target"; we only want the link's own name
            return name.split(" -> ", 1)[0], None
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
        self.conn = FTP(timeout=getattr(self.args, "ftp_timeout", None) or None)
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
                    self.logger.highlight(display_safe(file))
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
                files = self.list_directory_full() or []
                for file in files:
                    self.logger.highlight(display_safe(file))

        if self.args.tree:
            target_dir = self.args.tree
            self.logger.display(f"Recursive directory listing for {target_dir}")
            for entry in self.list_tree(target_dir):
                self.logger.highlight(display_safe(entry))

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

    def _retrlines_bounded(self, cmd):
        """Run a listing command, keeping at most MAX_RECURSE_ENTRIES lines in memory.

        retrlines has no early-abort hook, so once the cap is hit the remaining lines are
        drained and discarded, which keeps memory bounded and leaves the control connection
        in a clean state.
        """
        lines = []

        def collect(line):
            if len(lines) < MAX_RECURSE_ENTRIES:
                lines.append(line)

        self.conn.retrlines(cmd, callback=collect)
        if len(lines) >= MAX_RECURSE_ENTRIES:
            self.logger.debug(f"{cmd.split(' ', 1)[0]} listing exceeded {MAX_RECURSE_ENTRIES} entries, truncating")
        return lines

    def _is_remote_dir(self, path):
        """Resolve whether a symlink points to a directory by trying to CWD into it."""
        try:
            original = self.conn.pwd()
        except Exception as e:
            self.logger.debug(f"PWD failed ({e}), treating {path} as a file")
            return False
        try:
            self.conn.cwd(path)
        except Exception:
            return False
        try:
            self.conn.cwd(original)
        except Exception as e:
            self.logger.debug(f"Failed to return to {original} after probing {path}: {e}")
        return True

    def _request_unique_fact(self):
        """Ask MLSD to include the RFC 3659 "unique" fact (a per-object id, e.g. device+inode).

        Servers that support it let the walkers recognise an object they already visited
        through another name (directory symlinks, loops, file symlinks, bind mounts). Servers
        that don't simply ignore the request.
        """
        with contextlib.suppress(Exception):
            self.conn.sendcmd("OPTS MLST type;size;modify;unique;")

    def list_entries(self, path, unique_ids=None):
        """List (name, is_dir) tuples for the given remote directory path.

        If unique_ids is a dict, it is filled with name -> MLSD "unique" fact (and "." for the
        directory itself) for servers that report one.

        Prefers MLSD (RFC 3659), which gives a structured type=dir/file listing, and
        falls back to parsing LIST output (Unix and Windows/IIS formats) for servers
        that don't support MLSD. Both are read through _retrlines_bounded, so a single
        directory can't push more than MAX_RECURSE_ENTRIES lines into memory. Symlinks
        are resolved with a CWD probe instead of being guessed.
        """
        entries = []
        try:
            for line in self._retrlines_bounded(f"MLSD {path}"):
                name, facts = parse_mlsd_line(line)
                entry_type = facts.get("type", "").lower()
                if unique_ids is not None and facts.get("unique"):
                    if entry_type == "cdir":
                        unique_ids["."] = facts["unique"]
                    elif name not in (".", "..") and entry_type != "pdir":
                        unique_ids[name] = facts["unique"]
                if not name or name in (".", "..") or entry_type in ("cdir", "pdir"):
                    continue
                if entry_type.startswith(("os.unix=slink", "os.unix=symlink")):
                    entries.append((name, None))
                else:
                    entries.append((name, entry_type == "dir"))
        except Exception as e:
            # Any failure (unsupported command, malformed response, ...) falls back to LIST
            self.logger.debug(f"MLSD unavailable for {path} ({e}), falling back to LIST")
            entries = []
            if unique_ids is not None:
                unique_ids.clear()
            for line in self._retrlines_bounded(f"LIST {path}"):
                parsed = parse_list_line(line)
                if parsed is None:
                    self.logger.debug(f"Could not parse LIST line: {line!r}")
                    continue
                if parsed[0] in (".", ".."):
                    continue
                entries.append(parsed)

        base = path.rstrip("/")
        return [(name, (SYMLINK_DIR if self._is_remote_dir(f"{base}/{name}") else False) if is_dir is None else is_dir) for name, is_dir in entries]

    def _max_depth(self):
        depth = getattr(self.args, "max_recurse_depth", None)
        if depth is None:
            depth = DEFAULT_RECURSE_DEPTH
        return max(0, min(depth, MAX_RECURSE_DEPTH_CEILING))

    def _seen_before(self, state, unique_id):
        """Record an MLSD unique id; True if this object was already visited under another name."""
        if not unique_id:
            return False
        if unique_id in state["visited"]:
            return True
        state["visited"].add(unique_id)
        return False

    def _root_unique_id(self, path, unique_ids):
        """Unique id of the directory being walked, so a link back to it (e.g. "loop -> ..") is caught.

        Taken from MLSD's "cdir" entry when the server sends one, otherwise from MLST.
        """
        if unique_ids.get("."):
            return unique_ids["."]
        try:
            resp = self.conn.sendcmd(f"MLST {path}")
        except Exception:
            return None
        for line in resp.splitlines()[1:]:
            if line.startswith(" "):
                return parse_mlsd_line(line[1:])[1].get("unique")
        return None

    def list_tree(self, remote_dir, rel_parts=(), depth=0, state=None):
        """Recursively list remote_dir (an explicit remote path), returning display lines.

        Every directory is addressed by its full remote path (built from remote_dir and the
        raw entry names returned by the server) rather than by changing the connection's
        working directory, so no cwd state is tracked or restored.

        Directories and files the server reports with an MLSD "unique" id already seen are
        listed once and marked as duplicates instead of being walked again, which stops
        symlink loops and double listings. Directory symlinks seen through LIST are shown but
        not followed. For servers with neither, a hard depth cap (self.args.max_recurse_depth,
        itself capped) and a total entry cap bound the walk. One subdirectory that can't be
        listed doesn't abort its siblings.
        """
        if state is None:
            self._request_unique_fact()
            state = {"entries": 0, "visited": set()}

        max_depth = self._max_depth()
        if depth > max_depth:
            self.logger.debug(f"Max recursion depth ({max_depth}) reached under {remote_dir}, not descending further")
            return []

        remote_path = "/".join((remote_dir.rstrip("/"), *rel_parts)) if rel_parts else remote_dir
        unique_ids = {}
        try:
            entries = self.list_entries(remote_path, unique_ids)
        except Exception as e:
            self.logger.fail(f"Failed to list {display_safe(remote_path)}: {e}")
            return []
        if depth == 0 and unique_ids:
            self._seen_before(state, self._root_unique_id(remote_path, unique_ids))

        lines = []
        for name, is_dir in entries:
            state["entries"] += 1
            if state["entries"] > MAX_RECURSE_ENTRIES:
                self.logger.fail(f"Recursive listing exceeded {MAX_RECURSE_ENTRIES} entries, aborting the remainder to bound resource use")
                return lines

            entry_rel = (*rel_parts, name)
            path = "/".join(entry_rel)
            if is_dir is SYMLINK_DIR:
                lines.append(f"{path}/ (symlink, not followed)")
                continue
            if self._seen_before(state, unique_ids.get(name)):
                lines.append(f"{path}{'/' if is_dir else ''} (same object as an entry already listed)")
                continue
            lines.append(f"{path}/" if is_dir else path)
            if is_dir:
                lines.extend(self.list_tree(remote_dir, entry_rel, depth + 1, state))
        return lines

    def _download_limits(self):
        """Per-file and total byte budgets for --get-folder (None = unlimited)."""
        file_mb = getattr(self.args, "max_file_size", None)
        total_mb = getattr(self.args, "max_total_size", None)
        return (file_mb * MIB if file_mb else None), (total_mb * MIB if total_mb else None)

    def download_folder(self, remote_dir, dest, rel_parts=(), depth=0, state=None):
        """Recursively download remote_dir (an explicit remote path) into dest.

        Mirrors list_tree's explicit-path addressing (no cwd tracking) and depth/entry
        guards. Every path component used to build a local filesystem path is sanitized
        with sanitize_path_component() and the resulting path is double-checked to stay
        under dest, since remote directory/file names are attacker-controlled input from
        the FTP server. Remote names that sanitize to the same local path are downloaded
        once and the rest skipped, rather than silently overwriting each other. Per-file
        and total byte budgets (--max-file-size/--max-total-size) bound disk use. One entry
        that can't be downloaded or created doesn't abort the rest of the tree - it's
        logged and skipped.
        """
        if state is None:
            file_limit, total_limit = self._download_limits()
            self._request_unique_fact()
            state = {"entries": 0, "bytes": 0, "paths": set(), "visited": set(), "file_limit": file_limit, "total_limit": total_limit}

        max_depth = self._max_depth()
        if depth > max_depth:
            self.logger.debug(f"Max recursion depth ({max_depth}) reached under {remote_dir}, not descending further")
            return True

        remote_path = "/".join((remote_dir.rstrip("/"), *rel_parts)) if rel_parts else remote_dir
        unique_ids = {}
        try:
            entries = self.list_entries(remote_path, unique_ids)
        except Exception as e:
            self.logger.fail(f"Failed to list {display_safe(remote_path)}: {e}")
            return False
        if depth == 0 and unique_ids:
            self._seen_before(state, self._root_unique_id(remote_path, unique_ids))

        destination_path = Path(dest).resolve()
        local_dir = Path(dest, *(sanitize_path_component(part) for part in rel_parts))
        resolved_dir = local_dir.resolve()
        if resolved_dir != destination_path and destination_path not in resolved_dir.parents:
            self.logger.fail(f"Path traversal detected under {display_safe(remote_path)}, skipping")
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
            state["entries"] += 1
            if state["entries"] > MAX_RECURSE_ENTRIES:
                self.logger.fail(f"Recursive download exceeded {MAX_RECURSE_ENTRIES} entries, aborting the remainder to bound resource use")
                return False

            entry_rel = (*rel_parts, name)
            if is_dir is SYMLINK_DIR:
                self.logger.display(f"Not following directory symlink {display_safe('/'.join(entry_rel))}")
                continue
            if self._seen_before(state, unique_ids.get(name)):
                self.logger.display(f"Skipping {display_safe('/'.join(entry_rel))}: same object as an entry already downloaded (symlink or loop)")
                continue
            if is_dir:
                if self.args.recursive:
                    self.download_folder(remote_dir, dest, entry_rel, depth + 1, state)
                continue

            remote_file = f"{remote_path.rstrip('/')}/{name}"
            local_path = Path(local_dir, sanitize_path_component(name))
            resolved = local_path.resolve()
            if destination_path not in resolved.parents:
                self.logger.fail(f"Path traversal detected in {display_safe(name)!r}, skipping")
                continue

            # Case-insensitive key: two remote names must not land on the same local file
            # on case-insensitive filesystems either
            key = str(resolved).casefold()
            if key in state["paths"]:
                self.logger.fail(f"{display_safe(remote_file)} maps to an already downloaded local file {local_path}, skipping")
                continue

            limit = state["file_limit"]
            if state["total_limit"] is not None:
                remaining = state["total_limit"] - state["bytes"]
                if remaining <= 0:
                    self.logger.fail(f"--max-total-size reached, not downloading the rest of {display_safe(remote_dir)}")
                    return False
                limit = remaining if limit is None else min(limit, remaining)

            state["paths"].add(key)
            try:
                written = self.get_file(remote_file, dest_path=str(local_path), ensure_binary=False, max_bytes=limit)
            except Exception as e:
                self.logger.fail(f"Failed to download {display_safe(remote_file)}: {e}")
                continue
            if written:
                state["bytes"] += written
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
                self.logger.success(f"Folder '{display_safe(remote_dir)}' was downloaded to '{dest}'")

    def _abort_transfer(self):
        """Resync the control connection after a RETR was cut short on our side."""
        try:
            self.conn.voidresp()
        except Exception as e:
            self.logger.debug(f"Transfer aborted: {e}")

    def get_file(self, filename, dest_path=None, ensure_binary=True, max_bytes=None):
        """Download filename to dest_path (or its basename in the cwd).

        The data goes to a temporary file next to the destination and is only renamed into
        place once the transfer completes, so a failed or oversized transfer leaves nothing
        behind. With max_bytes set, files the server reports (SIZE) or turns out to be larger
        are skipped. Returns the number of bytes written (truthy on success), or False.
        """
        safe_name = display_safe(filename)
        downloaded_file = filename.split("/")[-1] if dest_path is None else dest_path
        parent_dir = os.path.dirname(downloaded_file) or "."
        tmp_path = None
        try:
            os.makedirs(parent_dir, exist_ok=True)
            # Check if the current connection is ASCII (ASCII does not support .size())
            if ensure_binary and self.conn.encoding == "utf-8":
                # Switch the connection to binary
                self.conn.sendcmd("TYPE I")
            if max_bytes is not None:
                try:
                    # retrlines() (used for listings) switches the session to ASCII, where
                    # many servers refuse SIZE
                    self.conn.voidcmd("TYPE I")
                    reported = self.conn.size(filename)
                except Exception:
                    reported = None
                if reported is not None and reported > max_bytes:
                    self.logger.fail(f"Skipping {safe_name}: {reported} bytes exceeds the download limit ({max_bytes} bytes)")
                    return False

            written = 0
            fd, tmp_path = tempfile.mkstemp(dir=parent_dir, prefix=".nxc-ftp-", suffix=".part")
            with os.fdopen(fd, "wb") as f:
                def write(chunk):
                    nonlocal written
                    written += len(chunk)
                    if max_bytes is not None and written > max_bytes:
                        raise DownloadLimitExceeded
                    f.write(chunk)

                try:
                    self.conn.retrbinary(f"RETR {filename}", write)
                except DownloadLimitExceeded:
                    self._abort_transfer()
                    self.logger.fail(f"Skipping {safe_name}: exceeds the download limit ({max_bytes} bytes)")
                    return False
            os.replace(tmp_path, downloaded_file)
            tmp_path = None
        except error_perm as error_message:
            self.logger.fail(f"Failed to download the file. Response: ({error_message})")
            return False
        except FileNotFoundError:
            self.logger.fail("Failed to download the file. Response: (No such file or directory.)")
            return False
        except TimeoutError:
            self.logger.fail(f"Timed out downloading {safe_name}")
            return False
        except OSError as e:
            self.logger.fail(f"Failed to download the file. Local filesystem error: {e}")
            return False
        finally:
            if tmp_path is not None:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_path)
        self.logger.success(f"Downloaded: {safe_name}")
        return written or True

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

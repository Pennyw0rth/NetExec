import contextlib
import re
import socket
import time

from nxc.config import process_secret
from nxc.connection import connection, highlight
from nxc.logger import NXCAdapter

# Telnet IAC command bytes (RFC 854)
IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
OPT_ECHO, OPT_SGA = 1, 3

ANSI_RE = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]")
LOGIN_RE = re.compile(r"(user ?name|login)\s*:\s*$", re.I)
PASS_RE = re.compile(r"pass(word)?\s*:\s*$", re.I)
# A CLI prompt: a non-space char (end of hostname/path) then '#', '>', '$' or '%' at the tail
PROMPT_RE = re.compile(r"\S[ \t]*[#>$%][ \t]*$")
PAGER_RE = re.compile(r"(-- MORE --|press any key|space to|continue)", re.I)
FAIL_RE = re.compile(r"(incorrect|invalid|failed|denied|authentication fail)", re.I)


def _clean(raw):
    """Strip telnet ANSI escapes and non-printable bytes from a chunk."""
    raw = ANSI_RE.sub(b"", raw)
    return "".join(chr(b) for b in raw if b in (9, 10, 13) or 32 <= b < 127)


class TelnetClient:
    """Minimal telnet client over a raw socket.

    Python 3.13 removed the stdlib telnetlib, so we handle option negotiation
    ourselves: we offer nothing and refuse every option the server asks us to
    enable, only agreeing to let the server ECHO/SGA so output keeps flowing.
    """

    def __init__(self, sock):
        self.s = sock
        self.inbuf = bytearray()

    def _send(self, data):
        with contextlib.suppress(OSError):
            self.s.sendall(data)

    def _process_iac(self, data):
        self.inbuf += data
        out = bytearray()
        i, n = 0, len(self.inbuf)
        while i < n:
            b = self.inbuf[i]
            if b == IAC:
                if i + 1 >= n:
                    break
                cmd = self.inbuf[i + 1]
                if cmd in (DO, DONT, WILL, WONT):
                    if i + 2 >= n:
                        break
                    opt = self.inbuf[i + 2]
                    if cmd == DO:
                        self._send(bytes([IAC, WONT, opt]))
                    elif cmd == WILL:
                        self._send(bytes([IAC, DO, opt]) if opt in (OPT_ECHO, OPT_SGA) else bytes([IAC, DONT, opt]))
                    elif cmd == DONT:
                        self._send(bytes([IAC, WONT, opt]))
                    elif cmd == WONT:
                        self._send(bytes([IAC, DONT, opt]))
                    i += 3
                    continue
                elif cmd == SB:
                    j = self.inbuf.find(bytes([IAC, SE]), i + 2)
                    if j == -1:
                        break
                    i = j + 2
                    continue
                elif cmd == IAC:
                    out.append(IAC)
                    i += 2
                    continue
                else:
                    i += 2
                    continue
            else:
                out.append(b)
                i += 1
        self.inbuf = self.inbuf[i:]
        return _clean(bytes(out))

    def read_until(self, patterns, quiet=1.2, cap=20.0):
        """Read until one of the regex patterns matches the tail, or the link goes quiet, or cap seconds pass."""
        buf = []
        last = time.time()
        start = time.time()
        while time.time() - start < cap:
            try:
                data = self.s.recv(4096)
                if not data:
                    break
                txt = self._process_iac(data)
                if txt:
                    buf.append(txt)
                    last = time.time()
                    tail = "".join(buf)[-200:]
                    if PAGER_RE.search(tail):
                        self._send(b" ")
                    for p in patterns:
                        if p.search(tail):
                            return "".join(buf), p
            except TimeoutError:
                if time.time() - last >= quiet:
                    break
            except OSError:
                break
        return "".join(buf), None

    def sendline(self, line):
        self._send(line.encode() + b"\r\n")

    def close(self):
        with contextlib.suppress(OSError):
            self.s.close()


class telnet(connection):
    def __init__(self, args, db, host):
        self.protocol = "TELNET"
        self.banner = ""
        self.server_os_platform = "Unknown"
        self.shell_access = False
        self.admin_privs = False
        super().__init__(args, db, host)

    def proto_flow(self):
        self.logger.debug("Kicking off proto_flow")
        self.proto_logger()
        if self.create_conn_obj():
            self.enum_host_info()
            self.print_host_info()
            # run on a successful login, or as a null session (e.g. to run an auth-bypass module with no credentials)
            if self.login() or (self.username == "" and self.password == ""):
                if hasattr(self.args, "module") and self.args.module:
                    self.load_modules()
                    self.logger.debug("Calling modules")
                    self.call_modules()
                else:
                    self.logger.debug("Calling command arguments")
                    self.call_cmd_args()
            self.disconnect()

    def proto_logger(self):
        self.logger = NXCAdapter(
            extra={
                "protocol": "TELNET",
                "host": self.host,
                "port": self.port,
                "hostname": self.hostname,
            }
        )

    def _open_client(self):
        """Open a fresh socket + telnet client. Each login attempt needs its own, since the login prompt is consumed once."""
        sock = socket.create_connection((self.host, self.port), timeout=self.args.telnet_timeout)
        # short per-recv poll so read_until can detect idle (quiet) periods; the cap argument bounds the total wait
        sock.settimeout(0.5)
        return TelnetClient(sock)

    def create_conn_obj(self):
        """Verify the target speaks telnet and grab the initial banner."""
        try:
            client = self._open_client()
        except OSError:
            return False
        text, _ = client.read_until([LOGIN_RE, PASS_RE, PROMPT_RE], quiet=1.5, cap=self.args.login_wait)
        self.banner = " ".join(text.split())[:120]
        client.close()
        return True

    def enum_host_info(self):
        self.logger.debug(f"Telnet banner: {self.banner}")
        self.db.add_host(self.host, self.port, self.banner)

    def print_host_info(self):
        self.logger.display(self.banner if self.banner else "Telnet service (no banner)")

    def plaintext_login(self, username, password):
        self.username = username
        self.password = password
        try:
            client = self._open_client()
        except OSError as e:
            self.logger.fail(f"{username}:{process_secret(password)} Connection failed: {e}")
            return False

        try:
            authed, tail, sent_pass = self._do_login(client, username, password)
        except OSError as e:
            self.logger.debug(f"Telnet login error on {self.host}: {e}")
            client.close()
            self.logger.fail(f"{username}:{process_secret(password)}")
            return False

        if not authed:
            client.close()
            self.logger.fail(f"{username}:{process_secret(password)}")
            return False

        self.conn = client
        cred_id = self.db.add_credential("plaintext", username, password)
        self.check_shell(cred_id, tail)

        pwless = " (No password required!)" if not sent_pass else ""
        display = f"{self.server_os_platform}{pwless}{' - Shell access!' if self.shell_access else ''}"
        self.logger.success(f"{username}:{process_secret(password)} {self.mark_pwned()} {highlight(display)}")
        return True

    def _do_login(self, client, username, password):
        """Drive the login prompts. Devices vary: some ask username then password, some password only, some show a press-any-key banner first, in any order. Returns (authed, tail, sent_pass); sent_pass is False when the device granted access without ever asking for a password."""
        authed = False
        sent_pass = False
        pressed_any = False
        text, hit = client.read_until([PROMPT_RE, LOGIN_RE, PASS_RE], quiet=1.5, cap=self.args.login_wait)
        for _ in range(10):
            tail = text[-200:]
            if hit is PROMPT_RE and not FAIL_RE.search(tail):
                authed = True
                break
            if hit is LOGIN_RE:
                if sent_pass:   # a second login prompt after we sent the password means it was rejected
                    break
                client.sendline(username)
            elif hit is PASS_RE:
                client.sendline(password)
                sent_pass = True
            elif sent_pass and FAIL_RE.search(tail):
                break
            elif not pressed_any:   # no prompt yet (e.g. a "press any key" banner): nudge it once
                client.sendline("")
                pressed_any = True
            else:
                break
            text, hit = client.read_until([PROMPT_RE, LOGIN_RE, PASS_RE], quiet=1.3, cap=self.args.telnet_timeout)
        return authed, tail, sent_pass

    def check_shell(self, cred_id, login_tail):
        host_id = self.db.get_hosts(self.host)[0].id

        # Try for a real Unix shell first
        try:
            out = self.execute("id", get_output=True, internal=True)
        except OSError:
            out = ""
        if out and "uid=" in out:
            self.server_os_platform = "Linux"
            self.shell_access = True
            self.db.add_loggedin_relation(cred_id, host_id, shell=True)
            if "uid=0(" in out:
                self.admin_privs = True
                self.db.add_admin_user("plaintext", self.username, self.password, host_id=host_id, cred_id=cred_id)
            return

        # No Unix shell: most likely a network device CLI. A '#' prompt is privileged (enable) mode, '>' is unprivileged.
        self.server_os_platform = "Network Device"
        self.shell_access = False
        self.db.add_loggedin_relation(cred_id, host_id, shell=False)
        if login_tail.rstrip().endswith("#"):
            self.admin_privs = True
            self.db.add_admin_user("plaintext", self.username, self.password, host_id=host_id, cred_id=cred_id)

    def execute(self, payload=None, get_output=False, internal=False):
        if not payload and self.args.execute:
            payload = self.args.execute
            if not self.args.no_output:
                get_output = True
        if not payload:
            return None

        self.conn.sendline(payload)
        out, _ = self.conn.read_until([PROMPT_RE], quiet=1.5, cap=self.args.get_output_timeout)
        # Drop the echoed command line and the trailing prompt line
        lines = out.replace("\r\n", "\n").split("\n")
        # Only strip the first line if it is the command echo (payload as a whole token at the end), not real output that merely contains it
        if lines and re.search(r"(^|[\s#>$%])" + re.escape(payload) + r"\s*$", lines[0]):
            lines = lines[1:]
        if lines and PROMPT_RE.search(lines[-1]):
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip("\n")

        if internal:
            return cleaned
        self.logger.success("Executed command")
        if get_output:
            for line in cleaned.split("\n"):
                self.logger.highlight(line)
        return cleaned

    def disconnect(self):
        if self.conn:
            self.conn.close()

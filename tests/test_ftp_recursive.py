"""Tests for recursive FTP listing/download (nxc/protocols/ftp.py)."""
from importlib.util import module_from_spec, spec_from_file_location
from os.path import dirname, join
from types import MethodType, SimpleNamespace
from unittest.mock import MagicMock

import pytest


@pytest.fixture(scope="module")
def ftp_module():
    ftp_path = join(dirname(dirname(__file__)), "nxc", "protocols", "ftp.py")
    spec = spec_from_file_location("protocol", ftp_path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- parse_list_line ---------------------------------------------------


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("drwxr-xr-x    2 user     group        4096 Jan 01 00:00 subdir", ("subdir", True)),
        ("-rw-r--r--    1 user     group        1234 Jan 01 00:00 file.txt", ("file.txt", False)),
        ("-rw-r--r--    1 user     group        1234 Jan 01 00:00 file with spaces.txt", ("file with spaces.txt", False)),
        # LIST can't tell us whether a symlink's target is a file or directory, so it's
        # returned as unknown (None) and resolved later with a CWD probe
        ("lrwxrwxrwx    1 user     group          10 Jan 01 00:00 link -> /etc", ("link", None)),
        ("lrwxrwxrwx    1 user     group          10 Jan 01 00:00 dirlink -> loop", ("dirlink", None)),
        # ACL / extended-attribute markers after the permission bits
        ("drwxr-xr-x+   2 user     group        4096 Jan 01  2025 acl dir", ("acl dir", True)),
        ("-rw-r--r--@   1 user     group        1234 Jan 01 00:00 xattr.txt", ("xattr.txt", False)),
        ("12-02-26  08:40AM       <DIR>          subdir", ("subdir", True)),
        ("12-02-26  08:40AM                 1234 file.txt", ("file.txt", False)),
        ("total 8", None),
        ("", None),
    ],
)
def test_parse_list_line(ftp_module, line, expected):
    assert ftp_module.parse_list_line(line) == expected


# --- a fake, explicit-path-addressed FTP filesystem -----------------------


class FakeFtpFS:
    """A minimal fake FTP filesystem addressed by explicit remote paths (no cwd)."""

    def __init__(self, tree):
        # tree: {"/remote": [("sub", True), ("file.txt", False)], "/remote/sub": [...], ...}
        self.tree = tree

    def entries_for(self, path):
        return self.tree.get(path.rstrip("/") or "/", [])


def make_fs_instance(ftp_module, tree, mlsd_supported=False, max_recurse_depth=50, recursive=True, ignore_empty_folders=False, symlinks=None, files=None, uniques=None):
    """Fake connection; symlinks maps "/path" -> True/False (target is a directory)."""
    fs = FakeFtpFS(tree)
    symlinks = symlinks or {}
    files = files or {}
    uniques = uniques or {}
    conn = MagicMock()
    conn.encoding = "utf-8"
    conn.size.side_effect = lambda path: len(files.get(path, b"contents of RETR " + path.encode()))

    def retrlines(cmd, callback):
        verb, path = cmd.split(" ", 1)
        base = path.rstrip("/")
        if verb == "MLSD":
            if not mlsd_supported:
                raise ftp_module.error_perm("502 MLSD not understood")
            for name, is_dir in fs.entries_for(path):
                kind = "OS.unix=slink:x" if f"{base}/{name}" in symlinks else ("dir" if is_dir else "file")
                unique = f"unique={uniques[f'{base}/{name}']};" if f"{base}/{name}" in uniques else ""
                callback(f"type={kind};size=1;{unique} {name}")
        else:
            for name, is_dir in fs.entries_for(path):
                if f"{base}/{name}" in symlinks:
                    callback(f"lrwxrwxrwx 1 u g 10 Jan 01 00:00 {name} -> target")
                else:
                    kind = "d" if is_dir else "-"
                    callback(f"{kind}rwxr-xr-x 2 u g 4096 Jan 01 00:00 {name}")
    conn.retrlines.side_effect = retrlines

    cwd_state = {"dir": "/"}
    conn.pwd.side_effect = lambda: cwd_state["dir"]

    def cwd(path):
        if path in symlinks and not symlinks[path]:
            raise ftp_module.error_perm("550 Not a directory")
        cwd_state["dir"] = path
    conn.cwd.side_effect = cwd

    def retrbinary(cmd, writer):
        path = cmd.split(" ", 1)[1]
        writer(files.get(path, f"contents of {cmd}".encode()))
    conn.retrbinary.side_effect = retrbinary

    def sendcmd(cmd):
        verb, _, path = cmd.partition(" ")
        if verb == "MLST" and mlsd_supported and path in uniques:
            return f"250-Listing {path}\n type=dir;unique={uniques[path]}; {path}\n250 End."
        if verb == "MLST":
            raise ftp_module.error_perm("501 MLST not supported")
        return "200 OK"
    conn.sendcmd.side_effect = sendcmd

    instance = SimpleNamespace(
        host="127.0.0.1",
        port=21,
        args=SimpleNamespace(max_recurse_depth=max_recurse_depth, recursive=recursive, ignore_empty_folders=ignore_empty_folders),
        logger=MagicMock(),
        conn=conn,
    )
    # These methods call other self.<method>() methods on the real ftp class; bind the
    # real implementations onto our SimpleNamespace stand-in so those cross-calls resolve
    for name in ("list_entries", "list_tree", "download_folder", "get_folder", "get_file", "_retrlines_bounded", "_is_remote_dir", "_max_depth", "_download_limits", "_abort_transfer", "_request_unique_fact", "_seen_before", "_root_unique_id"):
        setattr(instance, name, MethodType(getattr(ftp_module.ftp, name), instance))
    return instance


# --- list_entries ---------------------------------------------------------


def test_list_entries_uses_mlsd_when_available(ftp_module):
    instance = make_fs_instance(ftp_module, {}, mlsd_supported=True)
    instance.conn.retrlines.side_effect = lambda cmd, callback: [
        callback(line) for line in ("type=cdir; .", "type=pdir; ..", "type=dir;size=0; sub", "Type=file;Size=3; file.txt")
    ]

    entries = instance.list_entries("/")

    assert entries == [("sub", True), ("file.txt", False)]
    assert instance.conn.retrlines.call_args_list[0].args[0] == "MLSD /"
    assert len(instance.conn.retrlines.call_args_list) == 1


def test_list_entries_falls_back_to_list_when_mlsd_unsupported(ftp_module):
    tree = {"/": [("sub", True), ("file.txt", False)]}
    instance = make_fs_instance(ftp_module, tree, mlsd_supported=False)

    entries = instance.list_entries("/")

    assert entries == [("sub", True), ("file.txt", False)]


# --- list_tree --------------------------------------------------------------


def test_list_tree_basic(ftp_module):
    tree = {
        "/remote": [("sub", True), ("top.txt", False)],
        "/remote/sub": [("nested.txt", False)],
    }
    instance = make_fs_instance(ftp_module, tree)

    lines = instance.list_tree("/remote")

    assert lines == ["sub/", "sub/nested.txt", "top.txt"]
    instance.conn.cwd.assert_not_called()


def test_list_tree_respects_max_depth(ftp_module):
    tree = {"/r": [("a", True)], "/r/a": [("b", True)], "/r/a/b": [("c.txt", False)]}
    instance = make_fs_instance(ftp_module, tree, max_recurse_depth=1)

    lines = instance.list_tree("/r")

    assert "a/" in lines
    assert "a/b/" in lines
    assert "a/b/c.txt" not in lines


def test_list_tree_one_bad_subdir_does_not_abort_siblings(ftp_module):
    tree = {"/r": [("bad", True), ("good.txt", False)]}
    instance = make_fs_instance(ftp_module, tree)

    def retrlines(cmd, callback):
        verb, path = cmd.split(" ", 1)
        if verb == "MLSD":
            raise ftp_module.error_perm("502 not understood")
        if path == "/r/bad":
            raise ftp_module.error_perm("550 Permission denied")
        for name, is_dir in FakeFtpFS(tree).entries_for(path):
            kind = "d" if is_dir else "-"
            callback(f"{kind}rwxr-xr-x 2 u g 4096 Jan 01 00:00 {name}")
    instance.conn.retrlines.side_effect = retrlines

    lines = instance.list_tree("/r")

    assert "good.txt" in lines
    assert "bad/" in lines
    assert not any(line.startswith("bad/") and line != "bad/" for line in lines)


# --- download_folder: path traversal / tree recreation ---------------------


def test_download_folder_recreates_tree(ftp_module, tmp_path):
    tree = {
        "/remote": [("sub", True), ("top.txt", False)],
        "/remote/sub": [("nested.txt", False)],
    }
    instance = make_fs_instance(ftp_module, tree)
    dest = tmp_path / "out"

    instance.download_folder("/remote", str(dest))

    assert (dest / "top.txt").is_file()
    assert (dest / "sub" / "nested.txt").is_file()
    instance.conn.cwd.assert_not_called()


def test_download_folder_sanitizes_traversal_attempt_in_entry_name(ftp_module, tmp_path):
    tree = {"/remote": [("..", True), ("../evil.txt", False), ("ok.txt", False)]}
    instance = make_fs_instance(ftp_module, tree)
    dest = tmp_path / "out"

    instance.download_folder("/remote", str(dest))

    assert (dest / "ok.txt").is_file()
    # The malicious entries must never have been written anywhere outside dest
    for p in tmp_path.rglob("*"):
        assert str(p).startswith(str(dest)) or p == dest.parent
    assert not (tmp_path / "evil.txt").exists()


def test_download_folder_respects_recursive_false(ftp_module, tmp_path):
    tree = {
        "/remote": [("sub", True), ("top.txt", False)],
        "/remote/sub": [("nested.txt", False)],
    }
    instance = make_fs_instance(ftp_module, tree, recursive=False)
    dest = tmp_path / "out"

    instance.download_folder("/remote", str(dest))

    assert (dest / "top.txt").is_file()
    assert not (dest / "sub").exists()


def test_download_folder_ignore_empty_folders(ftp_module, tmp_path):
    tree = {
        "/remote": [("empty", True), ("top.txt", False)],
        "/remote/empty": [],
    }
    instance = make_fs_instance(ftp_module, tree, ignore_empty_folders=True)
    dest = tmp_path / "out"

    instance.download_folder("/remote", str(dest))

    assert (dest / "top.txt").is_file()
    assert not (dest / "empty").exists()


def test_download_folder_respects_max_depth(ftp_module, tmp_path):
    tree = {"/r": [("a", True)], "/r/a": [("b", True)], "/r/a/b": [("c.txt", False)]}
    instance = make_fs_instance(ftp_module, tree, max_recurse_depth=1)
    dest = tmp_path / "out"

    instance.download_folder("/r", str(dest))

    assert (dest / "a").is_dir()
    # depth 2 ("a/b") exceeds max_recurse_depth=1, so it's never descended into or created
    assert not (dest / "a" / "b").exists()


def test_download_folder_one_bad_file_does_not_abort_siblings(ftp_module, tmp_path):
    tree = {"/remote": [("bad.txt", False), ("good.txt", False)]}
    instance = make_fs_instance(ftp_module, tree)

    def retrbinary(cmd, writer):
        if "bad.txt" in cmd:
            raise ftp_module.error_perm("550 Permission denied")
        writer(b"contents")
    instance.conn.retrbinary.side_effect = retrbinary
    dest = tmp_path / "out"

    instance.download_folder("/remote", str(dest))

    assert (dest / "good.txt").read_bytes() == b"contents"
    # get_file() writes to a temporary file and only renames it on success, so a failed
    # transfer leaves nothing behind and the next sibling still runs
    assert not (dest / "bad.txt").exists()
    assert not list(dest.glob(".nxc-ftp-*"))


def test_get_file_dest_path_creates_parent_dirs(ftp_module, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    conn = MagicMock()
    conn.encoding = "utf-8"

    def retrbinary(cmd, writer):
        writer(b"hello")

    conn.retrbinary.side_effect = retrbinary
    instance = SimpleNamespace(conn=conn, logger=MagicMock())
    instance.get_file = MethodType(ftp_module.ftp.get_file, instance)
    instance._abort_transfer = MethodType(ftp_module.ftp._abort_transfer, instance)

    dest = str(tmp_path / "a" / "b" / "file.txt")
    result = instance.get_file("file.txt", dest_path=dest)

    assert result == 5
    assert (tmp_path / "a" / "b" / "file.txt").read_bytes() == b"hello"


def test_get_folder_missing_remote_dir_reports_failure(ftp_module, tmp_path):
    instance = make_fs_instance(ftp_module, {}, mlsd_supported=False)
    instance.conn.retrlines.side_effect = ftp_module.error_perm("550 No such file or directory.")
    dest = tmp_path / "out"
    instance.args.get_folder = [["/missing", str(dest)]]

    instance.get_folder()

    assert not dest.exists()
    instance.logger.success.assert_not_called()
    instance.logger.fail.assert_called()


# --- resource limits and hostile-server handling ----------------------------


def test_listing_is_bounded_for_mlsd_and_list(ftp_module, monkeypatch):
    monkeypatch.setattr(ftp_module, "MAX_RECURSE_ENTRIES", 5)
    for mlsd in (True, False):
        instance = make_fs_instance(ftp_module, {"/r": [(f"f{i}", False) for i in range(50)]}, mlsd_supported=mlsd)
        assert len(instance.list_entries("/r")) == 5


def test_symlinks_are_resolved_with_cwd_probe(ftp_module):
    tree = {"/r": [("dirlink", True), ("filelink", False)], "/r/dirlink": [("inner.txt", False)]}
    symlinks = {"/r/dirlink": True, "/r/filelink": False}
    for mlsd in (True, False):
        instance = make_fs_instance(ftp_module, tree, mlsd_supported=mlsd, symlinks=symlinks)
        assert instance.list_entries("/r") == [("dirlink", ftp_module.SYMLINK_DIR), ("filelink", False)]
        # directory links are shown but not followed (no duplicates, no loops)
        assert instance.list_tree("/r") == ["dirlink/ (symlink, not followed)", "filelink"]
        # the probe always returns to the original working directory
        assert instance.conn.pwd() == "/"


def test_download_folder_skips_names_colliding_after_sanitizing(ftp_module, tmp_path):
    tree = {"/r": [("a:b", False), ("a_b", False), ("CASE.txt", False), ("case.txt", False)]}
    instance = make_fs_instance(ftp_module, tree)
    dest = tmp_path / "out"

    instance.download_folder("/r", str(dest))

    assert (dest / "a_b").read_bytes() == b"contents of RETR /r/a:b"
    assert (dest / "CASE.txt").read_bytes() == b"contents of RETR /r/CASE.txt"
    retrieved = [c.args[0] for c in instance.conn.retrbinary.call_args_list]
    assert "RETR /r/a_b" not in retrieved
    assert "RETR /r/case.txt" not in retrieved


def test_download_folder_per_file_limit(ftp_module, tmp_path):
    files = {"/r/big.bin": b"x" * (2 * ftp_module.MIB), "/r/small.txt": b"ok"}
    tree = {"/r": [("big.bin", False), ("small.txt", False)]}
    instance = make_fs_instance(ftp_module, tree, files=files)
    instance.args.max_file_size = 1
    dest = tmp_path / "out"

    instance.download_folder("/r", str(dest))

    assert not (dest / "big.bin").exists()
    assert (dest / "small.txt").read_bytes() == b"ok"
    # rejected on the SIZE reply, before any RETR
    assert "RETR /r/big.bin" not in [c.args[0] for c in instance.conn.retrbinary.call_args_list]


def test_download_limit_enforced_while_streaming_when_size_lies(ftp_module, tmp_path):
    files = {"/r/big.bin": b"x" * (2 * ftp_module.MIB)}
    instance = make_fs_instance(ftp_module, {"/r": [("big.bin", False)]}, files=files)
    instance.conn.size.side_effect = lambda path: 10
    instance.args.max_file_size = 1
    dest = tmp_path / "out"

    instance.download_folder("/r", str(dest))

    assert not (dest / "big.bin").exists()
    assert not list(dest.glob(".nxc-ftp-*"))
    instance.conn.voidresp.assert_called_once()


def test_download_folder_total_limit(ftp_module, tmp_path):
    files = {f"/r/f{i}": b"x" * (ftp_module.MIB // 2) for i in range(5)}
    instance = make_fs_instance(ftp_module, {"/r": [(f"f{i}", False) for i in range(5)]}, files=files)
    instance.args.max_file_size = 0
    instance.args.max_total_size = 1
    dest = tmp_path / "out"

    assert instance.download_folder("/r", str(dest)) is False

    assert sorted(p.name for p in dest.iterdir()) == ["f0", "f1"]


def test_max_recurse_depth_zero_is_respected(ftp_module):
    tree = {"/r": [("a", True)], "/r/a": [("b.txt", False)]}
    instance = make_fs_instance(ftp_module, tree, max_recurse_depth=0)
    assert instance.list_tree("/r") == ["a/"]
    instance.args.max_recurse_depth = -3
    assert instance.list_tree("/r") == ["a/"]


def test_display_safe_escapes_terminal_controls(ftp_module):
    assert ftp_module.display_safe("evil\x1b[31mname\x07") == "evil\\x1b[31mname\\x07"
    assert ftp_module.display_safe("normal name.txt") == "normal name.txt"


def test_parse_mlsd_line(ftp_module):
    assert ftp_module.parse_mlsd_line("Type=dir;Modify=20260101; my dir\r\n") == ("my dir", {"type": "dir", "modify": "20260101"})


def test_download_folder_does_not_follow_directory_symlinks(ftp_module, tmp_path):
    tree = {"/r": [("real", True), ("link", True), ("loop", True)], "/r/real": [("f.txt", False)], "/r/link": [("f.txt", False)]}
    instance = make_fs_instance(ftp_module, tree, symlinks={"/r/link": True, "/r/loop": True})
    dest = tmp_path / "out"

    instance.download_folder("/r", str(dest))

    assert (dest / "real" / "f.txt").is_file()
    assert not (dest / "link").exists()
    assert not (dest / "loop").exists()
    retrieved = [c.args[0] for c in instance.conn.retrbinary.call_args_list]
    assert retrieved == ["RETR /r/real/f.txt"]


def test_unique_fact_deduplicates_symlinked_dirs_files_and_loops(ftp_module, tmp_path):
    # what servers that resolve links in MLSD (e.g. pyftpdlib) report: links look like
    # plain dirs/files, but share the target's "unique" id
    tree = {
        "/r": [("dirlink", True), ("filelink", False), ("sub", True), ("a.txt", False)],
        "/r/dirlink": [("n.txt", False), ("loop", True)],
        "/r/sub": [("n.txt", False), ("loop", True)],
        "/r/dirlink/loop": [("n.txt", False)],
    }
    uniques = {"/r/dirlink": "D1", "/r/sub": "D1", "/r/dirlink/loop": "D1", "/r/sub/loop": "D1",
               "/r/filelink": "F1", "/r/a.txt": "F1", "/r/dirlink/n.txt": "F2", "/r/sub/n.txt": "F2"}
    instance = make_fs_instance(ftp_module, tree, mlsd_supported=True, uniques=uniques)

    lines = instance.list_tree("/r")
    assert lines == [
        "dirlink/", "dirlink/n.txt", "dirlink/loop/ (same object as an entry already listed)",
        "filelink", "sub/ (same object as an entry already listed)",
        "a.txt (same object as an entry already listed)",
    ]
    instance.conn.sendcmd.assert_any_call("OPTS MLST type;size;modify;unique;")

    dest = tmp_path / "out"
    instance.download_folder("/r", str(dest))
    retrieved = [c.args[0] for c in instance.conn.retrbinary.call_args_list]
    assert retrieved == ["RETR /r/dirlink/n.txt", "RETR /r/filelink"]
    assert not (dest / "sub").exists()


def test_link_back_to_walk_root_is_caught_via_mlst(ftp_module, tmp_path):
    # pyftpdlib sends no "cdir" entry, so the root's id comes from MLST; "loop -> .." must
    # then be recognised as the root instead of being walked once more
    tree = {"/r": [("docs", True), ("big.bin", False)], "/r/docs": [("loop", True), ("a.txt", False)], "/r/docs/loop": [("docs", True), ("big.bin", False)]}
    uniques = {"/r": "R", "/r/docs": "D", "/r/docs/loop": "R", "/r/big.bin": "B", "/r/docs/a.txt": "A", "/r/docs/loop/docs": "D", "/r/docs/loop/big.bin": "B"}
    instance = make_fs_instance(ftp_module, tree, mlsd_supported=True, uniques=uniques)
    assert instance.list_tree("/r") == ["docs/", "docs/loop/ (same object as an entry already listed)", "docs/a.txt", "big.bin"]

    instance.download_folder("/r", str(tmp_path / "out"))
    retrieved = [c.args[0] for c in instance.conn.retrbinary.call_args_list]
    assert retrieved == ["RETR /r/docs/a.txt", "RETR /r/big.bin"]

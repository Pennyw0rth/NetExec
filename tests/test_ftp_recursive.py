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
        # LIST can't tell us whether a symlink's target is a file or directory, so we treat
        # it as a directory candidate - listing/downloading it resolves this by trying to
        # descend into it
        ("lrwxrwxrwx    1 user     group          10 Jan 01 00:00 link -> /etc", ("link", True)),
        ("lrwxrwxrwx    1 user     group          10 Jan 01 00:00 dirlink -> loop", ("dirlink", True)),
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


def make_fs_instance(ftp_module, tree, mlsd_supported=False, max_recurse_depth=50, recursive=True, ignore_empty_folders=False):
    fs = FakeFtpFS(tree)
    conn = MagicMock()
    conn.encoding = "utf-8"

    if mlsd_supported:
        def mlsd(path):
            return iter([(name, {"type": "dir" if is_dir else "file"}) for name, is_dir in fs.entries_for(path)])
        conn.mlsd.side_effect = mlsd
    else:
        def mlsd(*_args, **_kwargs):
            raise ftp_module.error_perm("502 MLSD not understood")
        conn.mlsd.side_effect = mlsd

        def retrlines(cmd, callback):
            path = cmd.split(" ", 1)[1]
            for name, is_dir in fs.entries_for(path):
                kind = "d" if is_dir else "-"
                callback(f"{kind}rwxr-xr-x 2 u g 4096 Jan 01 00:00 {name}")
        conn.retrlines.side_effect = retrlines

    def retrbinary(cmd, writer):
        writer(f"contents of {cmd}".encode())
    conn.retrbinary.side_effect = retrbinary

    instance = SimpleNamespace(
        host="127.0.0.1",
        port=21,
        args=SimpleNamespace(max_recurse_depth=max_recurse_depth, recursive=recursive, ignore_empty_folders=ignore_empty_folders),
        logger=MagicMock(),
        conn=conn,
    )
    # These methods call other self.<method>() methods on the real ftp class; bind the
    # real implementations onto our SimpleNamespace stand-in so those cross-calls resolve
    for name in ("list_entries", "list_tree", "download_folder", "get_folder", "get_file"):
        setattr(instance, name, MethodType(getattr(ftp_module.ftp, name), instance))
    return instance


# --- list_entries ---------------------------------------------------------


def test_list_entries_uses_mlsd_when_available(ftp_module):
    tree = {"/": [(".", True), ("..", True), ("sub", True), ("file.txt", False)]}
    instance = make_fs_instance(ftp_module, tree, mlsd_supported=True)
    instance.conn.mlsd.side_effect = lambda path: iter([
        (".", {"type": "cdir"}),
        ("..", {"type": "pdir"}),
        ("sub", {"type": "dir"}),
        ("file.txt", {"type": "file"}),
    ])

    entries = instance.list_entries("/")

    assert entries == [("sub", True), ("file.txt", False)]
    instance.conn.retrlines.assert_not_called()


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

    def mlsd(*_a, **_k):
        raise ftp_module.error_perm("502 not understood")
    instance.conn.mlsd.side_effect = mlsd

    def retrlines(cmd, callback):
        path = cmd.split(" ", 1)[1]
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
    # get_file() opens the destination before RETR, so a failed transfer leaves an empty
    # file rather than aborting the whole folder download - the next sibling still runs
    assert (dest / "bad.txt").read_bytes() == b""


def test_get_file_dest_path_creates_parent_dirs(ftp_module, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    conn = MagicMock()
    conn.encoding = "utf-8"

    def retrbinary(cmd, writer):
        writer(b"hello")

    conn.retrbinary.side_effect = retrbinary
    instance = SimpleNamespace(conn=conn, logger=MagicMock())
    instance.get_file = MethodType(ftp_module.ftp.get_file, instance)

    dest = str(tmp_path / "a" / "b" / "file.txt")
    result = instance.get_file("file.txt", dest_path=dest)

    assert result is True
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

"""Regression tests for nxcdb import handling (nxc/nxcdb.py).

Verified against the pre-fix code:

1. ``import empire`` crashed the interactive nxcdb REPL with
   ``configparser.NoSectionError`` when the user's nxc.conf has no
   ``[Empire]`` section (custom/minimal configs): only
   ``ConnectionError`` was caught around the HTTP call, the config
   reads were unguarded. A REPL session must not die on a config
   problem; it now prints an error and returns.

2. ``import metasploit`` was advertised by tab-completion but had no
   implementation (git history shows none ever existed), so the
   command silently did nothing. Unknown/unimplemented subcommands
   now print usage, and tab-completion no longer offers metasploit.
"""
import configparser
from unittest.mock import MagicMock

from nxc.nxcdb import DatabaseNavigator, complete_import


def make_nav(config):
    nav = DatabaseNavigator.__new__(DatabaseNavigator)
    nav.main_menu = MagicMock(workspace="default")
    nav.db = MagicMock()
    nav.proto = "smb"
    nav.config = config
    return nav


def test_import_empire_missing_section_does_not_crash(capsys):
    nav = make_nav(configparser.ConfigParser())
    nav.do_import("empire")
    out = capsys.readouterr().out
    assert "Empire" in out


def test_import_empire_missing_option_does_not_crash(capsys):
    config = configparser.ConfigParser()
    config.add_section("Empire")  # section present, keys absent
    nav = make_nav(config)
    nav.do_import("empire")
    out = capsys.readouterr().out
    assert "Empire" in out


def test_import_unknown_subcommand_prints_usage(capsys):
    nav = make_nav(configparser.ConfigParser())
    nav.do_import("metasploit")
    out = capsys.readouterr().out
    assert "import" in out.lower()


def test_complete_import_does_not_offer_unimplemented():
    line = "import "
    text = ""
    assert complete_import(text, line) == ["empire"]

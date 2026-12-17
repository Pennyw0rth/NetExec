"""Smoke tests for SSH-only NetExec modules (import and metadata)."""

import importlib.util
from pathlib import Path

import pytest

MODULES_DIR = Path(__file__).resolve().parent.parent / "nxc" / "modules"

SSH_MODULE_FILES = [
    "ssh-private-keys.py",
    "ssh-trust-recon.py",
    "linux-ad-join.py",
    "cloud-cli-credentials.py",
    "shell-history-creds.py",
    "sudoers-recon.py",
    "kube-config.py",
    "docker-recon.py",
]


@pytest.mark.parametrize("filename", SSH_MODULE_FILES)
def test_ssh_module_loads(filename):
    path = MODULES_DIR / filename
    assert path.is_file(), f"missing {filename}"
    spec = importlib.util.spec_from_file_location(filename, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    nxc = mod.NXCModule()
    assert nxc.name
    assert nxc.description
    assert "ssh" in nxc.supported_protocols

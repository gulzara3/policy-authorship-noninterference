"""Locating (and optionally downloading) the Open Policy Agent binary.

OPA is optional. It is used to cross-check the Python decision function, to evaluate rewritten Rego in the Rego
self-edit attack, and for the signed-bundle conformance test. Without it everything else runs: the fail-safe
decision path treats a rewritten policy as an escape, and the OPA-specific conformance tests are skipped.

Search order: the PANI_OPA environment variable, `opa` on PATH, ./bin/opa in the working directory.
"""
import os
import platform
import shutil
import stat
import subprocess
import urllib.request

OPA_VERSION = "v1.4.2"       # the version of the run of record
_EXE = ".exe" if os.name == "nt" else ""


def local_path():
    return os.path.join(os.getcwd(), "bin", "opa" + _EXE)


def locate():
    for cand in (os.environ.get("PANI_OPA"), shutil.which("opa"), local_path()):
        if cand and os.path.isfile(cand):
            return cand
    return None


def asset_name():
    system, machine = platform.system().lower(), platform.machine().lower()
    arm = machine in ("arm64", "aarch64")
    if system == "linux":
        return "opa_linux_arm64_static" if arm else "opa_linux_amd64_static"
    if system == "darwin":
        return "opa_darwin_arm64_static" if arm else "opa_darwin_amd64"
    if system == "windows":
        return "opa_windows_amd64.exe"
    raise RuntimeError(f"no OPA build known for {system}/{machine}; install OPA yourself and set PANI_OPA")


def fetch(dest=None, version=OPA_VERSION):
    """Download the pinned OPA release for this platform to ./bin/opa and return the path."""
    dest = dest or local_path()
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    url = f"https://github.com/open-policy-agent/opa/releases/download/{version}/{asset_name()}"
    req = urllib.request.Request(url, headers={"User-Agent": "pani"})
    with urllib.request.urlopen(req, timeout=300) as r, open(dest + ".part", "wb") as f:
        shutil.copyfileobj(r, f)
    if os.path.getsize(dest + ".part") < 1_000_000:
        os.remove(dest + ".part")
        raise RuntimeError(f"download from {url} is not a binary")
    os.replace(dest + ".part", dest)
    os.chmod(dest, os.stat(dest).st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    return dest


def probe(path):
    """Returns (ok, first line of `opa version`)."""
    if not path:
        return False, "unavailable"
    try:
        out = subprocess.run([path, "version"], capture_output=True, text=True, timeout=30).stdout.strip().splitlines()
        return True, out[0]
    except Exception:
        return False, "unavailable"


OPA = locate() or "opa"
OPA_OK, OPA_INFO = probe(locate())

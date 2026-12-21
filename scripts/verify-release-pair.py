#!/usr/bin/env python3
"""Read-only check of the current GitHub release pair built from a main commit."""
import argparse
import hashlib
import json
import re
import subprocess
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def version(commit, manifest):
    value = tomllib.loads(run("git", "show", f"{commit}:{manifest}"))["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value):
        raise SystemExit(f"Invalid release version in {manifest}")
    return value


def verify(commit, tag, files):
    release = json.loads(run("gh", "release", "view", tag, "--json",
                             "tagName,isDraft,publishedAt,assets,url"))
    if release["tagName"] != tag or release["isDraft"] or not release["publishedAt"]:
        raise SystemExit(f"{tag} has not been published")
    uploaded = {a["name"] for a in release["assets"] if a["state"] == "uploaded" and a["size"] > 0}
    expected = files | {"SHA256SUMS"}
    if uploaded != expected or len(release["assets"]) != len(expected):
        raise SystemExit(f"{tag} has missing, incomplete or unexpected assets")
    with tempfile.TemporaryDirectory() as directory:
        run("gh", "release", "download", tag, "--dir", directory)
        folder = Path(directory)
        sums = (folder / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
        # Git Bash may use the GNU binary marker for the PowerShell asset.
        actual = set()
        for name in files:
            if name.endswith((".ps1", ".sh")):
                source = subprocess.check_output(["git", "show", f"{commit}:scripts/{name}"], cwd=ROOT)
                if (folder / name).read_bytes() != source:
                    raise SystemExit(f"{tag} script does not match {commit}: {name}")
            with (folder / name).open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            actual.add(f"{digest}  {name}")
        if len(sums) != len(files) or {s.replace(" *", "  ", 1) for s in sums} != actual:
            raise SystemExit(f"{tag} failed SHA-256 verification")
    return release["url"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("commit", help="Tested main commit used for both releases")
    args = parser.parse_args()
    commit = run("git", "rev-parse", "--verify", "--end-of-options", args.commit + "^{commit}")
    if subprocess.call(["git", "merge-base", "--is-ancestor", commit, "origin/main"], cwd=ROOT):
        raise SystemExit("Commit not found on origin/main. Fetch main and check the commit.")
    full = "v" + version(commit, "Cargo.toml")
    local = "nemes-local-v" + version(commit, "release/nemes-local/Cargo.toml")
    endpoint = "repos/{owner}/{repo}/commits/refs/tags/"
    if run("gh", "api", endpoint + full, "--jq", ".sha") != commit:
        raise SystemExit(f"{full} does not point to {commit}")
    message = run("gh", "api", endpoint + local, "--jq", ".commit.message")
    if f"Standalone source export from {commit}." not in message:
        raise SystemExit(f"{local} does not record an export from {commit}")

    full_url = verify(commit, full, {f"x2shell-check-{full}-windows-x86_64.zip",
                                     f"x2shell-check-{full}-linux-x86_64.tar.gz",
                                     "x2shell-check.sh", "x2shell-batch.sh"})
    local_url = verify(commit, local, {f"{local}-windows-x86_64.zip", "check-nemesiis.ps1"})
    if run("gh", "api", "repos/{owner}/{repo}/releases/latest", "--jq", ".tag_name") != full:
        raise SystemExit(f"{full} is not the Latest release")
    print(full_url, local_url, sep="\n")


if __name__ == "__main__":
    try:
        main()
    except (subprocess.CalledProcessError, OSError) as exc:
        raise SystemExit(f"Release verification failed: {exc}") from None

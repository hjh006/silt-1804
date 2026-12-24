"""Rebuild and unpack the reviewed archive into a new project directory on the runner.

Supply the independent archive digest and the reviewed commit at dispatch.
A matching inventory does not authenticate who wrote the software.
"""

import hashlib
import io
import os
import re
import stat
import subprocess
import zipfile
from pathlib import Path

MANIFEST = "SHA256SUMS"
REQUIRED = {
    ".github/workflows/silt-verify.yml",
    "ci/prepare.py",
    "ci/run.sh",
    "compose.yaml",
    "README.md",
    "verify.py",
}


def require(ok):
    if not ok:
        raise ValueError("invalid candidate")


def inventory(root, *, checkout):
    """Ignore only the real .git directory at the root of the checkout."""
    files = {}
    directories = set()

    def visit(folder):
        for path in folder.iterdir():
            name = path.relative_to(root).as_posix()
            info = path.lstat()
            if checkout and name == ".git":
                require(stat.S_ISDIR(info.st_mode))
                continue
            require(re.fullmatch(r"[A-Za-z0-9._-]+", path.name))
            require(path.name.casefold() != ".git")
            if stat.S_ISDIR(info.st_mode):
                directories.add(name)
                visit(path)
            else:
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
                files[name] = path

    visit(root)
    entries = directories | set(files)
    require(len({name.casefold() for name in entries}) == len(entries))
    require(
        directories
        == {str(parent) for name in files for parent in Path(name).parents if parent != Path(".")}
    )
    return files


def canonical(payload):
    """Canonical ZIP_STORED, UTC-independent fixed DOS date, no directory entries."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as z:
        for name, data in sorted(payload.items()):
            meta = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            meta.create_system = 3
            meta.external_attr = 0o100644 << 16
            z.writestr(meta, data)
    return buf.getvalue()


def stage(root, target, expected):
    """Verify source names, external archive hash, then all unpacked files."""
    root, target = Path(root), Path(target)
    require(root.is_dir() and not root.is_symlink())
    require(not target.exists() and not target.is_symlink())
    require(not target.resolve().is_relative_to(root.resolve()))
    files = inventory(root, checkout=True)
    manifest = files[MANIFEST].read_bytes()
    want = {}
    for line in manifest.decode("ascii").splitlines():
        digest, name = line.split("  ", 1)
        require(re.fullmatch(r"[0-9a-f]{64}", digest))
        require(name in files and name != MANIFEST and name not in want)
        want[name] = digest
    require(REQUIRED <= set(want))
    require(set(files) == set(want) | {MANIFEST})

    # Read from actual inventory entries only, never from a manifest-supplied path.
    payload = {MANIFEST: manifest}
    for name, digest in want.items():
        data = files[name].read_bytes()
        require(hashlib.sha256(data).hexdigest() == digest)
        payload[name] = data

    archive = canonical(payload)
    require(re.fullmatch(r"[0-9a-f]{64}", expected))
    require(hashlib.sha256(archive).hexdigest() == expected)
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        require(z.namelist() == sorted(payload) and z.testzip() is None)
        target.mkdir(mode=0o700)
        for name in z.namelist():
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(z.read(name))
            path.chmod(0o644)
    copied = inventory(target, checkout=False)
    require(set(copied) == set(payload))
    require(all(path.read_bytes() == payload[name] for name, path in copied.items()))

    return len(copied)


def staged_path():
    temp = Path(os.environ["RUNNER_TEMP"])
    require(temp.is_absolute() and temp.is_dir() and not temp.is_symlink())
    run_id = os.environ["GITHUB_RUN_ID"]
    require(re.fullmatch(r"[0-9]{1,22}", run_id))
    require(os.environ["COMPOSE_PROJECT_NAME"] == "silt-cold-" + run_id)
    return temp / ("silt-cold-" + run_id)


def verify_run():
    env = os.environ
    require(env["GITHUB_RUN_NUMBER"] == "1" and env["GITHUB_RUN_ATTEMPT"] == "1")
    require(env["GITHUB_EVENT_NAME"] == "workflow_dispatch")
    require(env["RUNNER_ENVIRONMENT"] == "github-hosted")
    require(env["RUNNER_OS"] == "Linux" and env["RUNNER_ARCH"] == "X64")
    require(env["GITHUB_SERVER_URL"] == "https://github.com")
    require(env["GITHUB_REF"] == "refs/heads/" + env["DEFAULT_BRANCH"])
    repo, commit = env["GITHUB_REPOSITORY"], env["REVIEWED_COMMIT"]
    require(re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", repo))
    require(re.fullmatch(r"[0-9a-f]{40}", commit))
    require(env["GITHUB_SHA"] == commit)
    head = subprocess.check_output(
        ["git", "rev-parse", "--verify", "HEAD"], text=True, stderr=subprocess.DEVNULL
    )
    require(head.strip() == commit)
    target = staged_path()
    digest = env["PACKAGE_SHA256"]
    total = stage(Path.cwd(), target, digest)
    base = "https://github.com/" + repo
    run = base + "/actions/runs/" + env["GITHUB_RUN_ID"] + "/attempts/1"
    summary = [
        f"PASS | ZIP SHA-256 {digest}, unpacked {total} verified files",
        "Manifest SHA-256 " + hashlib.sha256((target / MANIFEST).read_bytes()).hexdigest(),
        "Commit " + base + "/commit/" + commit,
        "Run " + run,
    ]
    with Path(env["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as stream:
        for line in summary:
            print(line)
            print("- " + line, file=stream)


if __name__ == "__main__":
    try:
        verify_run()
    except (ValueError, OSError, KeyError, subprocess.SubprocessError, zipfile.BadZipFile):
        raise SystemExit("FAIL | public commit, archive or staging check") from None

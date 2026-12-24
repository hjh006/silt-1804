"""One-shot init for fresh isolated Docker volumes. No network, no key output."""

import os
import re
import secrets
from pathlib import Path


def setup(root, owner):
    os.umask(0o077)
    for name in ("state", "material", "dbsecret", "cachesecret", "owner"):
        if (root / name).is_symlink() or not (root / name).is_dir():
            raise RuntimeError("Invalid mount")
    passwords = set()
    for name in ("state", "material"):
        path = root / name
        path.chmod(0o700)
        if path.stat().st_uid != owner:
            os.chown(path, owner, owner)
    for name in ("dbsecret", "cachesecret", "owner"):
        folder = root / name
        folder.chmod(0o711)
        path = folder / "password"
        if path.is_symlink() or path.exists() and (not path.is_file() or path.stat().st_nlink != 1):
            raise RuntimeError("Invalid credential file")
        if not path.exists():
            with path.open("x") as stream:
                stream.write(secrets.token_hex(32))
        if (
            path.stat().st_size != 64
            or not re.fullmatch("[0-9a-f]{64}", path.read_text())
            or path.read_bytes() in passwords
        ):
            raise RuntimeError("Invalid or duplicate service identity")
        passwords.add(path.read_bytes())
        # Shared only with consumers mounted on that private volume.
        path.chmod(0o444)
    config = root / "cachesecret" / "valkey.conf"
    pwd = (root / "cachesecret" / "password").read_text()
    temporary = config.with_name("new-" + secrets.token_hex(8))
    temporary.write_text(
        'protected-mode yes\nbind 0.0.0.0\nsave ""\nappendonly no\nrequirepass ' + pwd + "\n"
    )
    temporary.chmod(0o444)
    os.replace(temporary, config)


if __name__ == "__main__":
    setup(Path("/"), 10001)

"""Create a deliberately non-compliant sample app for demos and the Docker smoke test.

The credentials are random strings shaped like real ones. They are generated at
run time so that nothing credential-shaped is ever committed to this repository.

Usage: python scripts/make_demo_repo.py DEST
"""

from __future__ import annotations

import random
import string
import subprocess
import sys
from pathlib import Path

rng = random.Random(20261220)
ALNUM = string.ascii_letters + string.digits


def r(n: int, alphabet: str = ALNUM) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def main(dest: str) -> None:
    root = Path(dest)
    (root / "server" / "config").mkdir(parents=True, exist_ok=True)
    (root / "web").mkdir(exist_ok=True)

    mongo = "mongodb" + f"+srv://admin:{r(16)}@cluster0.ab1cd.mongodb.net/acme"
    (root / "server" / "config" / "db.js").write_text(f'module.exports = {{ uri: "{mongo}" }};\n')
    cloud = "cloudinary" + f"://{r(15, string.digits)}:{r(27)}@acme-media"
    (root / "server" / "config" / "media.js").write_text(
        f'export const CLOUDINARY_URL = "{cloud}";\n'
    )
    aws = "AK" + "IA" + r(16, string.ascii_uppercase + string.digits)
    (root / "server" / "deploy.sh").write_text(
        f"#!/bin/sh\nexport AWS_ACCESS_KEY_ID={aws}\naws s3 sync ./build s3://acme-web\n"
    )
    (root / "server" / "package.json").write_text(
        '{\n  "name": "acme-server",\n  "dependencies": {\n'
        '    "express": "^4.17.1",\n    "mongoose": "^5.9.0",\n    "jsonwebtoken": "^8.5.1"\n'
        "  }\n}\n"
    )
    (root / "web" / "package.json").write_text(
        '{\n  "name": "acme-web",\n  "dependencies": {\n'
        '    "react": "^16.13.1",\n    "react-router-dom": "^5.2.0",\n    "axios": "^0.21.1"\n'
        "  }\n}\n"
    )
    (root / "requirements.txt").write_text("flask==1.1.2\nrequests==2.25.0\n")
    (root / "README.md").write_text("# acme\n\nA sample app with compliance gaps.\n")

    # Leak a token in history, then "fix" it by deleting the file.
    git = ["git", "-C", str(root)]
    if not (root / ".git").exists():
        subprocess.run([*git, "init", "-q", "-b", "main"], check=True)
        subprocess.run([*git, "config", "user.name", "demo"], check=True)
        subprocess.run([*git, "config", "user.email", "demo@example.com"], check=True)
        (root / ".env").write_text("GITHUB_TOKEN=" + "gh" + "p_" + r(36) + "\n")
        subprocess.run([*git, "add", "-A"], check=True)
        subprocess.run([*git, "commit", "-qm", "initial commit"], check=True)
        (root / ".env").unlink()
        subprocess.run([*git, "add", "-A"], check=True)
        subprocess.run([*git, "commit", "-qm", "remove .env"], check=True)
    print(f"sample repo written to {root}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])

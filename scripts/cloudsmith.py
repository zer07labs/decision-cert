#!/usr/bin/env python3
"""Ask the package registry which files it serves for a decision-cert version (.github/workflows/release.yml).

    cloudsmith.py absent cargo|python|npm VERSION           exit 0 only when the registry does not have VERSION
    cloudsmith.py stored cargo|python|npm VERSION FILE...   wait until it serves exactly these files, by digest

Both read the index that an installer reads, with the key in CLOUDSMITH_API_KEY. Exit 1: the answer is no.
Exit 2: the registry gave no usable answer, which never counts as "absent". Stdlib only."""

import base64
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

INDEX = {
    "cargo": "https://cargo.cloudsmith.io/zer07labs/internal/de/ci/decision-cert",
    "python": "https://dl.cloudsmith.io/basic/zer07labs/internal/python/simple/decision-cert/",
    "npm": "https://npm.cloudsmith.io/zer07labs/internal/decision-cert",
}
TRIES, PAUSE = 40, 15  # a new upload reaches the index within minutes


class NoAnswer(Exception):
    """The registry could not be asked, or its answer could not be read."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the key to another host."""

    def redirect_request(self, *args: object) -> None:
        return None


def fetch(kind: str) -> str:
    key = os.environ.get("CLOUDSMITH_API_KEY", "")
    if not key:
        raise NoAnswer("CLOUDSMITH_API_KEY is empty: the secret does not reach this job")
    auth = "Basic " + base64.b64encode(f"token:{key}".encode()).decode() if kind == "python" else f"Bearer {key}"
    request = urllib.request.Request(INDEX[kind], headers={"Authorization": auth, "Cache-Control": "no-cache"})
    try:
        with urllib.request.build_opener(NoRedirect).open(request, timeout=60) as r:
            return r.read().decode()
    except urllib.error.HTTPError as e:
        # 404 too: older versions of the package are there, so "no such package" means a wrong address or key.
        raise NoAnswer(f"HTTP {e.code} from {INDEX[kind]}") from None
    except (OSError, ValueError) as e:
        raise NoAnswer(f"{type(e).__name__} from {INDEX[kind]}") from None


def served(kind: str, version: str) -> dict[str, str]:
    """File name -> digest of every file the registry serves for this version."""
    text = fetch(kind)
    try:
        if kind == "cargo":
            rows = [json.loads(line) for line in text.splitlines() if line]
            found = {f"decision-cert-{r['vers']}.crate": f"sha256:{r['cksum']}" for r in rows if r["vers"] == version}
        elif kind == "npm":
            rows = json.loads(text)["versions"]
            found = {f"decision-cert-{version}.tgz": rows[version]["dist"]["integrity"]} if version in rows else {}
        else:
            rows = re.findall(r"""href=["'][^"'#]*?([^"'#/]+)#sha256=([0-9a-f]{64})["']""", text)
            names = re.compile(rf"decision_cert-{re.escape(version)}(-.*\.whl|\.tar\.gz)")
            found = {name: f"sha256:{digest}" for name, digest in rows if names.fullmatch(name)}
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise NoAnswer(f"unreadable index at {INDEX[kind]}: {type(e).__name__}") from None
    if not rows:
        raise NoAnswer(f"the index at {INDEX[kind]} lists no version at all")
    return found


def digest(kind: str, file: Path) -> str:
    data = file.read_bytes()
    if kind == "npm":
        return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
    return "sha256:" + hashlib.sha256(data).hexdigest()


def absent(kind: str, version: str) -> int:
    found = served(kind, version)
    if found:
        print(f"refused: {kind} decision-cert {version} is already published: {', '.join(sorted(found))}")
        return 1
    print(f"{kind} decision-cert {version} is not published yet")
    return 0


def stored(kind: str, version: str, files: list[Path]) -> int:
    want = {f.name: digest(kind, f) for f in files}
    why = ""
    for attempt in range(TRIES):
        if attempt:
            time.sleep(PAUSE)
        try:
            found = served(kind, version)
        except NoAnswer as e:
            why = str(e)
            continue
        if any(want.get(name) != d for name, d in found.items()):
            print(f"the registry serves other files than the ones built here: {found}, built {want}")
            return 1
        if found == want:
            for name, d in sorted(want.items()):
                print(f"published: {name} {d}")
            return 0
        why = f"not listed: {', '.join(sorted(want.keys() - found.keys()))}"
    print(f"{kind} decision-cert {version} was uploaded, but the registry does not serve it: {why}")
    return 1


def main(argv: list[str]) -> int:
    match argv:
        case ["absent", kind, version] if kind in INDEX:
            return absent(kind, version)
        case ["stored", kind, version, _, *_] if kind in INDEX:
            return stored(kind, version, [Path(f) for f in argv[3:]])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except NoAnswer as e:
        print(f"no answer from the registry, nothing is assumed: {e}")
        sys.exit(2)

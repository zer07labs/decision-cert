#!/usr/bin/env python3
"""Tests of the release workflow: it can upload to the Cloudsmith registry only, and its uploads work.

    uv run --no-project --with pyyaml python scripts/test_release.py [-v] [GROUP...]

Rules reads the workflows and the package metadata. Check runs the tag and version check on throwaway repositories,
Index tests scripts/cloudsmith.py, Ask runs the questions before the first upload. Cargo, Python and Npm build the
package and run the workflow's own upload step, word for word but for the host, against a local registry that asks
for the key and checks digests. Cargo needs cargo, Python needs uv and twine, Npm needs npm and a built wasm/dist."""

import base64
import contextlib
import email.parser
import email.policy
import hashlib
import http.server
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = {p.name: yaml.safe_load(p.read_text()) for p in (ROOT / ".github/workflows").glob("*.y*ml")}
RELEASE = WORKFLOWS["release.yml"]
VERSION = re.search(r'^version = "(.+)"$', (ROOT / "rust/Cargo.toml").read_text(), re.M)[1]
KEY = "test-key-of-the-stand-in"
KINDS = ("cargo", "python", "npm")
KEY_JOBS = ("ask", *KINDS)
# Each job takes its key from its own environment: `ask` only reads the registry, so its key only reads.
SECRET = {"ask": "${{ secrets.CLOUDSMITH_READ_API_KEY }}"} | dict.fromkeys(
    KINDS, "${{ secrets.CLOUDSMITH_PUBLISH_API_KEY }}"
)
ENVIRONMENT = {"ask": "cloudsmith-read"} | dict.fromkeys(KINDS, "cloudsmith")
# The steps that hold the key, word for word: a new command there is a decision, made here too.
KEY_STEP = {
    "ask": r"""
v="${GITHUB_REF_NAME#v}"
scripts/tag_unmoved.sh
case "$TARGET" in all|cargo) python3 scripts/cloudsmith.py missing cargo "$v" "packages/decision-cert-$v.crate" ;; esac
case "$TARGET" in all|python) python3 scripts/cloudsmith.py missing python "$v" "packages/decision_cert-$v-py3-none-any.whl" "packages/decision_cert-$v.tar.gz" ;; esac
case "$TARGET" in all|npm) python3 scripts/cloudsmith.py missing npm "$v" "packages/decision-cert-$v.tgz" ;; esac
""",
    "cargo": r"""
v="${GITHUB_REF_NAME#v}"
scripts/tag_unmoved.sh
python3 scripts/cloudsmith.py missing cargo "$v" "packages/decision-cert-$v.crate"
(cd rust && CARGO_REGISTRIES_ZER07LABS_TOKEN="Bearer $CLOUDSMITH_API_KEY" cargo publish --locked --no-verify --registry zer07labs)
python3 scripts/cloudsmith.py stored cargo "$v" "packages/decision-cert-$v.crate"
""",
    "python": r"""
v="${GITHUB_REF_NAME#v}"
files=("packages/decision_cert-$v-py3-none-any.whl" "packages/decision_cert-$v.tar.gz")
scripts/tag_unmoved.sh
missing="$(python3 scripts/cloudsmith.py missing python "$v" "${files[@]}")"
TWINE_USERNAME=token TWINE_PASSWORD="$CLOUDSMITH_API_KEY" twine upload --non-interactive --disable-progress-bar --repository-url https://python.cloudsmith.io/zer07labs/internal/ $missing
python3 scripts/cloudsmith.py stored python "$v" "${files[@]}"
""",
    "npm": r"""
v="${GITHUB_REF_NAME#v}"
scripts/tag_unmoved.sh
python3 scripts/cloudsmith.py missing npm "$v" "packages/decision-cert-$v.tgz"
echo '//npm.cloudsmith.io/zer07labs/internal/:_authToken=${CLOUDSMITH_API_KEY}' > "$RUNNER_TEMP/npmrc"
npm publish --ignore-scripts --userconfig "$RUNNER_TEMP/npmrc" --registry https://npm.cloudsmith.io/zer07labs/internal/ "./packages/decision-cert-$v.tgz"
python3 scripts/cloudsmith.py stored npm "$v" "packages/decision-cert-$v.tgz"
""",
}
# The other settings of those steps.
KEY_ENV = {
    "ask": {"TARGET": "${{ inputs.target || 'all' }}"},
    "cargo": {
        "CARGO_REGISTRIES_ZER07LABS_INDEX": "sparse+https://cargo.cloudsmith.io/zer07labs/internal/",
        "CARGO_REGISTRIES_ZER07LABS_CREDENTIAL_PROVIDER": "cargo:token",
    },
    "python": {},
    "npm": {},
}
# What stands before that step in its job: each action, and the commands of each other step, word for word.
BEFORE = {
    "ask": ["actions/checkout", "actions/download-artifact"],
    "cargo": [
        "actions/checkout",
        "dtolnay/rust-toolchain",
        "actions/download-artifact",
        r"""
(cd rust && cargo package --locked --no-verify)
cmp "rust/target/package/decision-cert-${GITHUB_REF_NAME#v}.crate" "packages/decision-cert-${GITHUB_REF_NAME#v}.crate"
""",
    ],
    "python": [
        "actions/checkout",
        "astral-sh/setup-uv",
        "actions/download-artifact",
        r"""
uv venv -q --python 3.12 "$RUNNER_TEMP/twine"
uv pip install -q --python "$RUNNER_TEMP/twine" --require-hashes --only-binary :all: -r scripts/twine.txt
echo "$RUNNER_TEMP/twine/bin" >> "$GITHUB_PATH"
""",
    ],
    "npm": ["actions/checkout", "actions/setup-node", "actions/download-artifact"],
}
# A command that uploads a package, and where it must go. No other tool may upload one.
CLOUDSMITH = {
    r"\bcargo\b[^\n;|&]*\bpublish\b": r"--registry zer07labs(?![\w-])",
    r"\btwine\b[^\n;|&]*\bupload\b": r"--repository-url https://python\.cloudsmith\.io/zer07labs/internal/(?=\s)",
    r"\bnpm\b[^\n;|&]*\bpublish\b": r"--registry https://npm\.cloudsmith\.io/zer07labs/internal/(?=\s)",
}
OTHERS = r"\b(uv|flit|poetry|hatch|pdm|maturin|pnpm|yarn|bun|wasm-pack)\b[^\n;|&]*\bpublish\b"


def key_step(job: str) -> dict:
    return RELEASE["jobs"][job]["steps"][-1]


def named_step(job: str, name: str) -> str:
    return next(s["run"] for s in RELEASE["jobs"][job]["steps"] if s.get("name") == name)


def steps():
    for name, workflow in WORKFLOWS.items():
        for job, body in workflow["jobs"].items():
            for step in body.get("steps", []):
                yield f"{name}: {job}: {step.get('name', step.get('uses', '?'))}", step


class Rules(unittest.TestCase):
    def test_no_step_uploads_anywhere_but_to_cloudsmith(self) -> None:
        seen = 0
        for where, step in steps():
            with self.subTest(where):
                self.assertNotRegex(step.get("uses", ""), r"(?i)publish|release-plz|semantic-release")
                run = step.get("run", "").replace("\\\n", " ")
                self.assertNotRegex(run, OTHERS)
                for line in run.splitlines():
                    for command, target in CLOUDSMITH.items():
                        if re.search(command, line):
                            self.assertRegex(line, target)
                            seen += 1
        self.assertEqual(seen, 3)

    def test_no_script_uploads(self) -> None:
        scripts = {*ROOT.glob("*/*.sh"), *ROOT.glob("*/*/*.sh"), *ROOT.glob("scripts/*.py")} - {
            Path(__file__).resolve()
        }
        self.assertIn(ROOT / "wasm/build.sh", scripts)
        for script in scripts:
            code = re.sub(r"(?m)^\s*#.*$", "", script.read_text()).replace("\\\n", " ")
            for command in (*CLOUDSMITH, OTHERS):
                self.assertNotRegex(code, command, script)
            self.assertNotRegex(code, r"upload\.pypi\.org|registry\.npmjs\.org", script)

    def test_the_steps_that_hold_the_key_run_these_commands_and_no_others(self) -> None:
        for job in KEY_JOBS:
            step = key_step(job)
            self.assertEqual(step["run"], KEY_STEP[job].lstrip("\n"))
            self.assertEqual(step["env"], {"CLOUDSMITH_API_KEY": SECRET[job]} | KEY_ENV[job])
            self.assertEqual(set(step), {"name", "id", "env", "run"}, job)

    def test_only_known_steps_stand_before_the_key(self) -> None:
        self.assertEqual(set(RELEASE), {"name", True, "concurrency", "permissions", "jobs"})  # no env, no defaults
        self.assertEqual(RELEASE["permissions"], {"contents": "read"})
        for job in KEY_JOBS:
            body = RELEASE["jobs"][job]
            self.assertEqual(set(body) - {"if"}, {"needs", "runs-on", "timeout-minutes", "environment", "steps"}, job)
            before = []
            for step in body["steps"][:-1]:
                self.assertIn(set(step), ({"uses"}, {"uses", "with"}, {"name", "run"}), job)
                before.append(step["uses"].split("@")[0] if "uses" in step else "\n" + step["run"])
            self.assertEqual(before, BEFORE[job], job)

    def test_every_action_of_the_release_is_pinned_to_a_commit_and_keeps_no_cache(self) -> None:
        off = {"astral-sh/setup-uv": "enable-cache", "actions/setup-node": "package-manager-cache"}
        for job, body in RELEASE["jobs"].items():
            for step in body["steps"]:
                if "uses" in step:
                    self.assertRegex(step["uses"], r"^[\w-]+/[\w-]+@[0-9a-f]{40}$", job)
                    action = step["uses"].split("@")[0]
                    if action in off:
                        self.assertIs(step["with"].get(off[action]), False, f"{job}: {action}")
                    if action == "astral-sh/setup-uv":
                        self.assertRegex(step["with"]["version"], r"^\d+\.\d+\.\d+$", job)
                        self.assertRegex(step["with"]["checksum"], r"^[0-9a-f]{64}$", job)

    def test_twine_is_installed_by_hash_only(self) -> None:
        install = next(s["run"] for s in RELEASE["jobs"]["python"]["steps"] if "twine.txt" in s.get("run", ""))
        self.assertIn("--require-hashes --only-binary :all: -r scripts/twine.txt", install)
        self.assertRegex((ROOT / "scripts/twine.txt").read_text(), r"(?m)^twine==\d")

    def test_the_release_names_no_public_registry_and_asks_for_no_identity_token(self) -> None:
        code = re.sub(r"(?m)^\s*#.*$", "", (ROOT / ".github/workflows/release.yml").read_text())
        self.assertNotRegex(code, r"crates\.io|crates-io|pypi\.org|npmjs|pypa/|CRATES_IO|NPM_TOKEN|PYPI")
        for name, workflow in WORKFLOWS.items():
            self.assertNotIn("id-token", json.dumps(workflow, default=str), name)

    def test_each_key_is_in_its_steps_and_nowhere_else(self) -> None:
        for name, workflow in WORKFLOWS.items():
            text = (ROOT / ".github/workflows" / name).read_text()
            if name != "release.yml":
                self.assertNotRegex(text, r"(?i)CLOUDSMITH_\w*API_KEY|environment:.*cloudsmith|name: *cloudsmith", name)
            # Every secret is named: none by inherit, by index or all at once.
            self.assertNotRegex(text, r"secrets:|secrets\s*[\[)]", name)
            for job, body in workflow["jobs"].items():
                self.assertNotIn("uses", body, f"{name}: {job} calls another workflow, which these tests don't read")
        release = (ROOT / ".github/workflows/release.yml").read_text()
        self.assertEqual(
            [release.count(s) for s in ("secrets.", SECRET["ask"], SECRET["cargo"])], [len(KEY_JOBS), 1, len(KINDS)]
        )
        for job in KEY_JOBS:
            self.assertEqual(key_step(job)["env"]["CLOUDSMITH_API_KEY"], SECRET[job])
            needs = "build" if job == "ask" else "ask"
            self.assertEqual(
                (RELEASE["jobs"][job]["environment"], RELEASE["jobs"][job]["needs"]), (ENVIRONMENT[job], needs)
            )
        with_environment = {job for job, body in RELEASE["jobs"].items() if "environment" in body}
        self.assertEqual(with_environment, set(KEY_JOBS))

    def test_only_a_tag_or_a_hand_started_run_releases_and_each_package_can_go_alone(self) -> None:
        on = RELEASE[True]  # YAML reads the key `on` as true
        self.assertEqual(on["push"], {"tags": ["v*.*.*"]})
        self.assertEqual(set(on), {"push", "workflow_dispatch"})
        self.assertEqual(on["workflow_dispatch"]["inputs"]["target"]["options"], ["all", *KINDS])
        self.assertEqual(RELEASE["jobs"]["build"]["needs"], "check")
        for kind in KINDS:
            want = f"github.event_name == 'push' || inputs.target == 'all' || inputs.target == '{kind}'"
            self.assertEqual(RELEASE["jobs"][kind]["if"], want)

    def test_the_package_metadata_names_cloudsmith(self) -> None:
        self.assertIn('\npublish = ["zer07labs"]\n', (ROOT / "rust/Cargo.toml").read_text())
        npm = json.loads((ROOT / "wasm/npm/package.json").read_text())
        self.assertEqual(npm.get("publishConfig"), {"registry": "https://npm.cloudsmith.io/zer07labs/internal/"})

    def test_the_rust_version_is_pinned(self) -> None:
        for where, step in steps():
            if "rust-toolchain" in step.get("uses", ""):
                self.assertRegex(step.get("with", {}).get("toolchain", ""), r"^\d+\.\d+\.\d+$", where)


class Registry(http.server.ThreadingHTTPServer):
    """A stand-in for the registry: the three upload protocols and indexes, the key asked for, digests checked."""

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), Handler)
        self.files: dict[str, dict[str, bytes]] = {kind: {"0.0.1": b""} for kind in KINDS}  # version -> file, or
        self.wheels: dict[str, bytes] = {"decision_cert-0.0.1.tar.gz": b""}  # for Python: file name -> file
        self.uploads: list[str] = []
        self.index_status = 200
        self.lose_uploads = False
        self.refuse = ""  # an upload whose name ends so gets a 400
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    def rewrite(self, text: str) -> str:
        """The text with each https://NAME.cloudsmith.io/ (also without the scheme, as in .npmrc) sent here."""
        text = re.sub(r"https://(\w+)\.cloudsmith\.io/", rf"{self.base}/\1/", text)
        return re.sub(r"//(\w+)\.cloudsmith\.io/", rf"//127.0.0.1:{self.server_address[1]}/\1/", text)


class Handler(http.server.BaseHTTPRequestHandler):
    server: Registry

    def log_message(self, *args: object) -> None:
        pass

    def answer(self, status: int, body: object = "") -> None:
        data = (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def allowed(self) -> bool:
        basic = "Basic " + base64.b64encode(f"token:{KEY}".encode()).decode()
        python = self.path.startswith(("/python/", "/dl/"))
        if self.headers.get("Authorization") == (basic if python else f"Bearer {KEY}"):
            return True
        self.answer(401, "Authentication credentials were not provided.")
        return False

    def do_GET(self) -> None:
        s = self.server
        if not self.allowed():
            return
        if self.path == "/cargo/zer07labs/internal/config.json":
            api = f"{s.base}/cargo/zer07labs/internal"
            return self.answer(200, {"dl": f"{api}/api/v1/crates", "api": api, "auth-required": True})
        if s.index_status != 200:
            return self.answer(s.index_status, "no")
        if self.path == "/cargo/zer07labs/internal/de/ci/decision-cert":
            row = {"name": "decision-cert", "deps": [], "features": {}, "yanked": False}
            rows = [row | {"vers": v, "cksum": hashlib.sha256(f).hexdigest()} for v, f in s.files["cargo"].items()]
            return self.answer(200, "\n".join(map(json.dumps, rows)))
        if self.path == "/npm/zer07labs/internal/decision-cert":
            return self.answer(200, {"name": "decision-cert", "dist-tags": {}, "versions": {
                v: {"name": "decision-cert", "version": v, "dist": {"integrity": sri(f)}}
                for v, f in s.files["npm"].items()}})  # fmt: skip
        if self.path == "/dl/basic/zer07labs/internal/python/simple/decision-cert/":
            sha = {name: hashlib.sha256(f).hexdigest() for name, f in s.wheels.items()}
            return self.answer(
                200, "".join(f"<a href='../../{n}#sha256={d}' rel='internal'>{n}</a>" for n, d in sha.items())
            )
        self.answer(404)

    def body(self) -> bytes:
        if self.headers.get("Transfer-Encoding", "").lower() != "chunked":
            return self.rfile.read(int(self.headers["Content-Length"]))
        data = b""
        while size := int(self.rfile.readline(), 16):
            data += self.rfile.read(size)
            self.rfile.readline()
        self.rfile.readline()
        return data

    def do_PUT(self) -> None:
        body = self.body()
        if not self.allowed():
            return
        if self.path == "/cargo/zer07labs/internal/api/v1/crates/new":
            n = int.from_bytes(body[:4], "little")
            meta, crate = json.loads(body[4 : 4 + n]), body[8 + n :]
            assert (meta["name"], len(crate)) == ("decision-cert", int.from_bytes(body[4 + n : 8 + n], "little"))
            return self.store("cargo", meta["vers"], crate)
        if self.path == "/npm/zer07labs/internal/decision-cert":
            meta = json.loads(body)
            [(version, manifest)] = meta["versions"].items()
            [attachment] = meta["_attachments"].values()
            package = base64.b64decode(attachment["data"], validate=True)
            assert manifest["dist"]["integrity"] == sri(package)
            return self.store("npm", version, package)
        self.answer(404)

    def do_POST(self) -> None:
        body = self.body()
        if not self.allowed():
            return
        if self.path != "/python/zer07labs/internal/":
            return self.answer(404)
        head = f"Content-Type: {self.headers['Content-Type']}\r\n\r\n".encode()
        parts = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(head + body).iter_parts()
        form = {p.get_param("name", header="content-disposition"): p for p in parts}
        text = {k: p.get_payload(decode=True).decode() for k, p in form.items() if k != "content"}
        file = form["content"].get_payload(decode=True)
        assert (text[":action"], text["name"]) == ("file_upload", "decision-cert"), text
        assert text["sha256_digest"] == hashlib.sha256(file).hexdigest()
        self.store("python", form["content"].get_filename(), file)

    def store(self, kind: str, name: str, file: bytes) -> None:
        files = self.server.wheels if kind == "python" else self.server.files[kind]
        if name in files:
            return self.answer(409, "already exists")
        if self.server.refuse and name.endswith(self.server.refuse):
            return self.answer(400, "refused")
        self.server.uploads.append(f"{kind} {name}")
        if not self.server.lose_uploads:
            files[name] = file
        self.answer(200, {"warnings": {"invalid_categories": [], "invalid_badges": [], "other": []}})


def sri(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


def git(folder: Path, *args: str) -> str:
    who = [
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.org",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "tag.gpgsign=false",
    ]
    r = subprocess.run(["git", "-C", str(folder), *who, *args], capture_output=True, text=True, check=True)
    return r.stdout.strip()


class Check(unittest.TestCase):
    """The first step of `check`: a tag, on main, and the same version in every package."""

    FILES = ("rust/Cargo.toml", "python/pyproject.toml", "python/src/decision_cert/__init__.py", "wasm/Cargo.toml",
             "wasm/npm/package.json")  # fmt: skip

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        git(self.root, "init", "-q")
        for f in self.FILES:
            (self.root / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / f, self.root / f)
        self.main = self.commit()
        git(self.root, "update-ref", "refs/remotes/origin/main", self.main)

    def commit(self) -> str:
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "--allow-empty", "-m", "x")
        return git(self.root, "rev-parse", "HEAD")

    def check(self, sha: str, tag: str = f"v{VERSION}", kind: str = "tag") -> int:
        env = os.environ | {"GITHUB_REF_TYPE": kind, "GITHUB_REF": tag, "GITHUB_REF_NAME": tag, "GITHUB_SHA": sha}
        script = named_step("check", "the tag is on main and matches every package version")
        return subprocess.run(["bash", "-e", "-c", script], cwd=self.root, env=env, capture_output=True).returncode

    def test_a_tag_on_main_with_equal_versions_passes(self) -> None:
        self.assertEqual(self.check(self.main), 0)

    def test_a_branch_or_a_commit_that_is_not_on_main_is_refused(self) -> None:
        self.assertNotEqual(self.check(self.main, kind="branch"), 0)
        self.assertNotEqual(self.check(self.commit()), 0)

    def test_one_other_version_is_refused(self) -> None:
        self.assertNotEqual(self.check(self.main, tag="v99.0.0"), 0)
        for f in self.FILES:
            with self.subTest(f):
                text = (self.root / f).read_text()
                (self.root / f).write_text(text.replace(VERSION, "99.0.0", 1))
                self.assertNotEqual(self.check(self.main), 0)
                (self.root / f).write_text(text)


class KeyStep:
    """The step of one job that holds the key, run in a copy of the repository against the stand-in."""

    kind: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name, "repo")
        skip = shutil.ignore_patterns(
            "target", "fixtures", "docs", ".git", ".venv", "node_modules", "pkg", "packages", ".*cache"
        )
        shutil.copytree(ROOT, cls.root, ignore=skip)
        (cls.root / "packages").mkdir()
        cls.server = Path(cls.tmp.name, "owner/repo")  # the repository on the server, asked for the tag
        cls.server.mkdir(parents=True)
        git(cls.server, "init", "-q")
        git(cls.server, "commit", "-q", "--allow-empty", "-m", "released")
        cls.sha = git(cls.server, "rev-parse", "HEAD")
        git(cls.server, "tag", f"v{VERSION}")
        cls.build()

    @classmethod
    def sh(cls, *command: str, cwd: str = ".") -> None:
        r = subprocess.run(command, cwd=cls.root / cwd, capture_output=True, text=True)
        if r.returncode:
            raise RuntimeError(f"{command}: {r.stdout}{r.stderr}")

    def setUp(self) -> None:
        self.registry = Registry()
        self.addCleanup(self.registry.server_close)
        self.addCleanup(self.registry.shutdown)

    def upload(self, key: str = KEY, sha: str = "", target: str = "all") -> subprocess.CompletedProcess[str]:
        step = key_step(self.kind)
        script = (ROOT / "scripts/cloudsmith.py").read_text()
        script = re.sub(r"(?m)^TRIES, PAUSE = .*$", "TRIES, PAUSE = 3, 0", script)
        (self.root / "scripts/cloudsmith.py").write_text(self.registry.rewrite(script))
        env = {
            k: v for k, v in os.environ.items() if not re.match(r"(?i)cargo_regist|twine_|npm_config_|cloudsmith", k)
        }
        env |= {k: self.registry.rewrite(v) for k, v in step["env"].items()}
        env |= {"CLOUDSMITH_API_KEY": key, "GITHUB_REF_NAME": f"v{VERSION}", "RUNNER_TEMP": self.tmp.name}
        env |= {"GITHUB_SERVER_URL": self.tmp.name, "GITHUB_REPOSITORY": "owner/repo", "GITHUB_SHA": sha or self.sha}
        env |= {"TARGET": target}
        command = ["bash", "-e", "-c", self.registry.rewrite(step["run"])]
        r = subprocess.run(command, cwd=self.root, env=env, capture_output=True, text=True, timeout=300)
        self.assertNotIn(KEY, r.stdout + r.stderr)
        return r

    def test_a_tag_that_moved_or_is_gone_stops_the_step(self) -> None:
        tag = f"v{VERSION}"
        self.addCleanup(git, self.server, "tag", "-f", tag, self.sha)
        git(self.server, "tag", "-f", "-a", "-m", "annotated", tag, self.sha)
        self.assertNotIn("refused: this run is of", self.upload().stderr)
        self.registry.uploads.clear()
        git(self.server, "commit", "-q", "--allow-empty", "-m", "later")
        for move in (("-f", tag, "HEAD"), ("-f", "-a", "-m", "annotated", tag, "HEAD"), ("-d", tag)):
            with self.subTest(move):
                git(self.server, "tag", *move)
                r = self.upload()
                self.assertEqual((r.returncode, self.registry.uploads), (1, []), r.stdout + r.stderr)
                self.assertIn(f"refused: this run is of {self.sha}", r.stderr)

    def test_a_wrong_or_missing_key_uploads_nothing(self) -> None:
        for key, why in (("wrong", "HTTP 401"), ("", "the secret does not reach this job")):
            r = self.upload(key)
            self.assertEqual((r.returncode, self.registry.uploads), (2, []), r.stdout + r.stderr)
            self.assertIn(why, r.stderr)

    def test_an_index_that_fails_stops_the_upload(self) -> None:
        for status in (404, 500, 302):
            self.registry.index_status = status
            r = self.upload()
            self.assertEqual((r.returncode, self.registry.uploads), (2, []), r.stdout + r.stderr)
            self.assertIn(f"HTTP {status}", r.stderr)


class Upload(KeyStep):
    uploaded: list[str]

    def test_the_built_files_arrive_and_a_second_upload_is_refused(self) -> None:
        r = self.upload()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(sorted(self.registry.uploads), sorted(self.uploaded))
        self.assertIn("published: ", r.stdout)
        r = self.upload()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(
            f"refused: {self.kind} decision-cert {VERSION} is already published with the bytes built", r.stderr
        )
        self.assertEqual(len(self.registry.uploads), len(self.uploaded))

    def test_an_upload_that_the_registry_does_not_serve_fails(self) -> None:
        self.registry.lose_uploads = True
        r = self.upload()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("was uploaded, but the registry does not serve it", r.stdout)


class Ask(KeyStep, unittest.TestCase):
    """Every chosen package is asked about before the first upload."""

    kind = "ask"

    @classmethod
    def build(cls) -> None:
        for name in (
            "decision-cert-{}.crate",
            "decision_cert-{}-py3-none-any.whl",
            "decision_cert-{}.tar.gz",
            "decision-cert-{}.tgz",
        ):
            (cls.root / "packages" / name.format(VERSION)).write_text("built here")

    def test_one_version_that_exists_stops_all_and_leaves_the_others_free(self) -> None:
        self.assertEqual(self.upload().returncode, 0)
        for kind in KINDS:
            files = self.registry.wheels if kind == "python" else self.registry.files[kind]
            name = f"decision_cert-{VERSION}.tar.gz" if kind == "python" else VERSION
            files[name] = b"another build"
            for target in ("all", *KINDS):
                with self.subTest(exists=kind, target=target):
                    r = self.upload(target=target)
                    self.assertEqual(r.returncode, int(target in ("all", kind)), r.stdout + r.stderr)
            del files[name]


class Cargo(Upload, unittest.TestCase):
    kind = "cargo"
    uploaded = [f"cargo {VERSION}"]

    @classmethod
    def build(cls) -> None:
        cls.sh("cargo", "package", "--locked", "--no-verify", cwd="rust")
        shutil.copy(cls.root / f"rust/target/package/decision-cert-{VERSION}.crate", cls.root / "packages")

    def test_a_crate_that_packs_to_other_bytes_than_the_tested_one_stops_the_job(self) -> None:
        script = named_step("cargo", "the crate packs to the bytes that were tested")
        env = os.environ | {"GITHUB_REF_NAME": f"v{VERSION}"}
        crate = self.root / f"packages/decision-cert-{VERSION}.crate"
        tested = crate.read_bytes()
        self.addCleanup(crate.write_bytes, tested)
        for data, same in ((tested, True), (tested + b"x", False)):
            crate.write_bytes(data)
            r = subprocess.run(["bash", "-e", "-c", script], cwd=self.root, env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode == 0, same, r.stdout + r.stderr)

    def test_cargo_refuses_crates_io(self) -> None:
        command = ["cargo", "publish", "--dry-run", "--locked", "--no-verify", "--registry", "crates-io"]
        r = subprocess.run(command, cwd=self.root / "rust", capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("`crates-io` is not listed in the `package.publish` value", r.stderr)


class Python(Upload, unittest.TestCase):
    kind = "python"
    uploaded = [f"python decision_cert-{VERSION}{end}" for end in ("-py3-none-any.whl", ".tar.gz")]

    @classmethod
    def build(cls) -> None:
        cls.sh("uv", "build", "--out-dir", "../packages", cwd="python")

    def test_an_upload_that_broke_off_between_the_files_is_completed(self) -> None:
        self.registry.refuse = ".tar.gz"
        self.assertNotEqual(self.upload().returncode, 0)
        self.assertEqual(self.registry.uploads, self.uploaded[:1])
        self.registry.refuse = ""
        r = self.upload()
        self.assertEqual((r.returncode, self.registry.uploads), (0, self.uploaded), r.stdout + r.stderr)

    def test_an_upload_that_broke_off_with_other_bytes_is_refused(self) -> None:
        self.registry.wheels[self.uploaded[0].split()[1]] = b"another build"
        r = self.upload()
        self.assertEqual((r.returncode, self.registry.uploads), (1, []), r.stdout + r.stderr)
        self.assertIn("with other bytes than those built here", r.stderr)


class Npm(Upload, unittest.TestCase):
    kind = "npm"
    uploaded = [f"npm {VERSION}"]

    @classmethod
    def build(cls) -> None:
        cls.sh("npm", "pack", "./wasm/dist", "--pack-destination", "packages")


class Index(unittest.TestCase):
    """scripts/cloudsmith.py on answers that the uploads above don't produce."""

    def setUp(self) -> None:
        spec = importlib.util.spec_from_file_location("cloudsmith", ROOT / "scripts/cloudsmith.py")
        self.cs = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.cs)
        self.cs.PAUSE = 0
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.crate = Path(tmp.name, "decision-cert-1.2.3.crate")
        self.crate.write_bytes(b"built here")

    def ask(self, *answers: object, args: tuple[str, ...]) -> int:
        with (
            unittest.mock.patch.object(self.cs, "fetch", side_effect=answers),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            return self.cs.main(list(args))

    def test_a_version_is_matched_whole(self) -> None:
        crate = json.dumps({"vers": "1.2.30", "cksum": "0"})
        wheel = f"<a href='../../decision_cert-1.2.30-py3-none-any.whl#sha256={'0' * 64}'>"
        npm = json.dumps({"versions": {"1.2.30": {"dist": {"integrity": "sha512-x"}}}})
        for kind, answer in (("cargo", crate), ("python", wheel), ("npm", npm)):
            self.assertEqual(self.ask(answer, args=("missing", kind, "1.2.3", str(self.crate))), 0)
            self.assertEqual(self.ask(answer, args=("missing", kind, "1.2.30", str(self.crate))), 1)

    def test_an_unreadable_or_empty_index_never_counts_as_missing(self) -> None:
        for kind in KINDS:
            for answer in ("", "<html>maintenance</html>", "{}", '{"versions": {}}'):
                with self.subTest(kind=kind, answer=answer), self.assertRaises(self.cs.NoAnswer):
                    self.ask(answer, args=("missing", kind, "1.2.3", str(self.crate)))

    def test_stored_waits_for_the_index_and_refuses_other_bytes(self) -> None:
        args = ("stored", "cargo", "1.2.3", str(self.crate))
        old = json.dumps({"vers": "1.2.2", "cksum": "0"})
        ours = json.dumps({"vers": "1.2.3", "cksum": hashlib.sha256(b"built here").hexdigest()})
        other = json.dumps({"vers": "1.2.3", "cksum": hashlib.sha256(b"not ours").hexdigest()})
        self.assertEqual(self.ask(old, self.cs.NoAnswer("HTTP 503"), f"{old}\n{ours}", args=args), 0)
        self.assertEqual(self.ask(other, args=args), 1)


if __name__ == "__main__":
    unittest.main()

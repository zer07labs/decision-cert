#!/usr/bin/env python3
"""Tests of the keys in our workflows: which step holds which secret, and what each GitHub App token may do.

    uv run --no-project --with pyyaml python scripts/test_workflow_keys.py [-v]

OurWorkflows reads every workflow file: a new secret, a secret in another step or a token with other rights fails until
the lists below say so too. TheRules shows that each rule finds what it is for. GoldenDispatch runs the commands of
golden-dispatch.yml. Offline: nothing here asks GitHub. scripts/test_release.py holds the rules of the release."""

import copy
import hashlib
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github/workflows"
FILES = {p.name: yaml.safe_load(p.read_text()) for p in sorted(WORKFLOWS.glob("*.y*ml"))}
MINT = "actions/create-github-app-token"
BOT_KEY = "SEAM_BOT_PRIVATE_KEY"
HUB = "GOLDEN_HUB_REPO"
UPLOAD = {"CLOUDSMITH_PUBLISH_API_KEY"}

# Every step that gets the value of a secret, by the step's name.
HOLDERS = {
    "golden-dispatch.yml notify-hub": {
        "Mint a dispatch token from the org bot App": {"SEAM_BOT_APP_ID", BOT_KEY, HUB},
        "Ask the hub to re-run the cross-repo gate": {HUB},
    },
    "release.yml ask": {"the registry has none of the chosen packages in this version": {"CLOUDSMITH_READ_API_KEY"}},
    "release.yml cargo": {"upload the crate to Cloudsmith": UPLOAD},
    "release.yml python": {"upload the sdist and wheel to Cloudsmith": UPLOAD},
    "release.yml npm": {"upload the npm package to Cloudsmith": UPLOAD},
}
# Every App token: its one repository and its exact rights. `contents: write` is the smallest right that GitHub accepts
# for a repository_dispatch. The repository's name is a secret, see golden-dispatch.yml.
TOKENS = {"golden-dispatch.yml notify-hub": (f"${{{{ secrets.{HUB} }}}}", {"contents": "write"})}
# The environment that each job with a secret runs in: `bot` admits main, the other two the release tags.
ENVIRONMENTS = {
    "golden-dispatch.yml notify-hub": "bot",
    "release.yml ask": "cloudsmith-read",
    **{f"release.yml {job}": "cloudsmith" for job in ("cargo", "python", "npm")},
}
# The actions that a workflow with a secret may use, in any job, each at one commit, and the setting that turns off an
# action's cache. A new version of an action is a decision, made here too.
ACTIONS = {
    "actions/checkout@11d5960a326750d5838078e36cf38b85af677262": None,  # v4.4.0
    "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093": None,  # v4.3.0
    "actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1": "package-manager-cache",  # v7.1.0
    "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02": None,  # v4.6.2
    "astral-sh/setup-uv@d0cc045d04ccac9d8b7881df0226f9e82c39688e": "enable-cache",  # v6.8.0
    "dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31": None,  # master
    "taiki-e/install-action@fa9a24974447b01f323a039fb99616ba813a2037": None,  # v2.91.10
    f"{MINT}@64ab729a6294000f5aa4a4bc0b73d1f32bc45510": None,  # v3.3.0
}
# The files in scripts/ that a job with a secret names, by SHA-256: a change to one is a decision, made here too.
#     shasum -a 256 scripts/cloudsmith.py scripts/tag_unmoved.sh scripts/twine.txt
SCRIPTS = {
    "scripts/cloudsmith.py": "5f575c91fb62a76163f7cf96b2e68e2d0109b844e723d26c0d1120677256325b",
    "scripts/tag_unmoved.sh": "8dc40aba5ab10489e984e5544821661c5b3aa2b6df25f05fc3a7f13c4ca54240",
    "scripts/twine.txt": "d0c51ef63fbd22e626fe055bb34c19d4d0656a64035a99c09c82fd863aa955d7",
}
# What runs once the token exists, word for word: a new command there is a decision, made here too.
AFTER_THE_TOKEN = r"""
jq -n \
  --arg repo "$GITHUB_REPOSITORY" \
  --arg sha "$GITHUB_SHA" \
  --arg run "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID" \
  --arg paths "$PATHS" \
  '{event_type: "golden-gate", client_payload: {repo: $repo, sha: $sha, run: $run, paths: $paths}}' \
  | gh api --method POST "/repos/$OWNER/$HUB_REPO/dispatches" --input -
echo "::notice title=golden-dispatch::asked the hub to re-run golden-gate."
"""

# GitHub reads the names in an expression, and the inputs of an action, without regard to case.
SECRET = re.compile(r"\bsecrets\s*\.\s*([A-Za-z0-9_-]+)", re.I)
IS_SET = re.compile(r"\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*!=\s*''\s*\}\}", re.I)  # whether it is there, not what it is
WHOLE = re.compile(
    r"\$\{\{.*\bsecrets\b", re.I | re.S
)  # what is left when the plain names are out: toJSON(secrets), ...
EVERY = "EVERY SECRET"
EVENTS = {"push", "workflow_dispatch"}  # a pull request and the merge queue run on refs that no environment admits


def names(node: object) -> set[str]:
    """The secrets whose value is used anywhere under `node`."""
    if isinstance(node, dict):
        return set().union(*(names(k) | names(v) for k, v in node.items()))
    if isinstance(node, list):
        return set().union(*map(names, node))
    if not isinstance(node, str):
        return set()
    text = IS_SET.sub("", node)
    found = {name.upper() for name in SECRET.findall(text)}
    return found | ({EVERY} if WHOLE.search(SECRET.sub("", text)) else set())


def action(step: dict) -> str:
    return step.get("uses", "").split("@")[0].lower()


def inputs(step: dict) -> dict:
    return {key.lower(): value for key, value in (step.get("with") or {}).items()}


def rights(step: dict) -> dict:
    return {k.removeprefix("permission-"): v for k, v in inputs(step).items() if k.startswith("permission-")}


def jobs(files: dict):
    for file, workflow in files.items():
        for job, body in workflow["jobs"].items():
            yield file, f"{file} {job}", body


def holders(files: dict) -> dict:
    held: dict[str, dict[str, set[str]]] = {}
    for _, where, body in jobs(files):
        for number, step in enumerate(body.get("steps", []), 1):
            if found := names(step):
                place = step.get("name", f"step {number}")
                place = f"{place} (step {number})" if place in held.get(where, {}) else place
                held.setdefault(where, {})[place] = found
    return held


def tokens(files: dict) -> list:
    return [
        (where, inputs(step).get("repositories"), rights(step))
        for _, where, body in jobs(files)
        for step in body.get("steps", [])
        if action(step) == MINT
    ]


def faults(files: dict) -> list[str]:
    """What breaks the rules, one line each."""
    found = []
    for file, workflow in files.items():
        if names({k: v for k, v in workflow.items() if k != "jobs"}):
            found.append(f"{file}: a secret at the top reaches every job")
        if workflow.get("permissions") != {"contents": "read"}:
            found.append(f"{file}: the workflow's own token may do more than read this repository")
    with_secret = {file for file, _, body in jobs(files) if names(body)}
    for file in sorted(with_secret | {file for file, _, body in jobs(files) if body.get("environment")}):
        on = files[file].get(True)  # YAML reads the key `on` as true
        if {on} - EVENTS if isinstance(on, str) else set(on or ["none"]) - EVENTS:
            found.append(
                f"{file}: a workflow with a secret or an environment starts on another event than {sorted(EVENTS)}"
            )
    for file, where, body in jobs(files):
        if "uses" in body or "secrets" in body:
            found.append(f"{where}: calls another workflow, which this test does not read")
        if "permissions" in body:
            found.append(f"{where}: changes the rights of the workflow's own token")
        if names(body) and not body.get("environment"):
            found.append(f"{where}: a job with a secret names no environment")
        if names({k: v for k, v in body.items() if k not in ("steps", "secrets")}):
            found.append(f"{where}: a secret on the job reaches every step")
        for number, step in enumerate(body.get("steps", []), 1):
            at = f"{where}, step {number}"
            mint = action(step) == MINT
            if step.get("uses") and file in with_secret:
                if step["uses"] not in ACTIONS:
                    found.append(f"{at}: {step['uses']} is not on the list of actions beside a secret")
                off = ACTIONS.get(step["uses"])
                if (off and inputs(step).get(off) is not False) or "cache" in inputs(step):
                    found.append(f"{at}: the action keeps a cache")
            if names(step) and step.get("uses") and not mint:
                found.append(f"{at}: hands a secret to an action")
            outside = {k: v for k, v in step.items() if k != "with"} if mint else step
            others = {k: v for k, v in inputs(step).items() if k != "private-key"} if mint else {}
            if BOT_KEY in names(outside) | names(others):
                found.append(f"{at}: the App's key goes only into private-key of {MINT}")
            if mint and not inputs(step).get("repositories"):
                found.append(f"{at}: the token names no repository, so it gets all of them")
            if mint and not rights(step):
                found.append(f"{at}: the token names no permission, so it gets all the App has")
            if mint and not all(level in ("read", "write") for level in rights(step).values()):
                found.append(f"{at}: a permission is neither read nor write")
    return found


class OurWorkflows(unittest.TestCase):
    maxDiff = None

    def test_they_keep_the_rules(self) -> None:
        self.assertEqual(faults(FILES), [])

    def test_each_secret_stands_only_in_the_steps_on_the_list(self) -> None:
        self.assertEqual(holders(FILES), HOLDERS)

    def test_the_scripts_beside_a_secret_are_the_ones_on_the_list(self) -> None:
        run = "\n".join(s.get("run", "") for _, _, body in jobs(FILES) if names(body) for s in body["steps"])
        self.assertEqual(set(re.findall(r"scripts/[\w./-]+", run)), set(SCRIPTS))
        self.assertEqual({f: hashlib.sha256((ROOT / f).read_bytes()).hexdigest() for f in SCRIPTS}, SCRIPTS)

    def test_no_file_here_stands_in_for_a_module_of_python(self) -> None:
        """`python3 scripts/x.py` looks for each import in scripts/ first, and `python3 -` in the current folder."""
        for folder in (ROOT, ROOT / "scripts"):
            self.assertEqual({p.name.split(".")[0] for p in folder.iterdir()} & sys.stdlib_module_names, set(), folder)

    def test_no_file_here_sets_up_cargo_or_npm(self) -> None:
        """Both read such a file from the folder they run in, cargo and rustup also from the folders above it."""
        found = [
            p
            for name in (".cargo", ".npmrc", "rust-toolchain*")
            for p in (*ROOT.glob(name), *ROOT.glob(f"rust/{name}"))
        ]
        self.assertEqual(found, [])

    def test_each_job_with_a_secret_runs_in_its_environment(self) -> None:
        named = {where: body["environment"] for _, where, body in jobs(FILES) if "environment" in body}
        self.assertEqual(named, ENVIRONMENTS)
        self.assertEqual(set(named), set(HOLDERS))

    def test_each_token_has_exactly_its_repository_and_rights(self) -> None:
        self.assertEqual(tokens(FILES), [(where, *token) for where, token in TOKENS.items()])


class GoldenDispatch(unittest.TestCase):
    job = FILES["golden-dispatch.yml"]["jobs"]["notify-hub"]

    def test_it_runs_on_main_and_by_hand_only(self) -> None:
        on = FILES["golden-dispatch.yml"][True]  # YAML reads the key `on` as true
        self.assertEqual(on, {"push": {"branches": ["main"]}, "workflow_dispatch": {}})

    def test_nothing_else_stands_around_the_token(self) -> None:
        """Every setting of the workflow, the job and its five steps: another one is a decision, made here too."""
        workflow = FILES["golden-dispatch.yml"]
        self.assertEqual(set(workflow), {"name", True, "permissions", "jobs"})  # no concurrency, env or defaults
        self.assertEqual(set(workflow["jobs"]), {"notify-hub"})
        self.assertEqual(
            {k: v for k, v in self.job.items() if k != "steps"},
            {"runs-on": "blacksmith-4vcpu-ubuntu-2404", "timeout-minutes": 5, "environment": "bot"},
        )
        checkout, gate, changed, mint, ask = self.job["steps"]
        self.assertEqual((set(checkout), action(checkout)), ({"uses"}, "actions/checkout"))
        self.assertEqual(set(gate), {"name", "env", "run"})
        self.assertEqual(set(changed), {"name", "id", "env", "run"})
        self.assertEqual((changed["id"], changed["env"]), ("changed", {"BEFORE": "${{ github.event.before }}"}))
        self.assertEqual((set(mint), mint["id"]), ({"name", "id", "if", "uses", "with"}, "token"))
        self.assertEqual(
            mint["with"],
            {
                "app-id": "${{ secrets.SEAM_BOT_APP_ID }}",
                "private-key": f"${{{{ secrets.{BOT_KEY} }}}}",
                "repositories": f"${{{{ secrets.{HUB} }}}}",
                "permission-contents": "write",
            },
        )
        for step in (gate, changed, ask):  # what a step writes there changes the commands of the steps after it
            self.assertNotRegex(step["run"], r"(?i)GITHUB_(PATH|ENV)\b")

    def test_it_fails_when_a_secret_is_missing(self) -> None:
        """Nobody would tell the hub, and a skipped step in a green run would hide that."""
        gate = self.job["steps"][1]
        needed = {"APP_ID_IS_SET": "SEAM_BOT_APP_ID", "KEY_IS_SET": BOT_KEY, "HUB_IS_SET": HUB}
        self.assertEqual(gate["env"], {k: f"${{{{ secrets.{v} != '' }}}}" for k, v in needed.items()})
        for missing in (None, *needed):
            with self.subTest(missing=missing):
                env = {k: str(k != missing).lower() for k in needed} | {"PATH": os.environ["PATH"]}
                run = subprocess.run(["bash", "-e", "-c", gate["run"]], env=env, capture_output=True, text=True)
                self.assertEqual((run.returncode, "::error" in run.stdout), (1, True) if missing else (0, False))
                self.assertEqual(needed[missing] in run.stdout if missing else run.stdout, True if missing else "")

    def test_only_the_dispatch_runs_once_the_token_exists(self) -> None:
        mint, ask = self.job["steps"][-2:]
        self.assertEqual(action(mint), MINT)
        self.assertEqual(ask["run"], AFTER_THE_TOKEN.lstrip("\n"))
        self.assertEqual(set(ask), {"name", "if", "env", "run"})
        env = {
            "GH_TOKEN": "${{ steps.token.outputs.token }}",
            "OWNER": "${{ github.repository_owner }}",
            "PATHS": "${{ steps.changed.outputs.reason }}",
            "HUB_REPO": f"${{{{ secrets.{HUB} }}}}",
        }
        self.assertEqual(ask["env"], env)
        self.assertEqual((mint["if"], ask["if"]), ("steps.changed.outputs.dispatch == 'true'",) * 2)


class TheRules(unittest.TestCase):
    def found(self, step: dict | None = None, job: dict | None = None, top: dict | None = None) -> list[str]:
        body = {"environment": "one", "steps": [step] if step else []} | (job or {})
        new = {True: "push", "permissions": {"contents": "read"}, "jobs": {"j": body}}
        return faults({"new.yml": new | (top or {})})

    def check(self, words: str, found: list[str]) -> None:
        with self.subTest(words):
            self.assertEqual([words in line for line in found], [True], found)

    def test_a_token_that_forgets_one_is_found(self) -> None:
        good = {
            "uses": next(a for a in ACTIONS if a.startswith(MINT)),
            "with": {
                "app-id": "${{ secrets.SEAM_BOT_APP_ID }}",
                "private-key": "${{ secrets.SEAM_BOT_PRIVATE_KEY }}",
                "repositories": "one",
                "permission-contents": "read",
            },
        }
        self.assertEqual(self.found(good), [])
        for words, change in {
            "names no permission": lambda s: s["with"].pop("permission-contents"),
            "names no repository": lambda s: s["with"].pop("repositories"),
            "neither read nor write": lambda s: s["with"].update({"Permission-Contents": "admin"}),
            "permission is neither": lambda s: s["with"].update({"permission-contents": ""}),
            "not on the list": lambda s: s.update(uses=f"{MINT}@v3"),
            "only into private-key": lambda s: s.update(env={"K": "${{ secrets.seam_bot_private_key }}"}),
            "goes only into": lambda s: s["with"].update({"app-id": "${{ secrets.SEAM_BOT_PRIVATE_KEY }}"}),
        }.items():
            step = copy.deepcopy(good)
            change(step)
            self.check(words, self.found(step))

    def test_a_secret_outside_its_step_is_found(self) -> None:
        key = {"K": "${{ secrets.ONE }}"}
        self.check("at the top", self.found(top={"env": key}))
        self.check("on the job", self.found(job={"env": key}))
        self.check("calls another workflow", self.found(job={"uses": "a/b/.github/workflows/c.yml@v1"}))
        self.check("to an action", self.found({"uses": next(iter(ACTIONS)), "with": key}))
        self.check("the App's key", self.found({"run": "x", "env": {"K": "${{ secrets.SEAM_BOT_PRIVATE_KEY }}"}}))

    def test_a_secret_without_an_environment_or_on_another_event_is_found(self) -> None:
        step = {"run": "x", "env": {"K": "${{ secrets.ONE }}"}}
        for on in ("push", ["push"], {"push": None, "workflow_dispatch": {}}):
            self.assertEqual(self.found(step, top={True: on}), [])
        for on in ("pull_request", ["push", "merge_group"], {"pull_request_target": None}, None):
            self.check("starts on another event", self.found(step, top={True: on}))
        self.check("starts on another event", self.found(top={True: "merge_group"}))  # an environment, no secret
        self.check("names no environment", self.found(step, job={"environment": None}))

    def test_a_token_of_the_workflow_that_writes_is_found(self) -> None:
        self.check("may do more", self.found(top={"permissions": {"contents": "read", "packages": "write"}}))
        self.check("may do more", self.found(top={"permissions": None}))
        self.check("changes the rights", self.found(job={"permissions": {"id-token": "write"}}))

    def test_an_action_beside_a_secret_is_on_the_list_and_without_a_cache(self) -> None:
        for use in ACTIONS:
            self.assertRegex(use, r"^[\w-]+/[\w-]+@[0-9a-f]{40}$")
        uv, node = (next(a for a in ACTIONS if a.startswith(name)) for name in ("astral-sh/", "actions/setup-node"))
        for words, step in {
            "not on the list": {"uses": "someone/checkout@11d5960a326750d5838078e36cf38b85af677262"},
            "@v4 is not on the list": {"uses": "actions/checkout@v4"},
            "aaaa is not on the list": {"uses": f"actions/checkout@{'a' * 40}"},
            "keeps a cache": {"uses": uv},
            "a cache": {"uses": node, "with": {"package-manager-cache": False, "cache": "npm"}},
        }.items():
            beside = {"environment": "one", "steps": [{"run": "x", "env": {"K": "${{ secrets.ONE }}"}}]}
            new = {True: "push", "permissions": {"contents": "read"}, "jobs": {"j": {"steps": [step]}, "k": beside}}
            self.check(words, faults({"new.yml": new}))
            self.assertEqual(self.found(step), [])  # no secret in that workflow

    def test_every_way_to_use_a_secret_is_seen(self) -> None:
        for run, want in {
            "echo ${{ SECRETS.new_key }}": {"NEW_KEY"},
            "echo ${{ secrets.ONE != '' && secrets.ONE }}": {"ONE"},
            "echo '${{ toJSON(secrets) }}'": {EVERY},
            "echo ${{ secrets['ONE'] }}": {EVERY},
            "echo ${{ secrets[matrix.k] }}": {EVERY},
            "echo ${{ secrets.ONE != '' }}": set(),
        }.items():
            with self.subTest(run):
                self.assertEqual(names({"run": run}), want)

    def test_two_steps_with_one_name_are_both_seen(self) -> None:
        steps = [{"name": "x", "run": "${{ secrets.ONE }}"}, {"name": "x", "run": "${{ secrets.TWO }}"}]
        self.assertEqual(
            holders({"n.yml": {"jobs": {"j": {"steps": steps}}}}), {"n.yml j": {"x": {"ONE"}, "x (step 2)": {"TWO"}}}
        )


if __name__ == "__main__":
    unittest.main()

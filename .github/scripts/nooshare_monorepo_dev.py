from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA = "nooshare.monorepo-dev.request.v1"
REPOSITORY = "Tinnery/nooshare"
PROFILES = {"unit", "quant-db-integration", "full"}
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
FIXTURE_RE = re.compile(r"(^|/)(fixtures?|testdata|golden|samples?)(/|$)", re.I)


class RequestError(ValueError):
    pass


def parse_request(body: str) -> dict:
    try:
        data = json.loads(body)
    except json.JSONDecodeError as exc:
        raise RequestError("issue body must be valid JSON") from exc
    if not isinstance(data, dict) or set(data) != {"schema_version", "profile", "commit_sha"}:
        raise RequestError("request must contain exactly schema_version, profile, commit_sha")
    if data["schema_version"] != SCHEMA:
        raise RequestError("unsupported schema version")
    if not isinstance(data["profile"], str) or data["profile"] not in PROFILES:
        raise RequestError("unsupported test profile")
    if not isinstance(data["commit_sha"], str) or not SHA_RE.fullmatch(data["commit_sha"]):
        raise RequestError("commit_sha must be a complete lowercase 40-character SHA")
    return data


def load_request() -> dict:
    event_path = Path(os.environ.get("GITHUB_EVENT_PATH", ""))
    if not event_path.is_file():
        raise RequestError("GitHub issue event payload is unavailable")
    try:
        event = json.loads(event_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RequestError("GitHub issue event payload is invalid JSON") from exc
    issue = event.get("issue") or {}
    repo = event.get("repository") or {}
    if event.get("action") != "opened":
        raise RequestError("only newly opened issues are accepted")
    if repo.get("full_name") != "Tinnery/101-marriage-proposals":
        raise RequestError("unexpected request repository")
    if (issue.get("user") or {}).get("login") != "Tinnery":
        raise RequestError("only the repository owner may request a run")
    if not str(issue.get("title", "")).startswith("[nooshare-monorepo]"):
        raise RequestError("issue title must start with [nooshare-monorepo]")
    return parse_request(issue.get("body") or "")


def _git(path: Path, args: list[str], env: dict | None = None) -> str:
    result = subprocess.run(
        ["git", "-C", str(path), *args],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        timeout=600,
        check=False,
    )
    if result.returncode:
        # Never echo Git diagnostics: they may contain remote or credential data.
        raise RuntimeError("pinned monorepo Git operation failed")
    return result.stdout.strip()


def _write_output(name: str, value: str) -> None:
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(f"{name}={value}\n")


def checkout(request: dict) -> int:
    token = os.environ.get("MATRIX_REPO_READ_TOKEN", "")
    if not token:
        raise RequestError("MATRIX_REPO_READ_TOKEN is unavailable")
    root = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir())) / "nooshare-monorepo"
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(root)], check=True, timeout=60)
    _git(root, ["remote", "add", "origin", "https://github.com/Tinnery/nooshare.git"])

    # Credentials exist only in this process environment and are never persisted.
    auth = base64.b64encode(("x-access-token:" + token).encode()).decode("ascii")
    env = os.environ.copy()
    env["GIT_CONFIG_COUNT"] = "1"
    env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraheader"
    env["GIT_CONFIG_VALUE_0"] = "AUTHORIZATION: basic " + auth
    env["GIT_TERMINAL_PROMPT"] = "0"
    _git(root, ["fetch", "--no-tags", "--depth=1", "origin", request["commit_sha"]], env)
    _git(root, ["checkout", "--quiet", "--detach", "FETCH_HEAD"])

    actual = _git(root, ["rev-parse", "HEAD"])
    if actual != request["commit_sha"]:
        raise RuntimeError("checked out commit did not match the requested SHA")
    tree_sha = _git(root, ["rev-parse", "HEAD^{tree}"])
    if (root / ".gitmodules").exists():
        raise RequestError("monorepo contains submodules; acquisition is not enabled")
    index = _git(root, ["ls-files", "--stage"]).splitlines()
    if any(line.startswith("160000 ") for line in index):
        raise RequestError("monorepo contains a submodule entry")
    lfs = subprocess.run(
        ["git", "-C", str(root), "grep", "-l", "version https://git-lfs.github.com/spec/v1", "HEAD"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=120,
    )
    if lfs.returncode == 0:
        raise RequestError("monorepo contains Git LFS pointers")
    if lfs.returncode not in (0, 1):
        raise RuntimeError("could not check Git LFS pointers")

    tracked = _git(root, ["ls-files"]).splitlines()
    fixtures = [path for path in tracked if FIXTURE_RE.search(path)]
    manifest = {
        "schema_version": "nooshare.monorepo-dev.source-manifest.v1",
        "repository": REPOSITORY,
        "profile": request["profile"],
        "commit": actual,
        "tree": tree_sha,
        "tracked_file_count": len(tracked),
        "fixture_path_count": len(fixtures),
        "submodules": False,
        "lfs_pointers": False,
        "source_export_used": False,
        "private_source_artifact_uploaded": False,
    }
    manifest_path = root.parent / "nooshare-monorepo-source-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    encoded = base64.b64encode(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    _write_output("source_manifest_b64", encoded)
    print(
        f"Checked out {REPOSITORY}@{actual} "
        f"(tree={tree_sha}, tracked_files={len(tracked)}, fixture_paths={len(fixtures)})"
    )
    print("Credentials were not persisted; no private source artifact was uploaded.")
    return 0


def main() -> int:
    try:
        request = load_request()
        command = sys.argv[1] if len(sys.argv) > 1 else ""
        if command == "validate":
            _write_output("profile", request["profile"])
            _write_output("commit_sha", request["commit_sha"])
            print(
                "Accepted fixed-SHA NooShare monorepo request; "
                f"profile={request['profile']} commit={request['commit_sha']}"
            )
            return 0
        if command == "checkout":
            return checkout(request)
        raise RequestError("usage: nooshare_monorepo_dev.py validate|checkout")
    except RequestError as exc:
        print("NOOSHARE_MONOREPO_REQUEST_ERROR: " + str(exc), file=sys.stderr)
        return 2
    except Exception as exc:
        print("NOOSHARE_MONOREPO_ERROR: " + type(exc).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

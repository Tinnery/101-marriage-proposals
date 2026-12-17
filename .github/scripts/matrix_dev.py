from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

SCHEMA = "nooshare.matrix-dev.request.v1"
REPOS = (
    "nooshare-acquisition",
    "nooshare-ingestion",
    "nooshare-warehouse",
    "nooshare-topology",
    "nooshare-indicators",
    "nooshare-strategy",
    "nooshare-backtest",
)
PROFILES = {"unit", "quant-db-integration", "full"}
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


class RequestError(ValueError):
    pass


def read_junit_summary(path: Path) -> dict[str, object]:
    """Read test counts and failing case identities without exposing tracebacks.

    Failure messages and captured output may contain SQL values, connection
    details, or fixture data. The Gateway summary therefore reports case
    identities only; full diagnostics remain in the authenticated Actions log.
    """
    root = ET.parse(path).getroot()
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    cases = [case for suite in suites for case in suite.findall("testcase")]

    skipped = sum(case.find("skipped") is not None for case in cases)
    failures = sum(case.find("failure") is not None for case in cases)
    errors = sum(case.find("error") is not None for case in cases)
    failed_tests = []
    for case in cases:
        if case.find("failure") is None and case.find("error") is None:
            continue
        classname = case.get("classname", "")
        name = case.get("name", "<unnamed>")
        failed_tests.append(f"{classname}::{name}" if classname else name)

    return {
        "tests": len(cases),
        "passed": len(cases) - skipped - failures - errors,
        "skipped": skipped,
        "failures": failures,
        "errors": errors,
        "failed_tests": failed_tests,
    }


def parse_request(body: str) -> dict:
    try:
        data = json.loads(body)
    except json.JSONDecodeError as exc:
        raise RequestError("issue body must be valid JSON") from exc
    if not isinstance(data, dict) or set(data) != {"schema_version", "profile", "source_lock"}:
        raise RequestError("request must contain exactly schema_version, profile, source_lock")
    if data["schema_version"] != SCHEMA or not isinstance(data["profile"], str) or data["profile"] not in PROFILES:
        raise RequestError("unsupported schema version or test profile")
    lock = data["source_lock"]
    if not isinstance(lock, dict) or set(lock) != set(REPOS):
        raise RequestError("source_lock must pin exactly the seven core repositories")
    for name in REPOS:
        if not isinstance(lock[name], str) or not SHA_RE.fullmatch(lock[name]):
            raise RequestError("every repository must have a complete lowercase 40-character SHA")
    return data


def load_request() -> dict:
    event_path = Path(os.environ.get("GITHUB_EVENT_PATH", ""))
    if not event_path.is_file():
        raise RequestError("GitHub issue event payload is unavailable")
    event = json.loads(event_path.read_text(encoding="utf-8"))
    issue = event.get("issue") or {}
    repo = event.get("repository") or {}
    if event.get("action") != "opened":
        raise RequestError("only newly opened issues are accepted")
    if repo.get("full_name") != "Tinnery/101-marriage-proposals":
        raise RequestError("unexpected request repository")
    if (issue.get("user") or {}).get("login") != "Tinnery":
        raise RequestError("only the repository owner may request a run")
    if not str(issue.get("title", "")).startswith("[matrix-dev]"):
        raise RequestError("issue title must start with [matrix-dev]")
    return parse_request(issue.get("body") or "")


def git(repo_dir: Path, args: list[str], env: dict | None = None) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        timeout=600,
        check=False,
    )
    if result.returncode:
        raise RuntimeError("pinned Git operation failed; diagnostic suppressed")
    return result.stdout.strip()


def write_source_manifest(root: Path, manifest: dict, output_path: str | None = None) -> None:
    """Persist the manifest and optionally publish it as a step output.

    The GitHub step output survives later test steps that may clean temporary
    directories, so the final job summary does not depend on runner-temp files.
    """
    payload = json.dumps(manifest, indent=2) + "\n"
    (root / "source-manifest.json").write_text(payload, encoding="utf-8")
    if output_path:
        encoded = base64.b64encode(
            json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        with open(output_path, "a", encoding="utf-8") as handle:
            handle.write("source_manifest_b64=" + encoded + "\n")


def checkout(request: dict) -> int:
    token = os.environ.get("MATRIX_REPO_READ_TOKEN", "")
    if not token:
        raise RequestError("MATRIX_REPO_READ_TOKEN is unavailable")
    root = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir())) / "matrix-dev"
    if root.exists():
        shutil.rmtree(root)
    source = root / "repos"
    source.mkdir(parents=True)
    auth = base64.b64encode(("x-access-token:" + token).encode()).decode()
    env = os.environ.copy()
    env["GIT_CONFIG_COUNT"] = "1"
    env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraheader"
    env["GIT_CONFIG_VALUE_0"] = "AUTHORIZATION: basic " + auth
    env["GIT_TERMINAL_PROMPT"] = "0"
    manifest_repos = []

    for name in REPOS:
        path = source / name
        path.mkdir()
        subprocess.run(["git", "init", "-q", str(path)], check=True, timeout=60)
        git(path, ["remote", "add", "origin", "https://github.com/Tinnery/" + name + ".git"])
        git(path, ["fetch", "--no-tags", "--depth=1", "origin", request["source_lock"][name]], env)
        git(path, ["checkout", "--quiet", "--detach", "FETCH_HEAD"])
        actual = git(path, ["rev-parse", "HEAD"])
        if actual != request["source_lock"][name]:
            raise RuntimeError("checked out commit did not match requested SHA")
        if (path / ".gitmodules").exists():
            raise RequestError(name + " contains submodules; acquisition is not enabled")
        entries = git(path, ["ls-files", "--stage"]).splitlines()
        if any(line.startswith("160000 ") for line in entries):
            raise RequestError(name + " contains a submodule entry")
        lfs = subprocess.run(
            ["git", "-C", str(path), "grep", "-l", "version https://git-lfs.github.com/spec/v1", "HEAD"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=120,
        )
        if lfs.returncode == 0:
            raise RequestError(name + " contains Git LFS pointers")
        if lfs.returncode not in (0, 1):
            raise RuntimeError("could not check Git LFS pointers")
        tracked = git(path, ["ls-files"]).splitlines()
        fixtures = [p for p in tracked if re.search(r"(^|/)(fixtures?|testdata|golden|samples?)(/|$)", p, re.I)]
        manifest_repos.append({
            "repository": "Tinnery/" + name,
            "commit": actual,
            "tracked_file_count": len(tracked),
            "fixture_path_count": len(fixtures),
            "submodules": False,
            "lfs_pointers": False,
        })

    lock = json.dumps(request["source_lock"], sort_keys=True, separators=(",", ":")).encode()
    manifest = {
        "schema_version": "nooshare.matrix-dev.source-manifest.v1",
        "profile": request["profile"],
        "source_lock_sha256": hashlib.sha256(lock).hexdigest(),
        "repositories": manifest_repos,
        "source_export_used": False,
        "private_source_artifact_uploaded": False,
    }
    write_source_manifest(root, manifest, os.environ.get("GITHUB_OUTPUT"))
    print("Pinned Matrix source revisions:")
    for item in manifest_repos:
        print(
            "- " + item["repository"] + " @ " + item["commit"]
            + " (tracked_files=" + str(item["tracked_file_count"])
            + ", fixture_paths=" + str(item["fixture_path_count"]) + ")"
        )
    print("Credentials were not persisted; no private source artifact was uploaded.")
    return 0


def main() -> int:
    try:
        request = load_request()
        cmd = sys.argv[1] if len(sys.argv) > 1 else ""
        if cmd == "validate":
            output = os.environ.get("GITHUB_OUTPUT")
            if output:
                with open(output, "a", encoding="utf-8") as handle:
                    handle.write("profile=" + request["profile"] + "\n")
            lock = json.dumps(request["source_lock"], sort_keys=True, separators=(",", ":")).encode()
            print("Accepted Matrix Dev request; source_lock_sha256=" + hashlib.sha256(lock).hexdigest())
            return 0
        if cmd == "checkout":
            return checkout(request)
        raise RequestError("usage: matrix_dev.py validate|checkout")
    except RequestError as exc:
        print("MATRIX_DEV_REQUEST_ERROR: " + str(exc), file=sys.stderr)
        return 2
    except Exception as exc:
        print("MATRIX_DEV_ERROR: " + type(exc).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

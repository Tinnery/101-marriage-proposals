from __future__ import annotations

import base64
import json

import pytest

from matrix_dev import (
    PROFILES,
    REPOS,
    RequestError,
    SCHEMA,
    load_request,
    parse_request,
    write_source_manifest,
)


def _request():
    return {
        "schema_version": SCHEMA,
        "profile": "unit",
        "source_lock": {name: "a" * 40 for name in REPOS},
    }


def test_accepts_exact_seven_repo_commit_lock():
    parsed = parse_request(json.dumps(_request()))
    assert tuple(parsed["source_lock"]) == REPOS
    assert len(parsed["source_lock"]) == 7


def test_rejects_missing_repository_pin():
    request = _request()
    request["source_lock"].pop("nooshare-backtest")
    with pytest.raises(RequestError, match="exactly the seven"):
        parse_request(json.dumps(request))


@pytest.mark.parametrize("bad_sha", ["main", "a" * 39, "A" * 40, "g" * 40, ""])
def test_rejects_non_commit_refs(bad_sha):
    request = _request()
    request["source_lock"]["nooshare-backtest"] = bad_sha
    with pytest.raises(RequestError, match="complete lowercase"):
        parse_request(json.dumps(request))


@pytest.mark.parametrize("profile", sorted(PROFILES))
def test_accepts_supported_profiles(profile):
    request = _request()
    request["profile"] = profile
    assert parse_request(json.dumps(request))["profile"] == profile


def test_rejects_unsupported_profile():
    request = _request()
    request["profile"] = "run-arbitrary-shell"
    with pytest.raises(RequestError, match="unsupported"):
        parse_request(json.dumps(request))


def test_rejects_unexpected_request_fields():
    request = _request()
    request["command"] = "echo unsafe"
    with pytest.raises(RequestError, match="exactly"):
        parse_request(json.dumps(request))


@pytest.mark.parametrize("body", ["", "not-json", "[]", "null"])
def test_rejects_invalid_request_envelopes(body):
    with pytest.raises(RequestError):
        parse_request(body)

def test_rejects_non_string_profile():
    request = _request()
    request["profile"] = ["unit"]
    with pytest.raises(RequestError, match="unsupported"):
        parse_request(json.dumps(request))


def _write_event(tmp_path, monkeypatch, *, author="Tinnery", title="[matrix-dev] test", action="opened", repo="Tinnery/101-marriage-proposals"):
    event = {
        "action": action,
        "repository": {"full_name": repo},
        "issue": {
            "title": title,
            "user": {"login": author},
            "body": json.dumps(_request()),
        },
    }
    event_path = tmp_path / "event.json"
    event_path.write_text(json.dumps(event), encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event_path))


def test_load_request_accepts_owner_opened_issue(tmp_path, monkeypatch):
    _write_event(tmp_path, monkeypatch)
    assert load_request()["profile"] == "unit"


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"author": "contributor"}, "only the repository owner"),
        ({"title": "not a Matrix request"}, "title must start"),
        ({"action": "edited"}, "newly opened"),
        ({"repo": "Tinnery/other-repo"}, "unexpected request repository"),
    ],
)
def test_load_request_rejects_untrusted_issue_context(tmp_path, monkeypatch, kwargs, message):
    _write_event(tmp_path, monkeypatch, **kwargs)
    with pytest.raises(RequestError, match=message):
        load_request()

def test_write_source_manifest_publishes_durable_step_output(tmp_path):
    output = tmp_path / "github-output.txt"
    root = tmp_path / "matrix-dev"
    root.mkdir()
    manifest = {
        "schema_version": "nooshare.matrix-dev.source-manifest.v1",
        "profile": "quant-db-integration",
        "source_lock_sha256": "a" * 64,
        "repositories": [{"repository": "Tinnery/nooshare-warehouse", "commit": "b" * 40}],
        "source_export_used": False,
        "private_source_artifact_uploaded": False,
    }

    write_source_manifest(root, manifest, str(output))

    persisted = json.loads((root / "source-manifest.json").read_text(encoding="utf-8"))
    output_value = output.read_text(encoding="utf-8").strip().split("=", 1)[1]
    assert persisted == manifest
    assert json.loads(base64.b64decode(output_value)) == manifest




def test_read_junit_summary_counts_cases_and_exposes_only_case_identity(tmp_path):
    from matrix_dev import read_junit_summary

    report = tmp_path / "results.xml"
    report.write_text(
        """<?xml version="1.0"?>
        <testsuites>
          <testsuite name="integration" tests="4">
            <testcase classname="tests.integration" name="test_passed" />
            <testcase classname="tests.integration" name="test_skipped">
              <skipped message="fixture unavailable" />
            </testcase>
            <testcase classname="tests.integration" name="test_failed">
              <failure message="must not be surfaced">sensitive fixture output</failure>
            </testcase>
            <testcase classname="tests.integration" name="test_error">
              <error message="must not be surfaced">database diagnostic</error>
            </testcase>
          </testsuite>
        </testsuites>
        """,
        encoding="utf-8",
    )

    summary = read_junit_summary(report)

    assert summary == {
        "tests": 4,
        "passed": 1,
        "skipped": 1,
        "failures": 1,
        "errors": 1,
        "failed_tests": [
            "tests.integration::test_failed",
            "tests.integration::test_error",
        ],
    }
    assert "sensitive fixture output" not in repr(summary)
    assert "database diagnostic" not in repr(summary)

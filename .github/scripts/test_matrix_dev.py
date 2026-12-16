from __future__ import annotations

import json

import pytest

from matrix_dev import PROFILES, REPOS, RequestError, SCHEMA, parse_request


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

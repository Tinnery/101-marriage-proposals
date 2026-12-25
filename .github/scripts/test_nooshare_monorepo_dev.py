from __future__ import annotations

import json

import pytest

from nooshare_monorepo_dev import (
    PROFILES,
    RequestError,
    SCHEMA,
    load_request,
    parse_request,
)


def _request():
    return {
        "schema_version": SCHEMA,
        "profile": "full",
        "commit_sha": "a" * 40,
    }


@pytest.mark.parametrize("profile", sorted(PROFILES))
def test_accepts_supported_profiles(profile):
    request = _request()
    request["profile"] = profile
    assert parse_request(json.dumps(request))["profile"] == profile


def test_rejects_non_sha_refs():
    for value in ("main", "a" * 39, "A" * 40, "g" * 40, ""):
        request = _request()
        request["commit_sha"] = value
        with pytest.raises(RequestError, match="complete lowercase"):
            parse_request(json.dumps(request))


@pytest.mark.parametrize("body", ["", "not-json", "[]", "null"])
def test_rejects_invalid_request_envelopes(body):
    with pytest.raises(RequestError):
        parse_request(body)


def test_rejects_extra_fields_and_arbitrary_commands():
    request = _request()
    request["command"] = "echo unsafe"
    with pytest.raises(RequestError, match="exactly"):
        parse_request(json.dumps(request))


def test_rejects_unknown_profile():
    request = _request()
    request["profile"] = "run-arbitrary-shell"
    with pytest.raises(RequestError, match="unsupported"):
        parse_request(json.dumps(request))


def _write_event(tmp_path, monkeypatch, *, author="Tinnery", title="[nooshare-monorepo] full", action="opened", repo="Tinnery/101-marriage-proposals"):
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
    assert load_request()["commit_sha"] == "a" * 40


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"author": "contributor"}, "only the repository owner"),
        ({"title": "[matrix-dev] not this gateway"}, "title must start"),
        ({"action": "edited"}, "newly opened"),
        ({"repo": "Tinnery/other-repo"}, "unexpected request repository"),
    ],
)
def test_load_request_rejects_untrusted_issue_context(tmp_path, monkeypatch, kwargs, message):
    _write_event(tmp_path, monkeypatch, **kwargs)
    with pytest.raises(RequestError, match=message):
        load_request()

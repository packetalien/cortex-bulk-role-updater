"""Unit tests for cortex-bulk-role-updater helpers (no live API calls)."""

# Copyright 2026 The cortex-bulk-user-editor contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest
import requests

# Import module under test (hyphenated filename not importable as package name).
import importlib.util

_SPEC = importlib.util.spec_from_file_location(
    "cbu",
    Path(__file__).resolve().parent.parent / "cortex-bulk-role-updater.py",
)
assert _SPEC and _SPEC.loader
cbu = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(cbu)


def test_package_version_is_defined() -> None:
    assert hasattr(cbu, "__version__")
    assert isinstance(cbu.__version__, str)
    parts = cbu.__version__.split(".")
    assert len(parts) >= 2


def test_build_base_url_strips_slash() -> None:
    assert cbu.build_base_url("tenant.example.com/") == "https://api-tenant.example.com/public_api/v1"


def test_is_acceptable_csv_path(tmp_path: Path) -> None:
    good = tmp_path / "x.csv"
    good.write_text("a\n", encoding="utf-8")
    ok, _ = cbu._is_acceptable_csv_path(good)
    assert ok

    bad_suffix = tmp_path / "x.txt"
    bad_suffix.write_text("a\n", encoding="utf-8")
    ok, reason = cbu._is_acceptable_csv_path(bad_suffix)
    assert not ok
    assert ".csv" in reason


def test_parse_api_reply_err_code() -> None:
    r = MagicMock(spec=requests.Response)
    r.ok = True
    r.status_code = 200
    r.json = lambda: {"reply": {"err_code": 1, "err_msg": "nope"}}
    ok, msg = cbu.parse_api_reply(r)
    assert not ok
    assert "err_code=1" in msg
    assert "nope" in msg


def test_parse_api_reply_includes_err_extra() -> None:
    r = MagicMock(spec=requests.Response)
    r.ok = False
    r.status_code = 500
    r.json = lambda: {
        "reply": {
            "err_code": 500,
            "err_msg": "An unexpected error occurred by XDR public API",
            "err_extra": "Error in set user role- must provide at least one user email",
        }
    }
    ok, msg = cbu.parse_api_reply(r)
    assert not ok
    assert "must provide at least one user email" in msg


def test_set_user_role_posts_user_emails() -> None:
    sess = MagicMock()
    resp = MagicMock(spec=requests.Response)
    resp.status_code = 200
    resp.reason = "OK"
    resp.text = '{"reply":{"err_code":0}}'
    resp.headers = {}
    resp.json = lambda: {"reply": {"err_code": 0}}
    sess.post.return_value = resp
    url = "https://api-t/public_api/v1/rbac/set_user_role"
    cbu.set_user_role_for_email(
        sess,
        url,
        {},
        "person@example.com",
        "MyRole",
        timeout=5.0,
        dry_run=False,
    )
    body = sess.post.call_args.kwargs["json"]
    assert body["request_data"]["user_emails"] == ["person@example.com"]
    assert body["request_data"]["role_name"] == "MyRole"
    assert "users" not in body["request_data"]


def test_parse_api_reply_success() -> None:
    r = MagicMock(spec=requests.Response)
    r.ok = True
    r.status_code = 200
    r.json = lambda: {"reply": {"err_code": 0}}
    ok, msg = cbu.parse_api_reply(r)
    assert ok
    assert msg == "OK"


def test_enforce_plausible_api_key_id_rejects_long_secret_like_value() -> None:
    with pytest.raises(SystemExit) as exc_info:
        cbu.enforce_plausible_api_key_id("x" * 64, allow_long=False)
    assert exc_info.value.code == 2


def test_enforce_plausible_api_key_id_allows_with_flag() -> None:
    cbu.enforce_plausible_api_key_id("x" * 64, allow_long=True)


def test_explain_http_status_403() -> None:
    assert "403" in cbu.explain_http_status(403)
    assert "Forbidden" in cbu.explain_http_status(403)


def test_set_user_role_dry_run() -> None:
    sess = MagicMock()
    ok, msg, status = cbu.set_user_role_for_email(
        sess,
        "https://api-x/public_api/v1/rbac/set_user_role",
        {},
        "u@example.com",
        "role-a",
        timeout=5.0,
        dry_run=True,
    )
    assert ok
    assert "dry-run" in msg
    assert status is None
    sess.post.assert_not_called()

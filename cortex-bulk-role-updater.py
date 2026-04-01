#!/usr/bin/env python3
# Copyright 2026 The cortex-bulk-user-editor contributors
#
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# -----------------------------------------------------------------------------
# ADDITIONAL DISCLAIMER — AS-IS, NO WARRANTY
# -----------------------------------------------------------------------------
# This software is provided AS-IS, WITHOUT WARRANTY OF ANY KIND, express or
# implied. Authors and contributors are not liable for damages, misconfigured
# roles, or compliance outcomes from use against your Cortex tenant. This tool
# is NOT an official Palo Alto Networks, Inc. product or supported offering.
# Validate behavior in a non-production tenant before bulk changes.
# -----------------------------------------------------------------------------
"""
Cortex AgentiX / XDR / XSIAM — bulk user role updater (CLI).

This module drives the public REST API endpoint ``POST /public_api/v1/rbac/set_user_role``
using one row per user in a CSV file. Each row assigns a *role* to an *email* address.

Trademark notice: Palo Alto Networks, Cortex, AgentiX, XDR, and XSIAM are
trademarks of Palo Alto Networks, Inc. This project is independent community
software and is not affiliated with or endorsed by Palo Alto Networks, Inc.

Design decisions (read before changing behavior)
-------------------------------------------------
1. **FQDN vs full URL** — Palo Alto documents calls as
   ``https://api-{fqdn}/public_api/v1/...`` where *fqdn* is the tenant hostname
   (e.g. ``example.xdr.us.paloaltonetworks.com``), not the literal ``api-`` prefix
   duplicated by the operator. We build the base URL exactly that way.

2. **Two-part API authentication** — Cortex APIs use the key *id* in a header
   (``x-xdr-auth-id``) and the key *secret* in ``Authorization``. Only the id is safe
   to pass on the shell; the secret must never appear in argv (history). The secret is
   loaded from ``~/.secrets`` or typed via ``getpass``.

3. **CSV location** — Default file is ``demo_users.csv`` in the process *current working
   directory* (``Path.cwd()``), matching how operators ``cd`` into a folder before running
   the tool. If it is missing, we prompt once (looping until valid) for another path.

4. **group_name column** — Present in the sample CSV for human workflow; the public
   ``set_user_role`` API does not accept arbitrary group membership in the same call.
   We log the group for traceability only.

5. **POSIX only** — ``getpass`` and path conventions are validated on Linux/macOS;
   Windows is rejected with a clear message until a future port.

References: `Cortex AgentiX APIs — Set a User Role
<https://docs-cortex.paloaltonetworks.com/r/Cortex-AgentiX-APIs/Set-a-User-Role>`_
"""

from __future__ import annotations

import argparse
import csv
import getpass
import json
import logging
import os
import stat
import sys
import time
from pathlib import Path
from typing import Any

import requests
from requests.exceptions import RequestException

__version__ = "1.0.0"

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

# Library loggers stay quiet unless debugging library internals.
logging.getLogger("urllib3").setLevel(logging.WARNING)
logging.getLogger("requests").setLevel(logging.WARNING)

LOGGER = logging.getLogger("cortex_bulk_role")

# Cap logged HTTP response bodies so a single failure cannot flood the terminal/log.
_LOG_BODY_FILE_LIMIT = 256_000


def configure_logging(*, verbose: bool, log_file: Path | None) -> None:
    """
    Attach stderr and optional file handlers.

    File handler (when given) is always DEBUG so failures retain full bodies even if
    the console is less chatty.
    """
    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(logging.DEBUG)

    fmt = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
    stderr_handler.setFormatter(fmt)
    root.addHandler(stderr_handler)

    if log_file is not None:
        log_file = log_file.expanduser().resolve()
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(fmt)
        root.addHandler(file_handler)
        LOGGER.info("File logging enabled: %s", log_file)


def explain_http_status(status_code: int) -> str:
    """
    Map common Cortex / gateway HTTP codes to operator-facing hints.

    This is heuristic documentation, not a guarantee of root cause.
    """
    hints: dict[int, str] = {
        401: (
            "HTTP 401 — Authentication failed. Confirm x-xdr-auth-id is the API *Key ID* "
            "and the Authorization header uses the matching API *secret* from ~/.secrets."
        ),
        403: (
            "HTTP 403 — Forbidden after auth. Common causes: API key lacks permission for "
            "rbac/set_user_role, wrong tenant FQDN, or source IP not allowed for this key."
        ),
        404: (
            "HTTP 404 — Path or tenant not found. Check FQDN and that the URL is "
            "https://api-{fqdn}/public_api/v1/rbac/set_user_role."
        ),
        429: "HTTP 429 — Rate limited. Increase --delay or retry later.",
        500: "HTTP 500 — Server error on the Cortex side; retry later.",
        502: "HTTP 502 — Bad gateway or upstream maintenance.",
        503: "HTTP 503 — Service unavailable; retry later.",
    }
    return hints.get(
        status_code,
        f"HTTP {status_code} — inspect response body and Palo Alto Cortex API documentation.",
    )


def _format_response_headers_for_log(response: requests.Response) -> str:
    """Safe one-line summary of response headers (401 bodies are often empty)."""
    skip = {"set-cookie", "authorization"}
    pairs = [
        (k, v)
        for k, v in response.headers.items()
        if k.lower() not in skip
    ]
    pairs.sort(key=lambda kv: kv[0].lower())
    return "; ".join(f"{k}={v!r}" for k, v in pairs[:50])


def _truncate_for_log(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... [{len(text) - limit} more bytes truncated]"


def log_api_failure(
    *,
    context: str,
    response: requests.Response | None,
    exc: BaseException | None = None,
) -> None:
    """
    Emit a rich ERROR record: what failed, HTTP hint, body preview, optional exception.

    Body length is capped so stderr stays usable; use ``--log-file`` and DEBUG (-v) together
    to capture structured request/response details in the log file without losing the
    short hint on the console.
    """
    parts = [context]
    if response is not None:
        parts.append(f"status={response.status_code} {response.reason!s}")
        parts.append(explain_http_status(response.status_code))
        body = _truncate_for_log(response.text or "", _LOG_BODY_FILE_LIMIT)
        parts.append(f"response_body:\n{body}")
        # Helpful headers (never log Authorization).
        request_id = response.headers.get("x-request-id") or response.headers.get("X-Request-Id")
        if request_id:
            parts.append(f"X-Request-Id: {request_id}")
        hdr_dump = _format_response_headers_for_log(response)
        if hdr_dump:
            parts.append(f"response_headers: {hdr_dump}")
    if exc is not None:
        parts.append(f"exception: {type(exc).__name__}: {exc}")
    LOGGER.error("\n".join(parts))


def mask_headers_for_debug(headers: dict[str, str]) -> dict[str, str]:
    """Return a copy safe to log at DEBUG (Authorization redacted)."""
    out = dict(headers)
    if "Authorization" in out:
        out["Authorization"] = "***REDACTED***"
    return out


def warn_if_script_not_executable() -> None:
    """
    If the user runs ``./cortex-bulk-role-updater.py`` without the executable bit, zsh
    reports ``permission denied`` before Python starts — this check helps when they
    run ``python3 ./cortex-bulk-role-updater.py`` instead.
    """
    try:
        script_path = Path(__file__).resolve()
        mode = script_path.stat().st_mode
        if not (mode & stat.S_IXUSR):
            LOGGER.warning(
                "This file is not owner-executable (mode %s). "
                "`chmod +x %s` fixes `zsh: permission denied` when using `./%s`. "
                "Alternatively run: python3 %s ...",
                oct(mode & 0o777),
                script_path.name,
                script_path.name,
                script_path.name,
            )
    except OSError as exc:
        LOGGER.debug("Could not stat script for executable check: %s", exc)


def enforce_plausible_api_key_id(api_key_id: str, *, allow_long: bool) -> None:
    """
    Refuse to run when argv[2] looks like the API secret (very long string).

    Cortex shows a short *API Key ID* (``x-xdr-auth-id``) separately from the one-time
    secret; operators often paste the secret twice. Exiting here avoids hundreds of 401s.
    """
    stripped = api_key_id.strip()
    if len(stripped) < 64:
        return
    if allow_long or os.environ.get("CORTEX_ALLOW_LONG_API_KEY_ID", "").strip() == "1":
        LOGGER.warning(
            "api_key_id is %d chars (--allow-long-api-key-id or CORTEX_ALLOW_LONG_API_KEY_ID=1).",
            len(stripped),
        )
        return
    LOGGER.error(
        "api_key_id is %d characters — that is almost certainly your API *secret*, not the Key *ID*.\n"
        "  Fix: ./cortex-bulk-role-updater.py <fqdn> <SHORT_KEY_ID_FROM_CONSOLE>\n"
        "  Put the matching secret only in ~/.secrets as: cortex_api_key=...\n"
        "  If your Key ID is genuinely this long: --allow-long-api-key-id",
        len(stripped),
    )
    raise SystemExit(2)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEFAULT_CSV_NAME = "demo_users.csv"
SECRETS_KEY_LINE_PREFIX = "cortex_api_key="
SECRETS_HELP_EPILOG = (
    "Store the API key as `cortex_api_key=YOUR_KEY` in `~/.secrets` "
    "or enter it when prompted."
)


# ---------------------------------------------------------------------------
# Platform guard
# ---------------------------------------------------------------------------


def ensure_posix_platform() -> None:
    """
    Abort on Windows.

    The tool is intentionally limited to Linux and macOS: path handling, ``getpass``
    behavior, and operator docs are POSIX-first. A dedicated Windows release can relax
    this once tested.
    """
    if sys.platform.startswith("win"):
        print(
            "Error: This script supports Linux and macOS only.\n"
            "Windows prompt support is coming in a future version.",
            file=sys.stderr,
        )
        raise SystemExit(2)


# ---------------------------------------------------------------------------
# Secrets and API key (never from argv)
# ---------------------------------------------------------------------------


def load_api_key_secret_from_secrets_file() -> str | None:
    """
    Parse ``~/.secrets`` for a line starting with ``cortex_api_key=``.

    Returns
    -------
    str | None
        The secret string after the first ``=``, stripped, or ``None`` if missing.

    Notes
    -----
    We read line-by-line so users can keep unrelated KEY=value entries in the same file.
    Comments or blank lines are ignored implicitly (no prefix match).
    """
    secrets_path = Path.home() / ".secrets"
    if not secrets_path.is_file():
        return None

    try:
        with secrets_path.open(encoding="utf-8") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if line.startswith("#") or not line:
                    continue
                if line.startswith(SECRETS_KEY_LINE_PREFIX):
                    value = line.split("=", 1)[1].strip()
                    return value or None
    except OSError as exc:
        logging.getLogger("cortex_bulk_role").warning("Could not read ~/.secrets: %s", exc)

    return None


def resolve_api_key_secret() -> str:
    """
    Obtain the API key secret without ever using command-line arguments.

    Order
    -----
    1. ``cortex_api_key=...`` in ``~/.secrets`` — on success print a short confirmation
       (no secret material).
    2. Otherwise prompt with ``getpass.getpass()`` until non-empty.

    Returns
    -------
    str
        The API key secret to send in the ``Authorization`` header.
    """
    from_secrets = load_api_key_secret_from_secrets_file()
    if from_secrets is not None:
        # Deliberately vague: do not echo length or fingerprint of the key.
        LOGGER.info("API key secret loaded from ~/.secrets (cortex_api_key).")
        return from_secrets

    LOGGER.info("No cortex_api_key in ~/.secrets; prompting for API key secret (hidden input).")
    while True:
        typed = getpass.getpass("Cortex API key secret: ").strip()
        if typed:
            return typed
        LOGGER.warning("API key secret cannot be empty; try again.")


# ---------------------------------------------------------------------------
# CSV resolution
# ---------------------------------------------------------------------------


def _is_acceptable_csv_path(candidate: Path) -> tuple[bool, str]:
    """
    Validate that *candidate* is acceptable as a user-supplied CSV path.

    Rules (per specification)
    -------------------------
    - Path must end with the ``.csv`` suffix (case-insensitive).
    - Path must exist and be a regular file (not a directory or symlink to dir).

    Returns
    -------
    tuple[bool, str]
        ``(True, "")`` if valid; otherwise ``(False, human-readable reason)``.
    """
    if candidate.suffix.lower() != ".csv":
        return False, "Path must end with .csv (suffix check)."
    if not candidate.is_file():
        return False, "Not a readable regular file."
    return True, ""


def resolve_csv_path(explicit_csv: Path | None) -> Path:
    """
    Resolve which CSV file to read.

    Parameters
    ----------
    explicit_csv
        If set (e.g. from ``--csv``), validate and return it. Otherwise use
        ``Path.cwd() / demo_users.csv``. If the default is missing, interactively ask
        for a full path until validation passes.

    Returns
    -------
    Path
        Absolute, resolved path to the CSV.

    Raises
    ------
    SystemExit
        On EOF during interactive input (non-interactive environments).
    """
    if explicit_csv is not None:
        resolved = explicit_csv.expanduser().resolve()
        ok, reason = _is_acceptable_csv_path(resolved)
        if not ok:
            LOGGER.error("Invalid --csv path: %s | %s", reason, resolved)
            raise SystemExit(2)
        return resolved

    default_path = Path.cwd() / DEFAULT_CSV_NAME
    if default_path.is_file() and default_path.suffix.lower() == ".csv":
        LOGGER.info("Using CSV: %s", default_path.resolve())
        return default_path.resolve()

    LOGGER.error(
        "%s not found in cwd. Expected: %s | cwd: %s",
        DEFAULT_CSV_NAME,
        default_path.resolve(),
        Path.cwd(),
    )

    while True:
        try:
            entered = input("Enter full path to your .csv file: ").strip()
        except EOFError:
            LOGGER.error("No input available for CSV path (non-interactive?).")
            raise SystemExit(2) from None

        if not entered:
            LOGGER.warning("CSV path input was empty; try again.")
            continue

        candidate = Path(entered).expanduser().resolve()
        ok, reason = _is_acceptable_csv_path(candidate)
        if ok:
            LOGGER.info("Using CSV: %s", candidate)
            return candidate

        LOGGER.error("Rejected CSV path: %s | %s", reason, candidate)


# ---------------------------------------------------------------------------
# HTTP / API
# ---------------------------------------------------------------------------


def build_base_url(fqdn: str) -> str:
    """Return ``https://api-{fqdn}/public_api/v1`` with no trailing slash."""
    fqdn = fqdn.strip().rstrip("/")
    return f"https://api-{fqdn}/public_api/v1"


def cortex_headers(api_key_id: str, api_key_secret: str) -> dict[str, str]:
    """Headers required by the Cortex public API for authenticated POSTs."""
    return {
        "x-xdr-auth-id": api_key_id.strip(),
        "Authorization": api_key_secret,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def parse_api_reply(response: requests.Response) -> tuple[bool, str]:
    """
    Interpret JSON body for Cortex-style ``reply.err_code`` when present.

    Many endpoints return HTTP 200 with ``err_code != 0`` on logical failure.
    """
    try:
        payload: Any = response.json()
    except json.JSONDecodeError:
        return response.ok, response.text[:500]

    if not isinstance(payload, dict):
        return response.ok, str(payload)[:500]

    reply = payload.get("reply")
    if isinstance(reply, dict) and "err_code" in reply:
        err_code = reply.get("err_code")
        err_msg = (reply.get("err_msg") or "").strip()
        err_extra = (reply.get("err_extra") or "").strip()
        if err_code in (0, "0", None):
            return True, "OK"
        parts = [f"API err_code={err_code}"]
        if err_msg:
            parts.append(err_msg)
        if err_extra and err_extra != err_msg:
            parts.append(err_extra)
        return False, " — ".join(parts).strip()

    return response.ok, json.dumps(payload)[:500]


def set_user_role_for_email(
    session: requests.Session,
    url: str,
    headers: dict[str, str],
    email: str,
    role_name: str,
    timeout: float,
    dry_run: bool,
    row_index: int | None = None,
) -> tuple[bool, str, int | None]:
    """
    POST ``rbac/set_user_role`` for a single email.

    Cortex XDR / AgentiX public API expects ``user_emails`` (list of addresses) inside
    ``request_data``, not legacy ``users`` / ``add_users``. Omitting ``user_emails``
    yields HTTP 500 with ``err_extra`` like "must provide at least one user email".
    """
    row_label = f"row {row_index}" if row_index is not None else "row ?"

    payload = {
        "request_data": {
            "role_name": role_name,
            "user_emails": [email],
        }
    }

    LOGGER.debug("%s | request payload: %s", row_label, json.dumps(payload, indent=2))
    LOGGER.debug("%s | request headers: %s", row_label, mask_headers_for_debug(headers))

    if dry_run:
        LOGGER.info(
            "%s | dry-run | would POST %s | email=%s role=%s",
            row_label,
            url,
            email,
            role_name,
        )
        return True, f"dry-run: would POST {url} for {email!r} -> {role_name!r}", None

    LOGGER.info("%s | POST set_user_role | email=%s role=%s", row_label, email, role_name)

    try:
        resp = session.post(url, headers=headers, json=payload, timeout=timeout)
    except RequestException as exc:
        log_api_failure(
            context=f"{row_label} | network error calling {url}",
            response=None,
            exc=exc,
        )
        return False, f"request error: {exc}", None

    LOGGER.info("%s | HTTP %s %s", row_label, resp.status_code, resp.reason)

    try:
        parsed = resp.json()
        LOGGER.debug(
            "%s | response JSON: %s",
            row_label,
            json.dumps(parsed, indent=2)[:_LOG_BODY_FILE_LIMIT],
        )
    except json.JSONDecodeError:
        LOGGER.debug("%s | non-JSON body prefix: %r", row_label, (resp.text or "")[:500])

    ok, detail = parse_api_reply(resp)
    if not ok:
        log_api_failure(
            context=f"{row_label} | API reported failure (HTTP {resp.status_code}, check err_code in body)",
            response=resp,
        )
        return False, f"HTTP {resp.status_code} — {detail}", resp.status_code
    if resp.status_code != 200:
        log_api_failure(
            context=f"{row_label} | unexpected HTTP status (parse_api_reply was OK)",
            response=resp,
        )
        return False, f"HTTP {resp.status_code} — {detail}", resp.status_code

    LOGGER.info("%s | success | %s", row_label, detail)
    return True, detail, resp.status_code


def run_bulk_updates(
    fqdn: str,
    api_key_id: str,
    api_key_secret: str,
    csv_path: Path,
    *,
    delay_sec: float,
    timeout: float,
    dry_run: bool,
    continue_after_auth_error: bool,
) -> tuple[int, int]:
    """
    Iterate CSV rows and call the API for each valid ``email`` / ``role_name``.

    Returns
    -------
    tuple[int, int]
        Counts of (successes, failures).
    """
    base = build_base_url(fqdn)
    endpoint = f"{base}/rbac/set_user_role"
    headers = cortex_headers(api_key_id, api_key_secret)

    successes = 0
    failures = 0

    LOGGER.info("Tenant API base: %s", base)
    LOGGER.info("Endpoint: %s", endpoint)
    LOGGER.info(
        "Run parameters | csv=%s | dry_run=%s | delay_sec=%s | timeout=%s",
        csv_path,
        dry_run,
        delay_sec,
        timeout,
    )
    if dry_run:
        LOGGER.info("Dry run: no HTTP requests will be sent.")

    with requests.Session() as session:
        try:
            with csv_path.open(encoding="utf-8", newline="") as handle:
                reader = csv.DictReader(handle)
                required = {"email", "role_name"}
                if reader.fieldnames is None:
                    LOGGER.error("CSV has no header row.")
                    raise SystemExit(2)
                missing = required - {h.strip() for h in reader.fieldnames if h}
                if missing:
                    LOGGER.error("CSV missing required columns: %s", sorted(missing))
                    raise SystemExit(2)

                LOGGER.info("CSV columns: %s", reader.fieldnames)

                for row_index, row in enumerate(reader, start=2):
                    email = (row.get("email") or "").strip()
                    role_name = (row.get("role_name") or "").strip()
                    group_name = (row.get("group_name") or "").strip() or "—"

                    if not email or not role_name:
                        LOGGER.warning(
                            "Row %s | skip (need non-empty email and role_name) | raw=%r",
                            row_index,
                            row,
                        )
                        continue

                    LOGGER.info(
                        "Row %s | email=%s | role=%s | group=%s (group column not sent via API)",
                        row_index,
                        email,
                        role_name,
                        group_name,
                    )

                    ok, msg, http_status = set_user_role_for_email(
                        session,
                        endpoint,
                        headers,
                        email,
                        role_name,
                        timeout=timeout,
                        dry_run=dry_run,
                        row_index=row_index,
                    )
                    if ok:
                        LOGGER.info("Row %s | RESULT OK | %s", row_index, msg)
                        successes += 1
                    else:
                        LOGGER.error("Row %s | RESULT FAILED | %s", row_index, msg)
                        failures += 1
                        if (
                            http_status == 401
                            and not dry_run
                            and not continue_after_auth_error
                        ):
                            LOGGER.error(
                                "Stopping bulk run after HTTP 401 — credentials are rejected. "
                                "Pass the Cortex console *API Key ID* as the second argument "
                                "(short id next to the key name), and put the matching *secret* "
                                "in ~/.secrets as cortex_api_key=... "
                                "Re-run with --continue-after-auth-error to process remaining "
                                "rows anyway (not recommended until auth is fixed)."
                            )
                            break

                    if not dry_run and delay_sec > 0:
                        time.sleep(delay_sec)

        except OSError as exc:
            LOGGER.error("Error reading CSV: %s", exc)
            raise SystemExit(2) from exc

    return successes, failures


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    """Construct the argument parser with full help and the required epilog text."""
    parser = argparse.ArgumentParser(
        prog="cortex-bulk-role-updater.py",
        description=(
            "Bulk-assign Cortex roles from a CSV (email, role_name, group_name). "
            + SECRETS_HELP_EPILOG
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            f"{SECRETS_HELP_EPILOG}\n\n"
            "DISCLAIMER: This tool is AS-IS with NO WARRANTY. Not a Palo Alto Networks product.\n\n"
            "Examples:\n"
            "  cd /path/with/demo_users.csv\n"
            "  ./cortex-bulk-role-updater.py example.xdr.us.paloaltonetworks.com YOUR_KEY_ID\n\n"
            "  ./cortex-bulk-role-updater.py --csv ./users.csv fqdn KEY_ID\n"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "fqdn",
        help="Tenant FQDN (hostname only), e.g. example.xdr.us.paloaltonetworks.com",
    )
    parser.add_argument(
        "api_key_id",
        help="Cortex API key ID (x-xdr-auth-id); from the Cortex console API keys page.",
    )
    parser.add_argument(
        "--csv",
        dest="csv_path",
        type=Path,
        default=None,
        metavar="PATH",
        help=(
            "Optional path to CSV. If omitted, uses demo_users.csv in the current "
            "working directory, or prompts interactively if that file is missing."
        ),
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.25,
        metavar="SEC",
        help="Seconds to sleep between API calls (default: 0.25). Use 0 to disable.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        metavar="SEC",
        help="Per-request timeout in seconds (default: 30).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Parse CSV and print actions without calling the API.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="DEBUG logging (full JSON payloads, redacted headers).",
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        default=None,
        metavar="PATH",
        help="Also append logs to this file (DEBUG level on file).",
    )
    parser.add_argument(
        "--continue-after-auth-error",
        action="store_true",
        help=(
            "If a row gets HTTP 401, keep going. Default is to stop immediately so a "
            "wrong Key ID does not hammer every CSV row."
        ),
    )
    parser.add_argument(
        "--allow-long-api-key-id",
        action="store_true",
        help="Allow api_key_id longer than 63 characters (unusual; disables the secret-mixup guard).",
    )
    return parser


def main() -> None:
    """Entry point: parse argv, resolve secrets and CSV, run bulk updates, print summary."""
    ensure_posix_platform()

    parser = build_arg_parser()
    args = parser.parse_args()

    configure_logging(verbose=args.verbose, log_file=args.log_file)
    warn_if_script_not_executable()
    enforce_plausible_api_key_id(
        args.api_key_id,
        allow_long=args.allow_long_api_key_id,
    )

    if args.delay < 0 or args.timeout <= 0:
        LOGGER.error("--delay must be >= 0 and --timeout must be > 0.")
        raise SystemExit(2)

    csv_path = resolve_csv_path(args.csv_path)
    api_secret = resolve_api_key_secret()

    try:
        ok_count, fail_count = run_bulk_updates(
            args.fqdn,
            args.api_key_id,
            api_secret,
            csv_path,
            delay_sec=args.delay,
            timeout=args.timeout,
            dry_run=args.dry_run,
            continue_after_auth_error=args.continue_after_auth_error,
        )
    except KeyboardInterrupt:
        LOGGER.warning("Interrupted (Ctrl+C); exiting.")
        raise SystemExit(130) from None

    LOGGER.info("")
    LOGGER.info("=" * 60)
    LOGGER.info("Summary | successful=%s failed=%s | csv=%s", ok_count, fail_count, csv_path)
    LOGGER.info("=" * 60)

    if fail_count:
        raise SystemExit(1)


if __name__ == "__main__":
    main()

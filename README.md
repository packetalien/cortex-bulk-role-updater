# Cortex bulk user role updater

Small Python CLI that reads a CSV (`email`, `role_name`, `group_name`) and calls the Palo Alto Networks Cortex public API `POST /public_api/v1/rbac/set_user_role` to assign roles in bulk.

## Disclaimer (read before use)

- **AS-IS / NO WARRANTY.** This software is provided without warranty of any kind, express or implied. You assume all risk for role changes, outages, or compliance impact in your environment.
- **Not a Palo Alto Networks product.** This repository is independent, community-oriented sample tooling. It is **not** an official offering, supported product, or endorsement by **Palo Alto Networks, Inc.** *Cortex*, *AgentiX*, *XDR*, and *XSIAM* are trademarks of Palo Alto Networks, Inc.; names are used here only to describe API compatibility.
- **No support or SLA.** There is no guarantee of updates, security review, or incident response. Test with `--dry-run` and a non-production tenant first.

## Prerequisites

- Python 3.10+ (uses `str | None` typing)
- Linux or macOS only (Windows is rejected by the script)
- Cortex **API key ID** and **API key secret** from your tenant

## Installation

```bash
cd /path/to/cortex-bulk-user-editor
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
chmod +x cortex-bulk-role-updater.py
```

## API base URL

The script builds the base URL as:

`https://api-{fqdn}/public_api/v1`

Example (not a live tenant): base URL `https://api-example.xdr.us.paloaltonetworks.com/public_api/v1` — FQDN `example.xdr.us.paloaltonetworks.com` with the usual `api-` host prefix and `/public_api/v1` path.

Pass **only** the FQDN as the first argument (e.g. `example.xdr.us.paloaltonetworks.com`), not the full `https://` URL.

## API key (required, never on the command line)

Store the **secret** in `~/.secrets` as a single line:

```text
cortex_api_key=YOUR_SECRET_HERE
```

If that line is missing, the script prompts for the secret with `getpass` (nothing is echoed). The **API key ID** is still required as the second positional argument (`x-xdr-auth-id`).

**Do not** put API secrets in project `.env` files or commit them to git. This repo’s `.gitignore` ignores `.env`.

## CSV

- By default the script looks for `demo_users.csv` in the **current working directory** (`Path.cwd()`). The file in this repo is a **template** with dummy `@example.com` / `.example` addresses and placeholder role/group names—replace them with real tenant data before running against production.
- If the file is missing, it prints an error and asks interactively for a path until you provide a valid `.csv` file.
- Optional: pass an explicit path with `--csv /full/path/to/file.csv`.

## Usage

```bash
cd /path/to/cortex-bulk-user-editor
./cortex-bulk-role-updater.py example.xdr.us.paloaltonetworks.com YOUR_API_KEY_ID
```

### If you see `zsh: permission denied`

That message comes from the **shell**, not from Cortex. The script file must be executable:

```bash
chmod +x cortex-bulk-role-updater.py
```

Or run it without `./`:

```bash
python3 cortex-bulk-role-updater.py YOUR_FQDN YOUR_API_KEY_ID
```

### Logging

- Default: **INFO** on stderr (each row, HTTP status, outcome).
- **`-v` / `--verbose`**: DEBUG (redacted headers, request/response JSON snippets).
- **`--log-file PATH`**: append the same stream to a file (file handler at DEBUG).

Example:

```bash
./cortex-bulk-role-updater.py -v --log-file ./cortex-run.log YOUR_FQDN YOUR_API_KEY_ID
```

On API or HTTP errors, logs include a short **hint** (401 vs 403 vs 404, etc.) plus a **truncated response body** (up to 256KB in the error record) so you can see Cortex `err_code` / `err_msg` when present.

### API key ID vs secret

The **second positional argument** must be the **API Key ID** (short value shown in the Cortex console next to your API key). The long **secret** must **only** live in `~/.secrets` as `cortex_api_key=...`.

If you put the **secret** in the second argument, the server returns **HTTP 401** (empty body is normal): `x-xdr-auth-id` and `Authorization` no longer belong to the same key. The script **exits before any API call** if the second argument looks like a secret (64+ characters), unless you pass `--allow-long-api-key-id` or set `CORTEX_ALLOW_LONG_API_KEY_ID=1`.

After the first **401**, the bulk loop **stops by default** so you do not hit every CSV row. Use `--continue-after-auth-error` only if you really want to keep going.

### Old filename

`cortex_bult_role_changes.py` is a thin wrapper that forwards to `cortex-bulk-role-updater.py` and prints a deprecation note on stderr.

Dry run (no HTTP calls):

```bash
./cortex-bulk-role-updater.py --dry-run YOUR_TENANT_FQDN YOUR_API_KEY_ID
```

Tune rate limiting (seconds between calls, default `0.25`):

```bash
./cortex-bulk-role-updater.py --delay 0.5 YOUR_TENANT_FQDN YOUR_API_KEY_ID
```

## Group column

`group_name` is included in the sample CSV for your own tracking. The public `set_user_role` call used here does not set group membership; the script logs the group per row for visibility only.

## Tests

```bash
pip install pytest
pytest -q
```

## API payload

`rbac/set_user_role` expects `request_data.role_name` and `request_data.user_emails` (array of addresses). Older examples using `users` / `add_users` are not accepted on current XDR/AgentiX tenants and can produce HTTP 500 with *must provide at least one user email*.

## License

This project is licensed under the **Apache License, Version 2.0**, the same permissive license used by many open-source repositories in the [PaloAltoNetworks GitHub organization](https://github.com/PaloAltoNetworks) (for example [`pan-os-ansible`](https://github.com/PaloAltoNetworks/pan-os-ansible/blob/develop/LICENSE)). See the [`LICENSE`](LICENSE) file for the full legal text.

- **Copyright:** see [`NOTICE`](NOTICE) for attribution and trademark clarification.
- **Dependencies:** Python packages in `requirements.txt` remain under their respective licenses (e.g. `requests`).

## Security

- Never commit API secrets. Use `~/.secrets` as documented; keep `.env` out of version control.
- Report sensitive security issues privately to the repository maintainer (or your org’s security contact) rather than in public issues.

## References

- [Set a User Role (Cortex AgentiX APIs)](https://docs-cortex.paloaltonetworks.com/r/Cortex-AgentiX-APIs/Set-a-User-Role)
- [Set a User Role (Cortex XDR Platform APIs)](https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Set-a-User-Role)
- [Palo Alto Networks documentation portal](https://docs.paloaltonetworks.com/)
- [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0)

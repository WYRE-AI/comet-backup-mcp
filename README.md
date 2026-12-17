# comet-backup-mcp

Read-only MCP sidecar for the **Comet Backup Management Console REST API**.

Slug: `comet-backup` · Category: `bcdr` · Design: [WYREAI-1851](https://linear.app/wyre-ai/issue/WYREAI-1851)

## Why a WYRE sidecar (not Comet Integrated MCP)

Comet’s own Integrated MCP (`/mcp/` on the Management Console) only runs on **Self-Hosted Advanced/Enterprise servers ≥ 26.5.5**. It is **not** available on Comet-Hosted consoles. This sidecar talks to the Management Console REST API instead, so both Self-Hosted and Comet-Hosted customers can connect with the same credential shape.

CloudPoint’s hosting mode is unknown; this repo does not contact the customer.

## Credentials

| Field | Header (gateway) | Notes |
| --- | --- | --- |
| `serverUrl` | `X-Comet-Server-URL` | Customer Management Console HTTPS origin |
| `username` | `X-Comet-Username` | Admin username (dedicated API admin recommended) |
| `apiToken` | `X-Comet-Api-Token` | Admin personal API token (`AuthType=Token`) |

Do **not** use Comet Account Portal Bearer tokens (`account.cometbackup.com`).

## SSRF

`serverUrl` is tenant-controlled. Before every outbound call the sidecar:

1. Requires `https:`
2. Resolves DNS and refuses private / link-local / metadata / reserved addresses
3. Pins the dial to the validated IP set (DNS-rebinding resistant)
4. Uses `redirect: "manual"` and refuses any `3xx`

Same pattern as Conduit’s Unitrends validate path (`pinOrRejectBaseUrl` / `rejectIfRedirect`).

## Auth / transport

- `AUTH_MODE=gateway` (container default): credentials only from per-request headers; no env fallback
- `CONDUIT_S2S_SECRET`: required for HTTP; startup fails closed on empty/placeholder secrets
- Endpoints: `POST /mcp`, `GET /health`
- S2S: `X-Gateway-S2S` HMAC (`t=<unix>,v1=<hex>`)

Never log credentials or `CONDUIT_S2S_SECRET`.

## v1 tools (non-mutating)

| Tool | Tier | Upstream |
| --- | --- | --- |
| `comet_backup_server_info` | read | `admin/meta/version` |
| `comet_backup_server_stats` | read | `admin/meta/stats` |
| `comet_backup_list_users` | admin | `admin/list-users` |
| `comet_backup_get_user` | admin | `admin/get-user-profile` |
| `comet_backup_list_live_devices` | read | `admin/dispatcher/list-active` |
| `comet_backup_list_recent_jobs` | read | `admin/get-jobs-recent` |
| `comet_backup_list_user_jobs` | read | `admin/get-jobs-for-user` |
| `comet_backup_list_jobs_for_date_range` | read | `admin/get-jobs-for-date-range` |
| `comet_backup_get_job` | read | `admin/get-job-properties` |
| `comet_backup_get_job_log` | admin | `admin/get-job-log` (truncated) |
| `comet_backup_list_storage_buckets` | read | `admin/storage/list-buckets` |
| `comet_backup_get_storage_bucket` | read | `admin/storage/bucket-properties` |
| `comet_backup_list_policies` | read | `admin/policies/list` |
| `comet_backup_list_organizations` | admin | `admin/organization/list` |

Tool tier classifications for Conduit live in `tool-tiers.json` (TypeSafe **jev-latest**, classified 2026-12-16). Runtime `ToolDef.tier` matches that file: 10 `read`, 0 `write`, 4 `admin` (`list_users`, `get_user`, `get_job_log`, `list_organizations`).

## Local development

```bash
cp .env.example .env
npm ci
npm test
npm run build

# stdio
COMET_SERVER_URL=https://example.offsitenetwork.net \
COMET_USERNAME=admin \
COMET_API_TOKEN=… \
node dist/index.js

# http (insecure local only)
MCP_ALLOW_INSECURE_DEV=1 AUTH_MODE=gateway MCP_TRANSPORT=http node dist/http.js
```

## License

Apache-2.0

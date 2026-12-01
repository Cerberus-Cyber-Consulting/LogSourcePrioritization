# API response fixtures

JSON bodies the client tests parse (no live calls in tests). Tenant, subscription and workspace ids
are fake (`11111111-...`, `22222222-...`).

Until the first live run these are shaped from the Microsoft Learn response examples, not recorded.
After an Update from tenant with "Save raw API responses" on, replace them with the scrubbed raw responses
from `data/<alias>/raw/` (remove tenant ids, user names, workspace names and real queries) and keep
the tests passing.

| File | Call |
|---|---|
| `workspace.json` | ARM `GET .../workspaces/{ws}?api-version=2026-03-01` |
| `workspace-tables.json` | ARM `GET .../tables?api-version=2026-03-01` |
| `hunting-schema-tables.json` | Graph `GET /beta/security/getHuntingSchemaTables(workspaceId=...)` |
| `tables-page1.json`, `tables-page2.json` | ARM `GET .../workspaces/{ws}/tables?api-version=2026-03-01`, two pages via `nextLink`: plans, retention (-1 = inherit), restored and search tables, an unsafe name |
| `usage-result.json` | Log Analytics `POST /v1/workspaces/{id}/query` with the Usage query (`InventoryQueries.Usage`) |
| `probe-result.json` | the same with a probe batch (`InventoryQueries.ProbeBatch`): only tables with rows come back |
| `shared-result.json` | the same with the shared-source query (`InventoryQueries.SharedSources`): rows, GB and newest row per source and unmatched |
| `shared-unmatched-result.json` | the same with the top-unmatched query: the biggest DeviceVendor / DeviceProduct groups |
| `hunting-schema.json` | Graph `GET /beta/security/getHuntingSchemaTables` (no workspaceId): Defender XDR tables, a workspace table, one without a time column |
| `hunting-result.json` | Graph `POST /v1.0/security/runHuntingQuery` with a count batch; one row with camelCase keys |
| `hunting-429.json` | the same, quota used up (the test adds `Retry-After`) |
| `source-counts-result.json` | Log Analytics query with a log source count (`InventoryQueries.SourceCounts`): `S{i}` / `R{i}` per dimension, one row |
| `shared-source-counts-result.json` | the same per source inside a shared table (`InventoryQueries.SharedSourceCounts`), by `LspSource` |
| `hunting-source-counts-result.json` | advanced hunting with a device count batch (`InventoryQueries.HuntingSourceCounts`) |
| `token-success.json` | Entra `POST /{tenant}/oauth2/v2.0/token` (code or refresh grant); `{{id_token}}` is filled by the test with an unsigned JWT, so no token-shaped string is committed |
| `token-invalid-grant.json` | the same, refresh token expired (AADSTS70043): the session ends |
| `token-interaction-required.json` | the same, MFA required (AADSTS50076): the session ends |


## Golden output

| File | What |
|---|---|
| `assessment.golden.json` | The assessment of the demo tenant (`samples/contoso-demo` inventory and applicability with the vendored Log Baseline, `assessedAt` 2026-11-16T07:00:00Z). `AssessmentTests.The_demo_tenant_matches_the_golden_file` fails on any difference. After a deliberate change in the logic, the weights or the baseline, run the tests once with `LOGPRIORITY_UPDATE_GOLDEN=1`, regenerate `samples/contoso-demo/assessment.json` with `logpriority assess --tenant contoso-demo --data samples`, and review both diffs. |

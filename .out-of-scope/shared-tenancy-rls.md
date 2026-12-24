# Shared hosted tenancy and row-level security

DOOM does not plan a hosted mode where unrelated customers share one database, and so does not plan Postgres row-level security as a tenant-isolation layer.

## Why this is out of scope

EJ decided on 2026-12-23: **a stack each.** Every customer gets one set of containers and one database of their own. Individual users do not share a hosted database.

- Isolation between customers is the stack boundary, not a query filter.
- Inside a stack, accounts are separated by the ownership filter (T-18, T-44), and a household or an organisation uses workspaces and roles (#67, D-55). Those do not need row-level security.
- Row-level security would also be a weaker guarantee than it looks: the tenant setting is set by the application, so it catches a *forgotten filter*, not a compromised `web` process.

## Trigger to reopen

Only if a shared hosted mode with unrelated tenants in one database is ever chosen. Then the original proposal in #68 is the starting point: RLS as a second layer under the `WHERE` filter, a role without `BYPASSRLS`, the tenant set per transaction with `SET LOCAL`, a fail-closed missing-setting test in `verify-db-roles`, and a route-by-tenant test matrix through the real proxy. Object storage and per-tenant audit chains would come with that mode.

## Prior requests

- #68: "Postgres row-level security as a second tenant-isolation layer (shared mode)"

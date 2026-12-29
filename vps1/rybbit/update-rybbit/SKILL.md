---
name: update-rybbit
description: Update the Rybbit declarations (rybbit-*.cont.toml) in the parent directory from their pinned version to the latest stable GitHub release. Use when asked to upgrade, refresh, or compare this self-hosted Rybbit deployment.
---

# Update Rybbit

Paths are relative to the parent directory (`vps1/rybbit/`). Run `infra` in the repo; it matches a
unique prefix only, so give full names (`rybbit` alone is ambiguous).

1. Read the current tag from `image = "ghcr.io/rybbit-io/rybbit-{backend,client}:vX.Y.Z@sha256:..."` in `rybbit-backend.cont.toml` and `rybbit-client.cont.toml`; stop if the two tags disagree.
2. Get `tag_name` from `https://api.github.com/repos/rybbit-io/rybbit/releases/latest` and keep the exact `vX.Y.Z` tag rather than `latest`. Read the release notes of every version in between for breaking changes and migrations.
3. Fetch and diff `https://raw.githubusercontent.com/rybbit-io/rybbit/refs/tags/<tag>/docker-compose.yml` for the current and target tags.
4. Map every relevant Compose change into the declarations:

   | Compose | Here |
   |---|---|
   | service `backend`, `client`, `clickhouse`, `postgres`, `redis` | `rybbit-<service>.cont.toml` (its `caddy` is not used: `../caddy/Caddyfile` is) |
   | `image` | `image`; take clickhouse, postgres and redis tags from Compose, not the newest that `infra update` reports |
   | `environment` | `env/<service>.env`, which the backend also reads for the databases; service addresses and constants are in `env` |
   | `command` | `cmd` |
   | `healthcheck` | `health-cmd`, with the shared timings in `health.toml` and differing ones in the declaration |
   | `depends_on` | `after` |
   | `configs` | `clickhouse-config/*.xml`, mounted in `rybbit-clickhouse.cont.toml` |
   | `volumes` | `volume` (`rybbit-<service>:/path`) |

   Keep the intentional differences: `127.0.0.1` ports, `169.254.1.3` as the backend's address for the other services, `{{ ... }}` values, and `check-updates = "digest"`. A new secret goes in `secrets.toml` with `infra secrets set vps1.enc_<name>` (value on stdin) and is used as `{{ vps1.<name> }}`; never read or print existing ones.
5. Write changed image tags without their `@sha256:...` digest, then pin them with `infra update <changed declarations>`, e.g. `infra update rybbit-backend rybbit-client`. `check-updates = "digest"` keeps the tags as written.
6. Check with `infra vps1 plan rybbit-backend rybbit-client rybbit-clickhouse rybbit-postgres rybbit-redis`, which changes nothing.
7. Report the changes, and point out a new postgres major version (its data needs a dump and restore) or a ClickHouse upgrade (hard to undo). Do not `infra vps1 apply` unless asked.

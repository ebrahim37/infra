# ⚠️ Local patch: tracking script overrides

`rybbit-backend.container` bind-mounts patched copies of the browser tracking
script over the files inside the upstream image:

```
public-overrides/script.js       -> /app/public/script.js       (served at /api/script.js)
public-overrides/script-full.js  -> /app/public/script-full.js
```

## Why

Self-hosted Rybbit v2.7.0 through v2.9.3 writes a persistent `rybbit-visitor-id`
(`<data-namespace>-visitor-id`) to every visitor's `localStorage` on first page
load, even on sites that never use feature flags. Under ePrivacy Art. 5(3) and
the German § 25 TDDDG, that needs consent, which undercuts the
"no cookie banner needed" setup.

- Issue: https://github.com/rybbit-io/rybbit/issues/1221
- Follow-up asking for a release: https://github.com/rybbit-io/rybbit/issues/1368
- Fix on master: commit `63e8198cbaadd32fc0102028db14fe003e6c9978`
  (`public-overrides/63e8198.diff` is a copy for reference)

The fix keeps the visitor ID in memory and saves it to `localStorage` only
when the site has feature flags enabled. It also adds a small
`instanceof Element` guard in form-change tracking.

## What the overrides are

They are the **v2.9.3** `server/public/script.js` and `script-full.js` with
`63e8198` applied. The v2.9.3 image's files are byte-identical to the repo
files at the `v2.9.3` tag. The commit applied cleanly and the minified diff
contains only the fix plus variable renames.

| file | sha256 |
|---|---|
| original v2.9.3 `script.js` | `9240dd0b397695817cccf4d7f12a616133aea7a2fe80b05cba7ab2e98ccdfdc0` |
| original v2.9.3 `script-full.js` | `3a9a30d5ad527648ee55ed653015136ef26c35548c05ff7281fa2fb02840d43e` |
| patched `script.js` | `d88bbd66a47cf6516e1dbdc554c735963851275d882e024982efd7443cc68518` |
| patched `script-full.js` | `6f16ffbb6c6b692696c7740995c904923a7adca4e986501f2b2d32c46a385c48` |

## ⚠️ When updating Rybbit

The overrides are tied to v2.9.3. **If you bump the image tag and leave the
mounts in place, the new release's tracking script is silently replaced with
the old v2.9.3 one.** That can break against the newer backend API and drops
any upstream tracker fixes.

On every image bump:

1. **Check whether the target release includes the fix.** In the target
   tag's `server/src/analytics-script/config.ts`, `parseScriptConfig` should
   use `createVisitorId()` and call `getOrCreateVisitorId(namespace)` only
   inside `if (resolvedConfig.featureFlagsEnabled)`.
2. **If it does:** delete the two `Volume=./public-overrides/...` lines from
   `rybbit-backend.container`, delete `public-overrides/`, and delete this file.
3. **If it does not:** regenerate the overrides for the new tag. Fetch that
   tag's `server/public/script.js` and `script-full.js`, check they match the
   files inside the new image (`/app/public/`), apply `63e8198`
   (`git apply --exclude='docs/*' public-overrides/63e8198.diff`), check the
   minified diff, replace the files, and update the hashes above. If the
   commit no longer applies, rebuild the scripts from the patched
   `config.ts` (`server/` → `npm run build:analytics`) instead.

## Side effects

- Visitors who already have `rybbit-visitor-id` keep it until they clear site
  data. The patched script no longer reads or writes it.
- `/api/script.js` is served with `max-age` 1h, so browsers can keep the old
  script for up to an hour after a restart.
- Sites with feature flags enabled still save the ID. That is intended
  upstream, so treat it as needing consent.

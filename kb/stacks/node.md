# Node.js stack playbook — stage-by-stage instructions

Operational instructions for hunting in Node targets (self-hosted web
apps/services, Express/Fastify/Koa/Hapi/NestJS apps, socket.io real-time
servers, npm libraries, CLI tools). The quick checklist lives in
`kb/stack-profiles.md` § JS / Node; this playbook is the deep version:
screening, entry-point map, sink greps, Node semantics, falsification
patterns, sandbox/artifact contracts, and the deltas vs C/C++, PHP, Python
and Java runs. Intake copies BOTH the stack-profiles checklist and this
playbook into `runs/<run>/kb.md`.

## 0. Target shapes and screening

Four shapes, ranked by expected yield for CVSS 3.1 >= 8.0:

1. **Self-hosted network service** (uptime-kuma/obsidian-live-sync class:
   monitoring dashboards, sync servers, git forges, home-automation hubs,
   chat/relay servers) — highest yield: single-process app mixing auth,
   object authz, SSRF by feature (monitors/webhooks/notifications/proxies
   ARE the product), file handling, and real-time transports (socket.io)
   that skip HTTP middleware. Pre-auth recon/status pages and
   notification/provider integrations are the classic 8.8–9.8 lanes.
2. **Express/Fastify REST API app** — routes + middleware; bugs are authz
   per object, JWT/session handling, NoSQL injection, mass assignment,
   path traversal on static/file routes.
3. **npm library / parser** (file format readers, markdown/sanitizer libs,
   template engines) — prototype pollution, ReDoS, traversal; gadget value
   realized via host apps — check reachability in the flagship app.
4. **CLI tool with server mode** — argv/env/config handling, but network
   exposure usually secondary.

Screening rules (before spending a run):

- **Bug bounty check**: SECURITY.md pointing to HackerOne/Bugcrowd/Intigriti
  or huntr.com → skip.
- **Bot saturation check**: `.github/workflows/` with codeql/semgrep/snyk/
  Snyk-PR actions → demote; dependabot + eslint/standard/lint workflows are
  not security bots — note, don't auto-skip.
- **Pressing metrics**: commits/6mo, security-ish commit fraction (grep
  `secur|cve|xss|inject|traversal|ssrf|rce|csrf|bypass|authz|prototype|sanitize|escape|vuln`),
  same-day freshness, release cadence, supported major versions.
- **History**: NVD CPE-filtered (`cpe:2.3:a:<vendor>:<product>`) + repo
  GHSA advisories + `scripts/fetch-history.py <product> --osv npm <package>`.
  npm/GHSA coverage is good; note whether the project is its own CNA
  (GitHub CNA typical) and credit share.
- **Runtime reality**: check the shipped artifact (docker image vs npm
  package vs bundled dist), the Node version floor (`engines` field), and
  whether a socket.io/WS transport exists — real-time paths are the
  bot-blind lane (see §2).

## 1. Pinning and "fixed at pin"

Pin by **release tag** of the artifact users deploy (npm tag / docker image
tag / dist release). Record: tag, commit sha, `engines` Node version, install
procedure (`npm ci --omit=dev` vs `docker pull`). Verify "fixed at pin" by
**version ranges from OSV/GHSA records** (`< x.y.z` ranges), not commit
ancestry — fixes ship as patch releases on multiple majors. Keep HEAD and
the latest patch of each maintained major available read-only for
revalidation; fixed-in-HEAD-unreleased = "fixed-in-develop" card.

Record in `target.json`: Node version, package manager (npm/yarn/pnpm) and
lockfile, DB/persistence (sqlite/mongodb/redis — many self-hosted Node apps
default to sqlite: do NOT substitute, behavior differs on queries/locking),
run command, docker image digest if the vendor ships one.

## 2. Entry-point → class map

| entry point | where to hunt |
|---|---|
| HTTP routes (express `app.get/post`, fastify routes, koa routers) | authz per object (IDOR), missing auth middleware on added routes, parameter mass-assignment into update calls, raw query strings |
| **socket.io / WS handlers** (the bot-blind lane) | handlers with NO HTTP middleware: auth done at connection but not re-checked per event; event args → object ids, files, commands, URLs; rooms/namespace confusion = cross-user read/write; reconnect + stolen cookie semantics |
| SSRF-by-feature surfaces (monitors, webhooks, notification providers, import-from-URL, proxies, docker hosts) | URL from request → outbound fetch: scheme allowlist absence (`file://`, `unix://`, `gopher` via libs), redirect following, DNS rebinding, internal admin pages, metadata endpoints; **proxy settings stored per-user but applied server-wide** |
| File upload/import/export | `multer`/busboy config: filename traversal, content-type trust, extension whitelist gaps; export paths (PDF/screenshot/png generation via headless chrome/puppeteer = local file read + SSRF lanes) |
| Static serving / downloads | `res.sendFile`/`express.static` root escapes, encoded traversal (`%2e%2e%2f`, double-encoding), `..\\` on Windows-targeted deploys, attachment path from DB fields |
| Auth/session (passport, JWT, cookies) | alg confusion (`none`, RS↔HS with public key), missing `aud`/`iss` checks, JWT in localStorage vs cookie, session fixation, remember-me tokens from `Math.random()`, 2FA flows skipping verification on secondary paths (API keys, socket auth) |
| NoSQL / DB layers | mongo `$where`/`$ne`/`$gt` operator injection via `req.body` passed raw into queries (express json body → object), ORMs with raw escape hatches (`sequelize.literal`, `knex.raw`), sqlite template concatenation |
| Template/HTML rendering | SSTI in EJS/Eta/nunjucks (user-controlled template strings, not just data), `renderFile` with user path, markdown/sanitizer bypass (stored XSS crossing role boundary) |
| Prototype-pollution sinks feeding sinks | `merge`/`lodash.merge`/`deepmerge`/`defaults-deep`/`Object.assign` recursive on user JSON → gadget into `child_process` options, template engine opts, `require`-like paths, host header internals |
| Notification/provider integrations | SMTP header injection, webhook URL → SSRF, credential storage/retrieval authz |
| Background jobs / schedulers | job payloads deserialized/executed with elevated context, cron expression injection, admin-only jobs reachable by lower roles |

## 3. Sink idioms and greps (the bot-blind layer)

Grep pre-pass; a hit is a candidate — confirm data path from an entry point
and the auth boundary.

- **Prototype pollution**: `merge\(|deepmerge|defaultsDeep|set\(|_.set\(|Object.assign\(` with user JSON; then trace polluted keys (`__proto__|constructor\.prototype`) into gadget sinks: `child_process` opts, `execArgv`, template engine options, `res.render` options, `http.request` options.
- **Commands**: `child_process.exec|execSync|spawnSync\(|execFile` — `exec`/`execSync` run through `sh -c` (string concat = injection); `spawn` array-form safe EXCEPT `shell: true` option; check `stdio`/`cwd`/`env` built from user data.
- **eval family**: `eval\(|new Function\(|vm.runIn(Context|NewContext|ThisContext)|require\(` with dynamic expression — `require` of a user path = LFI→RCE (loads `.js`/`.json`/`.node`); `vm.*` is NOT a security boundary (documented escapes).
- **SSRF**: `axios|node-fetch|got\(|request\(|http(s)?\.request|urllib|undici` fed request fields; scheme restriction absent; `followRedirect` defaults; `dns.lookup` before connect (rebinding window); proxy chains reusing user-supplied proxy URL.
- **Paths**: `path.join|path.resolve` + user segments (join does NOT sanitize `../`; resolve + absolute second arg discards base — same bug as python), `res.sendFile\(|express.static|sendStream` root params, `fs.(readFile|writeFile|unlink|createReadStream)` with DB-stored or request paths; upload filename used raw in `destination` callbacks.
- **SQL/NoSQL**: `knex.raw|sequelize.literal|sequelize.where\(.*fn|\.query\(.*\$\{` template literals into SQL; mongo: `collection.(find|findOne|update)` fed `req.body` directly (operator injection), `$where` with user string (JS execution server-side), `mongo-express`-style raw query endpoints.
- **Templates/XSS**: `ejs.render|eta.render|nunjucks.renderString|handlebars.compile` with template STRING from user (SSTI) vs safe data binding; `_.template`; sanitizer round-trips (DOMPurify misconfig, custom allowlists); `dangerouslySetInnerHTML` analogs in shipped frontends count only when crossing role boundaries.
- **Deserialization**: `JSON.parse` is safe; hunt `node-serialize|serialize-javascript|funcloser|serialize-to-js` (IIFE payloads), `yaml.load` via `js-yaml` DEFAULT_SCHEMA (js-yaml >= 4 `load` is safe — check version + `DEFAULT_FULL_SCHEMA`), `unserialize` npm packages.
- **JWT/session**: `jwt.(verify|decode)|jsonwebtoken` options (`algorithms` array missing = alg confusion lane), `jwt.decode` used for authz decisions, secret from env default, `jose` verify options; `express-session` secret defaults, cookie flags (`httpOnly|secure|sameSite`), `crypto.randomBytes` vs `Math.random()` for tokens (`Math.random` is the finding).
- **Crypto/URL quirks**: `crypto.createHash\("(md5|sha1)"` for secrets; `whatwg-url`/`new URL(` parsing differentials (backslash handling, credential parsing); `redirect(` with user input (open redirect only matters chained).
- **Logic/authz**: socket event handlers updating objects by id without ownership check; admin-only routes mounted without middleware; maintenance/status endpoints leaking internals pre-auth; API-key auth skipping 2FA/session checks present on the web path.

## 4. Falsification patterns (typical non-findings — check before filing)

- Prototype pollution in a CLI/library with no sink reachable from the
  polluted keys — pollution without gadget = at most Low; find the gadget
  in the flagship app or don't claim RCE.
- `exec`/`execSync` with a fully static string, or user data passed as a
  SEPARATE argv element (`spawn(cmd, [arg])` without `shell: true`).
- `vm.runInNewContext` on data the same privileged actor wrote — vm is weak,
  but the threat model must let attacker data reach it.
- SSRF to a URL the operator already configures (their own monitor targets)
  — the finding is attacker-controllable URL or stored-server-wide effect.
- Path traversal in a single-user app where the user names their own files
  — needs a second identity or a pre-auth surface.
- ReDoS on regexes fed bounded input (length-capped upstream) or on
  non-catastrophic patterns; prove with timing table at craftable size.
- `JSON.parse` on user data (no gadget by itself); `js-yaml.load` >= 4.0
  default schema (safe) — check the pinned version, not the CVE history.
- Auth checks present in socket handshake AND re-verified inside the event
  handler (some apps do it right — read the handler, don't assume).
- md5 used for non-security dedup/etag — only security tokens count.

## 5. Sandbox and artifact contracts per class

Sandbox: vendor's official docker image when shipped (matches users), else
`node:<LTS>` image + `npm ci` at pin; run the app on localhost port, own
stand with users of each role (anonymous, user, admin); persistence exactly
as the app defaults (sqlite file inside container — snapshot before/after).
socket.io testing via a python/node WS client script saved as an artifact.
Capture request/response (or WS frames), server log, DB/FS state. 
`CVE_SANDBOX_NET=none`; SSRF listener on 127.0.0.1 inside the same container.
Puppeteer/chrome-based export features: prove local-file read via
`file:///proc/self/environ`-style payloads only inside the sandbox.

| class | artifact standard |
|---|---|
| prototype pollution → RCE | polluted-key dump before/after + gadget call trace (which sink consumed the key) + marker process/file |
| command injection | PoC script + marker output/file; `shell:true`/`exec` code line cited |
| SSRF | internal listener log (request line + source = node process); scheme-bypass variant shown |
| path traversal / LFI | known file content echoed (config with secret marker); upload→execution if webroot-executable |
| NoSQL injection | auth bypass shown as request pair (login accepted with injected operator) or data extraction |
| authz / IDOR (HTTP) | request pair, two role tokens, unauthorized object read/modify on lower role |
| authz (socket.io) | WS frame sequence: connect as low-priv, event targeting foreign object id, response/DB diff; contrast with HTTP path if it checks |
| auth bypass / JWT / session | accepted forged token shown (alg/header) or fixation demonstrated; 2FA-skip on secondary path with code line |
| SSTI / template RCE | rendered output showing executed expression |
| weak RNG / token prediction | prediction script (replicated PRNG state) + accepted forged token |
| ReDoS | timing table: input length × wall time, >10s at craftable size |
| stored XSS (role-crossing) | two-role demo: low-priv stores payload, admin renders, script effect in admin session |

## 6. Stage deltas vs C/C++, PHP, Python and Java runs

- **Intake**: pin by release tag; history from NVD CPE + repo GHSAs +
  `fetch-history.py --osv npm <package>`; copy stack-profiles § JS / Node +
  this playbook into kb.md; record Node/persistence/runtime artifact;
  identify socket.io/WS transport early — it changes the scout slice.
- **Scout**: slice by **route family + transport** (HTTP routes, socket
  events, notification/provider integrations, import/export, auth/2FA/API
  keys, admin settings) — socket handlers get their own slice even if the
  repo directory is shared; LoC band 5–15%; prioritize fresh-fix
  neighborhoods and pre-auth surfaces (status pages, public dashboards,
  signup).
- **Analyst**: checklist + falsification mandatory; trace auth middleware
  to the actual handler (mount order, skipped mounts, socket auth
  re-check); gadget hunt for pollution claims (dependency tree: lodash
  version, merge libs, template engines); skip sites fixed at pin by OSV
  ranges; prefer pre-auth and low-priv paths; card includes route/event,
  required role, payload sketch, impact hypothesis.
- **Triage**: docker/vendor image at pin, multi-role seeds, curl + WS
  client PoC loop; no ASAN (V8); behavioral artifacts per the table; own
  stand only, network none.
- **Exploitdev**: chains are the norm (pollution → gadget → RCE; SSRF →
  internal API/admin action; traversal → config secret → session forge;
  socket authz → admin object write). Calibrate CVSS 3.1 honestly (AV:N,
  PR per vendor convention, UI, S:C when crossing user/admin or
  multi-tenant boundaries); pre-auth RCE = 9.8 lane, low-priv takeover =
  8.8.
- **Patcher**: minimal patch + regression test (node test runner / jest /
  curl-WS script), RED-GREEN discipline; ripgrep variant sweep of the root
  cause across sibling routes/events.
- **Report**: route per SECURITY.md (private GHSA via GitHub CNA is the
  common lane; never a public issue first); affected version ranges per
  maintained major; two-role evidence, exact pinned version + image digest,
  CVSS 3.1 vector justification; npm users get the advisory via OSV/npm
  audit once published.

# Go stack playbook — stage-by-stage instructions

Operational instructions for hunting in Go targets (self-hosted network
services: git forges, object storage, reverse proxies, registries,
dashboards; Go libraries and CLI tools). The quick checklist lives in
`kb/stack-profiles.md` § Go; this playbook is the deep version: screening,
entry-point map, sink greps, Go semantics, falsification patterns,
sandbox/artifact contracts, and the deltas vs C/C++, PHP, Python, Java and
Node runs. Intake copies BOTH the stack-profiles checklist and this playbook
into `runs/<run>/kb.md`.

## 0. Target shapes and screening

Four shapes, ranked by expected yield for CVSS 3.1 >= 8.0:

1. **Self-hosted network service** (gitea/forgejo, minio, traefik/caddy,
   harbor, grafana class) — highest yield: large REST API surfaces with
   per-object authz (IDOR), SSRF-by-feature (webhooks, mirror sync, proxy
   pass, remote pull/import ARE product features), file upload/storage into
   pluggable backends, admin/install endpoints, and session/token handling.
   Pre-auth install wizards and API routes mounted without middleware are
   the 8.8–9.8 lanes.
2. **CLI/agent with server or privileged mode** — argument injection into
   helper binaries (git/docker/ssh class), config-file handling, traversal
   on named files.
3. **Go library / parser / middleware** (net/http wrappers, format parsers,
   template engines) — gadget value realized via the flagship app; check
   reachability before filing.
4. **Container/K8s-adjacent tooling** — API-server surfaces, but check
   competition (k8s ecosystem is heavily hunted).

Screening rules (before spending a run):

- **Bug bounty check**: SECURITY.md pointing to HackerOne (hashicorp
  pattern), Bugcrowd, or huntr → skip. No-BB with public security email
  (gitea, minio, traefik, harbor) is the lane.
- **Bot saturation check**: `.github/workflows/` with codeql/semgrep/snyk →
  demote; golangci-lint/staticcheck/vet are lint — note, don't auto-skip.
- **Pressing metrics**: commits/6mo, security-ish commit fraction (grep
  `secur|cve|xss|inject|traversal|ssrf|rce|csrf|bypass|authz|permission|sanitiz|escap|vuln|hardening`),
  same-day freshness, release cadence, maintained major branches.
- **History**: NVD CPE-filtered (`cpe:2.3:a:<vendor>:<product>`) + repo
  GHSA advisories + `kb/fetch-history.py <product> --osv Go <module-path>`
  (module path = `go.mod` first line, e.g. `go.gitea.io/gitea`). Note the
  advisory path: GitHub CNA typical; gitea/forgejo reserve own CVEs;
  grafana = heavy historical competition (2021 path-traversal era was
  swarmed) — price competition honestly.
- **Branch reality**: check which major branches receive fixes (gitea
  backports to 1.x lines; harbor to 2.x), pin the latest patch of the
  newest maintained line.

## 1. Pinning and "fixed at pin"

Pin by **release tag** of the artifact users deploy — for Go this is usually
the docker image tag and/or the static-binary release. Record: tag, commit
sha, docker image RepoDigest, `go.mod` toolchain directive (build needs that
Go version line), build tags, DB requirement (sqlite built-in / mysql /
postgres — do not substitute sqlite when the default dist ships it).
Verify "fixed at pin" by **version ranges from OSV/GHSA + the vendor's
changelog**, not commit ancestry (backports land on multiple branches).
Keep HEAD and the latest patch of each maintained branch read-only for
revalidation.

Record in `target.json`: Go toolchain, image digest, DB engine, run
procedure, whether the vendor image has a default install wizard reachable
pre-auth (gitea-class) — the pristine-window rule from a precedent run
applies.

## 2. Entry-point → class map

| entry point | where to hunt |
|---|---|
| REST API (`/api/v1` routes, chi/gin/echo/mux routers) | authz per object (IDOR), routes mounted without the auth/ownership middleware their siblings use, JSON mass assignment into ORM update calls, sort/filter params into raw SQL |
| Web routes + middleware chain | session checks at UI level but not the state-changing endpoint; middleware registration order; wildcard route patterns swallowing auth (`/api/*` vs `/api/admin/*` mismatches) |
| SSRF-by-feature surfaces (webhooks, mirror sync, remote import/pull, proxy pass, migration from URL) | URL from request → outbound `http.Client`: scheme allowlist absence, redirect following (default 10 hops), DNS rebinding (no custom DialContext), internal admin pages, cloud metadata; **stored webhook fires with server's privileges** |
| Helper-binary integration (git plumbing, docker CLI, ssh, archive tools) | ARGUMENT injection: user data as argv element (`git -c`, `--upload-pack`, `--config`, credential helper paths, `ssh -o`); wrappers that DO assemble `sh -c` |
| File upload/storage (local, minio/S3 backends) | filename traversal in local storage layout, storage key from user data, content-type trust, multipart without size caps; serving back user-stored keys (`http.ServeFile`/`ServeContent`) |
| Auth/session/token (gorilla/sessions, golang-jwt, API tokens) | `math/rand`-generated tokens (predictable), JWT alg confusion (RS↔HS), missing `exp`/`aud` checks, session fixation, API-token auth skipping 2FA/permission checks the web path enforces |
| Admin/install/upgrade endpoints | install wizard reachable pre-auth on fresh deploys (pristine-window class), admin-only routes missing the admin check, upgrade actions without CSRF |
| SQL layer (database/sql, xorm, gorm) | identifier injection in ORDER BY/sort/column params (not bindable), `fmt.Sprintf` query assembly, raw-query escape hatches (`.Raw`, `.Exec`, `gorm.Expr`) |
| Template/HTML rendering (html/template, pongo2) | `template.HTML|template.JS|template.URL` unsafe casts of user data, template NAME from user input, `text/template` in HTML-emitting contexts (emails/reports), markdown/sanitizer bypass crossing roles |
| Import/export (repos, archives, images) | zip-slip on archive entries (tar/zip `Name` without containment), decompression without limits, symlink entries, XAR/OCI layer handling |
| Background jobs / queues | job payloads from DB executed with elevated context, webhook deliveries storing attacker URLs, cron definitions from user config |

## 3. Sink idioms and greps (the bot-blind layer)

Grep pre-pass; a hit is a candidate — confirm data path from an entry point
and the auth boundary.

- **Commands / argument injection**: `exec.Command\(|exec.CommandContext\(|CombinedOutput|cmd.Args\s*=\s*append` — then look at WHAT argv is built: git plumbing (`"-c"`, `"--upload-pack"`, `"--receive-pack"`, `"--config"`, `credential.helper`), ssh (`"-o"`, `ProxyCommand`), docker (`"--config"`), archive tools; user data as ANY argv element is the candidate; find `sh -c|bash -c` wrappers (real shell injection).
- **SSRF**: `http.Get\(|http.NewRequest\(|client.Do\(|http.DefaultClient|DialContext` fed request/stored URLs; check: scheme allowlist, `CheckRedirect` presence, custom dialer (rebinding), Unix-socket dial (`net.Dial\("unix"`), metadata IPs hardcoded-allowlisted or not.
- **SQL**: `\.Query\(|\.QueryRow\(|\.Exec\(|\.Raw\(|\.Where\(.*fmt\.Sprintf|\.Where\(.*\+` — sort/dir/column params concatenated (ORDER BY not bindable); xorm `SQL\(|Where\(` with user fragments; gorm `Raw\(|Expr\(|Order\(` with request data.
- **Paths / archives**: `filepath.Join|path.Join` + user segment (Join cleans but does NOT contain — see §4), `os.(Open|ReadFile|Create|Remove|MkdirAll)|ioutil.ReadFile` with request/DB paths, `http.ServeFile|http.ServeContent|http.FileServer` with programmatic paths, `tar|zip` extraction loops reading `Header.Name` without containment check, `os.Symlink` handling absent.
- **Templates**: `template.HTML\(|template.JS\(|template.URL\(|template.CSS\(` wrapping user data (escape-off casts), `template.New|Parse|ParseFiles` with template NAME/string from user, `pongo2.RenderTemplate|FromString` (SSTI), `text/template` emitting into HTML contexts.
- **Deserialization**: `yaml.Unmarshal` with `interface{}` sink on v2 (typed v3 with KnownFields safer — check gopkg.in version), `gob.Decoder` on stored payloads, `json.Unmarshal` into `map[string]interface{}` then permissive casts; XML via `encoding/xml` — encoding/xml does NOT resolve external entities (XXE non-issue; attribute/entity edge cases only).
- **Auth/session/crypto**: `math/rand|rand\.(Intn|Int63|String|Read)` used for tokens/secrets (must be `crypto/rand`; check Go version — pre-1.20 global math/rand is deterministic when seeded), `jwt.Parse` options (`ValidMethods` absent = alg confusion), `subtle.ConstantTimeCompare` absent on token/OTP compares, session cookie flags, `http.Redirect\(` with user URL (open redirect lane), LDAP `Filter.*Sprintf` (filter injection).
- **Logic/authz**: object id from request → `GetByID` → action without owner/org/tenant check; admin check on list endpoints but not sub-actions; webhook/mirror/job stored by low-priv user firing with elevated server context; API-token path skipping session-level checks (2FA, permission re-validation).

## 4. Go semantics that scanners miss (verify by reading)

- **os/exec never runs a shell**: `exec.Command("git", userArg)` with `;`,
  backticks, `$()` is inert — the class is ARGUMENT injection: user data
  as an argv element turns into option execution inside the target binary
  (git `-c core.sshCommand=...` = RCE; `--upload-pack` on clone/fetch =
  RCE; ssh `-oProxyCommand`). `exec.Command("sh", "-c", userString)`
  wrappers reintroduce classic injection. Know which one you claim and
  cite the exact argv construction.
- **filepath.Join cleans but does not contain**: `filepath.Join("/data",
  name)` with `name = "../../etc/passwd"` returns `/etc/passwd` — the
  containment check must run on the JOINED, CLEANED path
  (`strings.HasPrefix(absClean, base+sep)` or `filepath.Rel` error check);
  checks done on the raw input, or after Join with `strings.Contains("..")`
  on the ORIGINAL only, are bypassable. `http.ServeFile` rejects `..` in
  r.URL.Path but not DB-stored programmatic paths.
- **math/rand vs crypto/rand across Go versions**: before Go 1.20 the
  global `math/rand` source is deterministic if seeded (or in old builds
  even unseeded); `rand.Read` EXISTS on math/rand too (Go 1.20+) — a
  token generator using math/rand is the finding regardless of version,
  but predictability must be demonstrated on the PIN's toolchain
  (replicate the seed/state), not asserted.
- **net/http client defaults**: redirects followed up to 10 hops INCLUDING
  scheme downgrades unless `CheckRedirect` is set; `url.Parse` accepts
  backslashes and `///host` forms that normalize differently downstream;
  credentials in URL are passed to logs/other layers; no custom
  `DialContext` = DNS rebinding window between resolution and dial — its
  absence supports the SSRF claim, the attacker-controllable URL is the
  finding.
- **html/template contextual auto-escaping and its hatches**: auto-escaping
  is per-context (URL/JS/CSS) — the bypasses are the escape-off casts
  (`template.HTML` on user data), user-controlled template NAMES (parse a
  different file), and `text/template` used in HTML-emitting outputs;
  Go templates cannot be SSTI'd via DATA (code is compiled from the
  template string, not data) — the finding is user-controlled template
  STRING/name.
- **JSON mass assignment**: `json.Unmarshal(body, &existingObject)` with
  exported fields overwrites anything present in JSON — admin flags,
  role/owner strings, storage paths — unless a DTO or explicit field list
  is used; gorm/xorm `Updates(struct)` then writes ALL non-zero fields to
  the DB. The bug is the missing DTO/allowlist, shown by diffing the
  object before/after with an attacker-chosen JSON.
- **Goroutine races**: shared maps/slices/session objects across handlers
  without mutexes; check-then-act on permission state across goroutines;
  `defer f.Close()` inside loops leaking handles under request bursts —
  races are real but usually <8 alone; chain to auth-state corruption or
  unbounded resource growth when the object is security-relevant.
- **Unbounded reads**: `io.Copy` from user streams without `LimitReader`,
  multipart parsing without `http.MaxBytesReader`, archive extraction
  without size/count caps — memory DoS usually <8; prioritize when it
  hits auth/session storage or chains with a write primitive.
- **Dependency reality**: `replace` directives, `vendor/` trees and the
  built binary may pin old vulnerable libraries (the binary IS the attack
  surface) — inventory `go.mod`/`go.sum` at pin (analog of the Java
  dependency tree) before claiming a library-level gadget is reachable.
- **CGO/SQLite behavior**: mattn/go-sqlite3 (CGO) vs modernc (pure-Go)
  differ in query semantics/locking; the sandbox must use the same driver
  the pinned build uses, or query-level claims are unsound.

## 5. Sandbox and artifact contracts per class

Sandbox: vendor's official docker image at the pin tag (matches users —
`gitea/gitea:<tag>`, `minio/minio`, `go Harbor registry image`), else build
from tag with the go.mod toolchain. DB as the default distribution requires
(sqlite built-in is fine when that's the shipped default; mysql/postgres
for prod-parity claims). Seed an own stand with users of each role
(anonymous, user, org/admin, instance admin) and, for multi-tenant
surfaces, a second org/tenant. PoCs over HTTP against localhost; capture
request/response, container log, DB state, FS effects.
`CVE_SANDBOX_NET=none`; SSRF listener on 127.0.0.1 inside the same
container (server-side reach proof). Install-wizard targets: snapshot the
pristine state BEFORE first-run configuration for the pre-auth window legs.

| class | artifact standard |
|---|---|
| argument injection → RCE | exact request + the constructed argv (log/debug output) + marker process/file; git/ssh option chain shown |
| SSRF | internal listener log (request line + source = server process); redirect/scheme-bypass variant shown |
| SQLi (incl. ORDER BY) | extracted/modified data, or boolean/time-oracle divergence with request/response pair |
| authz / IDOR / privilege escalation | request pair: same object id, tokens of two roles, unauthorized action observed on lower role |
| mass assignment | object state before/after with attacker-chosen JSON (admin flag/owner change) + the write reaching the DB |
| path traversal / zip-slip | known file content echoed, or file created outside the storage dir (`ls` before/after) |
| auth bypass / token / session | request pair with/without crafted token; accepted forged token (JWT header) or predicted token demonstrated |
| weak RNG / token prediction | prediction script replicating the math/rand state on the pin toolchain + accepted forged token |
| template injection / escape-off XSS | rendered output with executed expression, or two-role stored-XSS demo crossing a role boundary |
| DoS (unbounded read/archive) | measured memory/CPU at small input, allocation ceiling; usually <8 — chain or deprioritize |

## 6. Stage deltas vs C/C++, PHP, Python, Java and Node runs

- **Intake**: pin by release tag/image; history from NVD CPE + repo GHSAs +
  `fetch-history.py --osv Go <module>`; copy stack-profiles § Go + this
  playbook into kb.md; record image digest, toolchain, DB, pristine-install
  state; dependency inventory (go.mod/go.sum) is a scout job.
- **Scout**: slice by **route family + integration surface** (REST API,
  web routes, webhook/mirror/proxy integrations, upload/storage backends,
  auth/token paths, admin/install, import/export); LoC band 5–15%;
  prioritize fresh-fix neighborhoods (changelog security entries) and
  pre-auth surfaces (install wizard, public API).
- **Analyst**: checklist + falsification mandatory; trace the middleware/
  authz wrapper to the actual handler (mount order, missing mounts, admin
  checks); argument-injection inventory for every helper-binary call site
  reachable with user data; skip sites fixed at pin by OSV/changelog
  ranges; card includes route, required role, argv/URL construction,
  payload sketch, impact hypothesis.
- **Triage**: vendor image at pin, multi-role seeds, curl PoC loop;
  pristine-window legs from the pre-config snapshot; behavioral artifacts
  per the table; own stand only, network none.
- **Exploitdev**: chains are the norm (argument injection → RCE; SSRF →
  internal admin API; traversal → config secret → session forge; install
  window → admin creation; mass assignment → admin flag). Calibrate CVSS
  3.1 honestly (AV:N, PR per vendor convention, UI, S:C when crossing
  user/admin or tenant boundaries); pre-auth RCE = 9.8 lane, low-priv
  takeover = 8.8.
- **Patcher**: minimal patch + Go regression test (`go test` at the pin
  toolchain) or curl script against the stand, RED-GREEN discipline;
  ripgrep variant sweep of the root cause across sibling handlers.
- **Report**: route per SECURITY.md (public security email or private
  GHSA; never a public issue first); affected version ranges per maintained
  branch; two-role evidence, exact pinned version + image RepoDigest, the
  argv/URL construction for injection claims, CVSS 3.1 vector
  justification.

# PHP stack playbook — stage-by-stage instructions

Operational instructions for hunting in PHP targets (legacy PHP monoliths,
Symfony/Laravel apps, composer libraries, plugin/extension repos). The quick
checklist lives in `kb/stack-profiles.md` § PHP; this playbook is the deep
version: screening, entry-point map, sink greps, PHP semantics, falsification
patterns, sandbox/artifact contracts, and the deltas vs C/C++ and Python runs.
Intake copies BOTH the stack-profiles checklist and this playbook into
`runs/<run>/kb.md`.

## 0. Target shapes and screening

Four shapes, ranked by expected yield for CVSS 3.1 >= 8.0:

1. **Legacy web monolith with mixed tree** (LMS/CMS/portal: direct superglobal
   scripts + partial framework, e.g. legacy LMS/portal class) — highest yield: large
   endpoint surface, uneven auth checks, uploads/importers, raw SQL, old
   deserialization. Pre-auth and low-priv endpoints give 9.8/8.8.
2. **Modern PHP framework app** (Symfony/Laravel/Slim) — controllers/routes,
   voters/policies, ORM + raw-query escape hatches, Twig/Blade, queues,
   serialized cookies/sessions, JWT/API tokens. Bugs are more logic-heavy
   (authz, IDOR→priv-esc chain, mass assignment, SSRF) than classic sinks.
3. **PHP library / SDK / composer package** — parser, deserializer, template
   engine, HTTP client, archive tool. Small surface per run; gadget chains
   matter when a host app feeds attacker data to it.
4. **Extension / plugin / theme repo** — separate repo often excluded from
   core's advisory scope (e.g. FreshRSS/Extensions); check SECURITY.md for the
   reporting route. Plugin bugs may still be scored against the host product.

Screening rules (before spending a run):

- **Bug bounty check**: SECURITY.md mentioning HackerOne / Bugcrowd / Intigriti /
  huntr.com → skip (findings belong to the BB program).
- **Bot saturation check**: `.github/workflows/` containing codeql.yml /
  semgrep / snyk actions → demote (generic injection patterns get picked
  within hours). Dependabot and pure lint/type workflows (phpstan/psalm) are
  not security scanners by themselves — note them, don't auto-skip.
- **Pressing metrics**: commits/6mo, security-ish commit fraction (grep
  `secur|cve|xss|sqli|inject|traversal|sanitiz|escap|ssrf|rce|csrf|bypass|upload|authz|idor|unserialize|phar|hardening`),
  same-day freshness, release cadence, active branches/version lines. Legacy
  monoliths can have enormous commit counts; scout by churn/endpoint families,
  not by file count alone.
- **History**: `scripts/fetch-history.py <product> --osv Packagist <vendor/package>`
  plus NVD CPE-filtered records (`cpe:2.3:a:<vendor>:<product>`) — keyword
  search pollutes results with third-party plugins/apps. GHSA/OSV coverage for
  Packagist is uneven; NVD + repo security advisories + release notes close
  the gap. Record which advisory path the project actually uses: GHSA via
  GitHub CNA (auto-CVE, credits, CVSS 3.1 available), MITRE/CVE direct, or
  vendor-only news posts.
- **Branch reality**: many PHP apps maintain an LTS line and a newer line
  (e.g. 1.11.x vs 2.x/3.x). Check which line receives security advisories,
  affected-version ranges in GHSAs, and whether the latest tag is on the line
  users actually run.
- **Threat model in SECURITY.md**: read it before filing. Role-authored
  HTML/JS (teacher/editor XSS) is frequently declared hardening, not a
  vulnerability; hidden-field/install/upgrade or admin-only capabilities may
  be explicitly out of scope.
- **Advisory culture**: SECURITY.md present, private GitHub advisories
  published (repo GHSA), recent advisories credit external reporters, no
  `wontfix` culture for auth bypass/RCE/SQLi. High external reporter share
  means both a healthy CNA and live competition — bias to variants and
  classes outside the already-swept ones.

## 1. Pinning and "fixed at pin"

Pin by **release tag** (what users deploy: release tarball / tag / composer
install), record the tag commit sha and `composer.lock` constraints. Verify
"fixed at pin" by **version ranges from GHSA/OSV/NVD records** and branch
specifics (`< 1.11.40` vs `< 2.0.3`), not only by commit ancestry: a fix may
land on one branch, and a backport commit may not be an ancestor of the tag.
Keep the latest release and HEAD available read-only for revalidation before
reporting; a finding already fixed post-pin in a newer release must be marked
as such in the card.

Record in `target.json`: PHP version, required extensions (mysqli/pdo_mysql,
gd/imagick, zip, xml/soap, ldap, intl, curl, mbstring), DB engine/version, web
server (Apache/nginx/FPM), install procedure, and whether the sandbox needs
network (default: none, listener on 127.0.0.1 for SSRF).

## 2. Entry-point → class map

| entry point | where to hunt |
|---|---|
| Legacy direct scripts (`main/inc/ajax/*.php`, `*.ajax.php`, `/webservices/*.php`, `/api/*`, `/install/*`, `/main/lp/*`) | missing auth/capability checks before `$_GET/$_POST/$_REQUEST` use; raw SQL; file ops; `include`; `eval`; SOAP/type confusion; public webservice endpoints |
| Framework routes/controllers (`#[Route]`, routing yaml/xml, middleware) | authz per object (voter/policy), IDOR, missing role check on sub-actions, mass assignment, raw SQL/DQL, template render, method/CSRF check |
| SOAP / XML-RPC / webservices | XXE, unsafe deserialization, parameter eval, type juggling, missing auth on method |
| File upload handlers | extension blacklist bypass, double extension, `.htaccess`/`.user.ini`, client MIME trust, `getimagesize`-only check, traversal in save name, `move_uploaded_file` into webroot |
| Import/export (SCORM, CSV, XML, ZIP, PENS, archives) | zip-slip/symlink entries, XXE, path traversal, arbitrary write, decompression bomb, file-count limits |
| Course/LP/content/template/theme features | Twig/SSTI via user templates, teacher/student trust boundary, stored XSS only if it crosses a role boundary, HTML sanitizer bypass |
| API/REST/tokens/OAuth/JWT | token predictability/weak RNG, object authz gap, IDOR, mass assignment, signature/alg confusion, auth bypass on new endpoints, install/upgrade unlocked |
| Auth/session/registration/password-reset/2FA | session fixation, unchanged cookie on logout, weak reset/token generation, role escalation via hidden fields, login bypass, session serialization |
| Admin/plugin/theme installers | code install/update paths, path traversal, upload/RCE; check CVSS vector (admin-only often <8 unless scope/chained) |
| CLI/cron/queue/workers | argv/env from files/config, `phar://`, `unserialize`, `eval`, archive extraction |
| External integrations (LTI, OAuth, BigBlueButton, mail, LDAP, URL fetch) | SSRF/IP-guard bypass, LDAP filter injection, mail/header injection, TLS verify disabled, credential leak |

## 3. Sink idioms and greps (the bot-blind layer)

Run a grep/semgrep pre-pass over the pinned tree; a grep hit is a candidate, not
a finding — confirm the data path from an entry point and auth boundary.

- **Input & authz**: `$_GET|$_POST|$_REQUEST|$_COOKIE|$_SERVER|php://input`,
  `api_is_authenticated|api_is_allowed_to|isGranted|current_user_can|auth\(\)->|Security::|checkPermission`,
  action dispatch from request (`$_GET['action']`, variable functions),
  routes declared public/`permitAll`.
- **SQL**: `mysqli_query|mysql_query|PDO->query|->exec\(|query\(.*\$|createNativeQuery|getConnection\(\)->|DB::raw|whereRaw|orderByRaw|selectRaw`,
  concatenation / interpolation / `sprintf` in queries; ORDER BY/column/table
  identifiers are not parameterizable → sort/column injection; `LIKE` wildcard
  injection. Check charset in `mysqli_real_escape_string` / PDO emulated prepares.
- **Commands**: `system\(|exec\(|shell_exec|passthru|popen|proc_open|pcntl_exec|\`...\``,
  `escapeshellarg|escapeshellcmd` combinations (last-arg-only escaping, option
  injection, newline), `mail\(` headers.
- **Code/template**: `eval\(|assert\(|create_function|preg_replace\(.*/e|include(_once)?|require(_once)?`
  with variable path; wrappers `php://filter|data://|zip://|phar://`; Twig
  `render\(|createTemplate|fromSource|autoescape false|\|raw` on user input;
  Blade `{!! !!}`; Smarty `{php}`.
- **Deserialization**: `unserialize\(|igbinary_unserialize|yaml_parse`, custom
  session handlers, `allowed_classes`; `phar://` passed to
  `file_exists|filesize|file_get_contents|getimagesize|is_file|md5_file|unlink|include`
  triggers metadata deserialization; hunt gadget classes (`__wakeup`, `__destruct`,
  `__toString`, `__call`, `__invoke`, `__get`) in app and composer deps.
- **Files/paths**: `move_uploaded_file|copy\(|rename\(|file_put_contents|fopen\(|unlink\(|mkdir\(|rmdir|ZipArchive->extractTo|PharData->extractTo|readfile|file_get_contents|include`
  with user path; `basename|pathinfo` misuse; `realpath` false-handling;
  `dir . '/' . $input` and absolute-second-segment joins; symlink races.
- **SSRF/network**: `curl_exec|CURLOPT_URL|file_get_contents\(.*http|fsockopen|stream_socket_client|SoapClient|SimpleXMLElement`
  with user URL/WSDL; `filter_var(..., FILTER_VALIDATE_URL)` is not an SSRF
  defense; allowlist absence, redirect following, DNS rebinding, IP-guard
  bypass (NAT64/loopback/IPv6 forms).
- **XML/SOAP**: `simplexml_load_string|simplexml_load_file|DOMDocument->loadXML|XMLReader|xml_parse|SoapClient`
  on user input; `LIBXML_NOENT`, resolved XInclude, custom entity loaders.
  PHP 8 disables external entity loading by default — verify flags/custom
  handlers instead of assuming XXE is gone.
- **Auth/session/crypto**: loose `==`/`!=` on tokens/hashes (`0e...` magic
  hashes), `in_array` without strict, `strcmp` misuse, `md5|sha1` for security
  tokens, `rand|mt_rand|uniqid|time()` for tokens/nonces, predictable reset
  tokens, JWT alg/key confusion, `verify_peer=false`.
- **Logic/authz**: object ID from request → fetch without owner/role check
  (IDOR is high-value when it reaches admin actions or privilege change);
  hidden fields (`role`, `id`, `is_admin`) trusted; wrong method check;
  race on token/limit/balance; registration hidden-field admin creation;
  install/upgrade endpoints left unlocked.

## 4. PHP semantics that scanners miss (verify by reading)

- **Type juggling**: `==`/`!=`, non-strict `in_array`/`array_search`,
  magic-hash comparisons, `strcmp`/`strncmp` with arrays, `intval("1abc")`
  truncation, `is_numeric`/`filter_var` quirks, null/array coercion of query
  params. Security checks written with `==` are a finding when attacker
  controls one side.
- **Superglobal pollution**: `extract($_REQUEST)`, `parse_str` into scope,
  `$$var`, mass-assignment loops; `$_REQUEST` includes cookies depending on
  `request_order`; variable variables in legacy code.
- **Paths**: `basename()` is not traversal-safe across Windows separators;
  `realpath()` returning `false` must be checked with `===`; `include`
  resolves relative to cwd/include_path; wrappers change semantics; `../`
  survives many naive `str_replace('../', '')` (single-pass removal).
- **Regex**: `preg_match` without `^...$`/`D` anchor allows trailing newline
  bypass; `preg_replace` `/e` in ancient code only; PCRE backtrack limit →
  DoS (usually <8, don't prioritize unless chained).
- **Shell escaping**: `escapeshellarg()` on a value does not stop **option
  injection** when the value is an argument to a binary; `escapeshellcmd()` +
  `escapeshellarg()` order mistakes; newline in `escapeshellcmd()` historic
  bypass; check array-vs-string argv.
- **Deserialization**: `unserialize()` object injection does not require the
  app to "expect" objects; `phar://` metadata deserializes on filesystem
  functions even with no explicit `unserialize`; gadget chains live in app
  classes and `vendor/` composer packages. Verify by constructing a payload
  against the pinned class graph.
- **Sessions**: `session.use_strict_mode=0` → fixation; unchanged session ID
  after logout/password change; session cookie flags; custom session
  serialization (`php`, `php_binary`, app-specific `sys_session::unserialize`
  class) is an object-injection surface when the attacker can control session
  storage/key; `session.upload_progress` + LFI.
- **Upload handlers**: `is_uploaded_file`/`move_uploaded_file`; trusting
  `$_FILES['name']`; blacklist extensions vs whitelist; content-type from
  client; `getimagesize` polyglot; `.htaccess`/`.user.ini`; double extension
  (`x.php.png`, `x.png.php`); destination inside webroot; execution
  permission of upload dir.
- **SQL**: `mysqli_real_escape_string` with wrong connection charset / after
  `SET NAMES`; `addslashes` insufficient; numeric parameters not cast;
  identifier injection in ORDER BY; second-order SQLi from stored names.
- **Framework vs legacy split**: routes under `/api/` or webservices may
  bypass session/CSRF middleware; annotations/attributes may mark actions
  public; legacy AJAX scripts may omit capability checks present in the UI;
  check the actual bootstrap/include chain, not only annotations.
- **Config assumptions**: `allow_url_fopen`/`allow_url_include`,
  `open_basedir`, `disable_functions` are deployment details, not proof of
  safety; document them in the sandbox model.

## 5. Sandbox and artifact contracts per class

Sandbox: Docker image `php:8.3-apache` (or `php:8.3-fpm` + nginx) plus the DB
the app requires (MySQL 8 / MariaDB — do not substitute SQLite if unsupported),
matching PHP extensions; install the pinned release as root; seed an own
stand with users of each relevant role (anonymous, learner/student,
teacher/manager, admin). PoCs run over HTTP against localhost and as the web
user; capture request/response, server error log, DB state, and FS effects.
`CVE_SANDBOX_NET=none`; SSRF listener on 127.0.0.1 inside the same container.

| class | artifact standard |
|---|---|
| command injection / SSTI / eval RCE | exact HTTP request + response/output or file/process created in sandbox with marker command output |
| SQLi | script output: extracted/modified data, or boolean/time-oracle divergence with request/response pair |
| authz / IDOR / privilege escalation | pair of requests/responses with tokens of two roles showing unauthorized object read/modify/action |
| auth bypass / session / token | request pair with/without crafted cookie/token; before/after role or accepted forged token |
| upload → RCE | uploaded file executed in sandbox, marker in response/log; exact multipart request |
| path traversal / LFI / install abuse | content of known file echoed, or file created outside target dir / `install.php` side effect |
| deserialization / phar | payload + magic-method call path evidence + final sink effect (file/process) |
| SSRF | internal listener log (request line + source = target process) |
| XXE | local file content echoed into parse result/response |
| zip-slip / archive extraction | file created outside extraction dir (`ls` before/after) |
| weak RNG / token prediction | prediction script + accepted forged token/session |
| header / mail injection | raw HTTP response with injected header/redirect or mail log |
| CSRF | state-changing request accepted without/with forged token across sessions |

## 6. Stage deltas vs C/C++ and Python runs

- **Intake**: pin by release tag; history from NVD CPE-filtered + GHSA repo
  advisories (credits, CVSS 3.1) + `fetch-history.py --osv Packagist`; copy
  stack-profiles § PHP + this playbook into `kb.md`; map version branches
  (LTS vs current) and threat-model exclusions; record web+DB sandbox needs.
- **Scout**: slice by **endpoint/feature family** (legacy AJAX handlers,
  webservices/SOAP, REST API, upload/import, auth/session, LP/SCORM/import,
  admin/install), not only by directories; LoC band 5–15%, prioritize churned
  and fresh-fix neighborhoods; record required role for reachability.
- **Analyst**: checklist + falsification mandatory; trace auth middleware/
  capability check to the actual sink; run gadget hunt for deserialization;
  skip sites fixed at pin by version range; prefer pre-auth/low-priv paths.
  Card includes route/script, role, payload sketch, impact hypothesis.
- **Triage**: docker web+DB, install fixture, multi-role sessions, curl/mitm
  request logs; no ASAN; behavioral artifacts per table; time-based SQLi needs
  calibrated baselines; only own stand.
- **Exploitdev**: chains are the norm (authz gap → upload → RCE; traversal →
  include/install → admin; SSRF → metadata/creds → RCE; session
  deserialization → RCE). Calibrate CVSS 3.1 vector honestly (AV:N, PR:N/L,
  UI:N/R, S:C when crossing components); low-priv vs admin changes the score.
- **Patcher**: minimal PHP patch + regression test (PHPUnit or curl script),
  RED-GREEN discipline; semgrep/ripgrep variant sweep of the root cause.
- **Report**: route per SECURITY.md (private GitHub Security Advisory for
  GitHub-CNA projects; never a public issue); affected ranges per branch
  (`<1.11.x`, `<2.x`); include two-role evidence, exact pinned versions, and
  the CVSS 3.1 vector justification; NVD may rescore later, so put the vector
  in the advisory.

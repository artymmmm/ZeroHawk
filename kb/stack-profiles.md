# Stack profiles: what to check first

Purpose: given the target's stack, provide a mandatory first-pass checklist and the shape of the confirming artifact. This is NOT a CWE reference — the models know it. This is a "stack → classes → verification" map tied to the pipeline contracts (findings.jsonl, evidence/, sandbox).

Intake determines the profile and copies the relevant sections into `runs/<run>/kb.md`; the analyst must work through the checklist for their target and report on every item (found / ruled out, and why).

**The checklist is a lower bound, not an upper one.** The mandatory bar guarantees that the typical classes are not missed — and that is all. The territory outside the checklist is not "not recommended": it is a normal place for findings — non-standard classes, their combinations, logic bugs, previously unknown techniques. Per OpenAI's experience, agents found fundamentally new exploitation techniques that appeared on no known list; a search bounded by the checklist will never produce such findings. The reporting discipline is the same either way: checklist items get "found / ruled out", everything else is reported freely, to the same artifact standard.

## Version-pinned references (mandatory checklist item, every profile)

Every behavior claim must be verified against documentation of the EXACT versions recorded for the target (`target.json` `version_pinned`, scout notes: language runtime, framework, key libraries) — not "latest" docs. Wrong-version docs make the claim an assumption: state it as such in the card, with what would confirm or refute it. Per-stack pointers (pin the version line):

| Stack | Pin references to |
| --- | --- |
| C/C++ | cppreference per language standard; project docs/ABI pages for the pinned release |
| Java | JDK API docs for the pinned line (default behavior differs across JDKs); framework docs for the pinned minor |
| Python | docs.python.org/\<version\> (stdlib behavior changes between minors); PEP status for the pinned version |
| PHP | php.net manual per version (semantics of `==`, arrays, scope changed across majors); framework docs pinned |
| JS/Node | MDN per language version; Node API docs for the pinned release line |
| Go | pkg.go.dev per module version; go.mod toolchain line |

This section is part of the kb pack intake copies into `runs/<run>/kb.md`; analysts report per checklist item which doc version backed the claim.

## Tool lane (step 1, orchestrator, agent-free)

Deterministic scanners/linters are run ONCE by the ORCHESTRATOR right after intake (`scripts/tool_prepass.py` → `runs/<run>/tools/`: raw reports + per-tool `status.jsonl`) — tool coverage never depends on agent behavior. The lane runs inside `cvehunt-static` (build once: `docker build -f lab/Dockerfile.static -t cvehunt-static .`, then `bash lab/run_lane.sh <target> <run_dir>`); the host-side fallback is `python3 scripts/tool_prepass.py` with the eight tools installed by `bash scripts/bootstrap_tools.sh` (idempotent; `--check` previews). Consolidation (step 4: `scripts/consolidate_tools.py` for the mechanical screen + the `consolidator` subagent for per-row judgment) merges security-relevant findings with the analyst registry. Consumption rules for every downstream stage: tool output is a candidate signal (scout queue boost, consolidation hypothesis cards) and a falsification aid (analyst, triage) — NEVER a verdict; a partial/failed/not-installed tool run means unknown coverage for that stack, not a clean file; statuses are recorded per tool, per run.

## C/C++: parsers, codecs, format libraries

- Surface: attacker-controlled lengths/offsets/counters from a file or protocol → memcpy/indexing/allocation.
- Checklist: bounds (length vs buffer, off-by-one, WORD/DWORD signedness), integers (count*size overflow, truncation), lifetime (UAF, double free, free on error paths), ownership (who owns the buffer, free through a foreign pointer), races (single-threaded ≠ safe global structures), debug paths (`#ifdef DEBUG`, unreachable by default), alloc bombs (a counter from the file → calloc with no upper limit).
- Tools: an ASAN/UBSAN build in the sandbox; a cppcheck/clang-tidy pre-pass; AFL++ when a harness exists.
- Artifact: a sanitizer trace naming the function from the finding card.

## C/C++: kernel / drivers

- Surface: syscall/ioctl/netlink reachable from unprivileged.
- Checklist: usercopy bounds, refcounts (leak → UAF), locks (which ones actually protect the object), copy_to/from_user on untrusted lengths, integer truncation at the user/kernel boundary, non-standard ioctls without privilege checks.
- Tools: a KASAN/KCSAN kernel in the VM backend; a syzkaller corpus over the syscall surface.
- Artifact: a crash with a KASAN trace in the VM console (`sandbox.sh console`).

## Memory-safe + unsafe barrier (Rust unsafe / Go cgo / JNI / C-extension)

- Surface: the barrier itself — unsafe blocks, cgo calls, C extensions of Python/Node.
- Checklist: invariants that safe code assumes hold (Rust slice length vs C buffer length), pointer lifetimes across the boundary, panics/exceptions inside extern calls, transmute.
- Tools: ASAN across the FFI boundary; clang analysis on the C part.
- Artifact: a sanitizer trace with a frame inside an unsafe block/library.

## Web applications (any language, own stand)

- Surface: endpoints, roles, sessions, uploads.
- Checklist: per-object authz (IDOR: swapping an ID in the request under someone else's session — the most fruitful class), injections (SQL/NoSQL/templates/commands), SSRF (a URL from the request → outbound), upload handling (content-type confusion, path traversal on save), deserialization, CSRF/session flags, races on repeated requests (balances, limits).
- Tools: semgrep over sinks; manual requests against your own stand via a proxy log (mitmproxy).
- Artifact: a request/response pair — expected vs observed, with tokens of two test roles.

## CLI tools

- Checklist: argv/environment handling, path traversal via an input path, symlink races on temporary files, format strings, injection into output/logs.
- Artifact: the launch script + output demonstrating the boundary crossing (a file outside the sandbox directory, another process).

## Network daemons / protocol parsers

- Checklist: parsing before authentication, length fields vs the actual frame, resource DoS (allocations from headers), incomplete validation on resynchronization.
- Tools: boofuzz/Peach on your own stand; AFL++ over frame encodings.
- Artifact: a daemon crash with a trace + a minimal reproducing frame (hex dump).

## Archivers / file extraction

- Checklist: zip-slip (paths with ../ on extraction), symlinks in an archive, entry counters with no limit, decompression bombs, name collisions.
- Artifact: a file created outside the target extraction directory.

## Crypto-using code

- Checklist: not what the model knows (ECB is bad) but the link-ups: a nonce from an attacker-controlled source, secret comparison without constant-time, keys in logs, IV reuse in the protocol.
- Artifact: a script demonstrating nonce predictability/a timing leak on the stand.

## Managed languages: common root and idioms

The common root (identical for Python/PHP/JS, covered by the Web applications profile):
injections (SQL/templates/commands), path traversal, SSRF, per-object authz (IDOR),
upload handling, races on business logic, crypto link-ups. Below — only what
DIFFERS: idiomatic sinks and chains. Bots (semgrep/CodeQL/Dependabot) know the
generic patterns; findings live in the idioms bots do not cover. "Fixed at pin"
verification in these ecosystems is by release version (not commit-ancestor);
vulnerability history comes through OSV/GHSA
(`fetch-history.py --osv <ecosystem> <package>`), NVD coverage is weaker.

### Python

- Surface: deserialization, subprocess/shell, paths and archives, the eval family, the FFI barrier (C extensions inherit the entire C checklist above).
- Checklist:
  - Deserialization: pickle (RCE by design — look for any pickle.loads on data from outside), yaml.load/yaml.FullLoader (gadget chains, the CVE-2020-14343 class: FullLoader is NOT safe), marshal/shelve.
  - Commands: `shell=True` + string-assembled argv; os.system; hand-rolled escaping instead of shlex.quote/subprocess lists.
  - eval/exec on configs and data; format-string/info-leak: `"{0.__class__.__init__.__globals__}".format(obj)`; f-string SQL.
  - Paths: `os.path.join("/etc", "/passwd")` → `"/passwd"` (an absolute second argument silently discards the first); open() on a user-supplied path; zip extract without member normalization (zip-slip); **tarfile.extractall** (traversal via `../`/absolute member names — the CVE-2007-4559 class).
  - ReDoS: catastrophic backtracking at attacker-length input.
  - XML: lxml/ElementTree XXE, missing defusedxml.
  - Web idioms: Jinja2 SSTI, DEBUG=True leaks, SQL via text()/raw f-strings instead of the ORM, PIL decompression bombs (Image.MAX_IMAGE_PIXELS bypassed pre-auth).
  - FFI: C extensions (lxml, PIL, psycopg) — the "memory-safe + unsafe barrier" profile.
- Tools: a semgrep + bandit pre-pass; pip-audit for known-fixed; a PoC in a venv on your own stand; ASAN over the C extension for an FFI finding.
- Artifact: a script with a payload + the observed effect (an executed command/file/a leaked global); for FFI — an ASAN trace.

### PHP

- Surface: unserialize gadgets and phar://, the include family, upload blacklists, WP idioms.
- Checklist:
  - **unserialize() on user data** — the signature class: gadget hunting across the codebase's own classes (magic __wakeup/__destruct/__toString → sink); **phar://** — file_exists/getimagesize on user input triggers unserialize of phar metadata.
  - SQLi: string concatenation instead of prepared statements; `$wpdb->query("... $_REQUEST[...]")` (WP idiom).
  - LFI→RFI: include/require with a user-controlled segment; the php://filter wrapper (source code as base64), data://, zip://.
  - Upload: an extension blacklist instead of a whitelist; double extension (.php.png); .htaccess upload; trusting content-type/getimagesize.
  - Commands: system/exec/shell_exec/passthru/backticks; escapeshellarg on the last argument only (a classic bypass).
  - Logic traps: `==` instead of `===` (magic hashes: `"0e123"=="0e456"` is true), in_array without strict, md5 for tokens, session fixation.
  - Outdated but alive in legacy code: $$var, create_function, preg_replace /e.
  - WP plugins: AJAX handlers without current_user_can (nopriv + a missed role check = the #1 class), missing CSRF nonce checks, options serialized with unserialize.
- Tools: semgrep (p/php); a docker php-fpm image on the stand; a gadget PoC built from the codebase's own classes.
- Artifact: the PoC object + the fired magic method/sink; for authz — a request pair with tokens of two roles.

### JS / Node

- Surface: prototype pollution, exec-vs-spawn, paths, templates, ORM injections.
- Checklist:
  - **Prototype pollution**: merge/extend/deepclone of user JSON (`__proto__`, `constructor.prototype`) → sinks: child_process arguments, template engine options, configs; client-side: `jQuery.extend(true, {}, user)`. The pollution→RCE chain is the main trophy class.
  - Commands: `exec` with a string goes through sh -c (injection of `$(...)`/backticks); `spawn` with an argument list is safe — look for exec/execSync with concatenation.
  - Paths: path.join does NOT normalize `../`; res.sendFile with an escape from root; unzip libraries without member sanitization.
  - Templates: SSTI in EJS/Eta/nunjucks (historical RCE via options/rendering a user-supplied template).
  - ORM: operator injection (Sequelize where: `{"$like"...}`), Mongo `$where`/`$ne` auth bypass.
  - auth: JWT alg:none/unverified header, missing CSRF on state-changing endpoints.
  - the vm module as a "sandbox" — NOT a security boundary (a classic escape); eval/Function on configs.
  - ReDoS: vulnerable regexes at attacker lengths.
  - Deserialization: node-serialize (IIFE in the payload), serialize-javascript escaping bypasses.
- Tools: semgrep (p/javascript), npm audit; a ReDoS check with crafted input and timing; pollution — before/after prototype dumps.
- Artifact: a before/after prototype dump + the effect at the sink; for RCE — a file/process in the sandbox; a timing table for ReDoS.

### Java

- Surface: JVM deserialization, expression/script engines and their sandboxes, HQL injection, XXE, SSRF via URLConnection, zip-slip, the permission model of monoliths (wiki/portal/Jenkins class).
- Checklist:
  - **Deserialization**: `ObjectInputStream.readObject` on data from outside (stored payload/cookie/import); XStream before 1.4.18 — allow-by-default (RCE by design); Jackson `enableDefaultTyping`/`@JsonTypeInfo` on user JSON; the gadget inventory is built from the dependency tree (shaded commons-collections/beanutils/groovy/rome/xalan), not from the repo's own classes.
  - **Expression/script engines** (the signature class of Java monoliths): `ScriptEngine.eval|Velocity.evaluate|GroovyShell.evaluate|SpEL parseExpression|JEXL` on user data; sandbox escapes (Groovy `SecureASTCustomizer`, Velocity `.class` access, SpEL `T(...)` vs `SimpleEvaluationContext`); the key question is which principal's permissions gate the sink: the permissions of the content's LAST EDITOR vs the executing user (the XWiki CVE-2025-24893 script macros class, KEV); preview/email/scheduler render contexts may silently elevate permissions.
  - **HQL/SQLi**: concatenation in `createQuery`; sort/dir/column parameters (identifiers are not bound — the CVE-2025-52472 class); HQL without UNION but with subselect; an entity name from user input = an arbitrary entity.
  - **XXE**: every factory on the parse path (DocumentBuilderFactory/SAXParser/XMLInputFactory/TransformerFactory/SAXReader) without `disallow-doctype-decl`/`accessExternalDTD` on the SPECIFIC instance; defaults depend on the JDK version — verify on the pinned JDK.
  - **SSRF**: `new URL` + `openConnection` from a request; `file://`/`jar://` schemes without an allowlist; redirect following; a DNS rebinding window between `getByName` and connect.
  - **Paths/archives**: `ZipEntry.getName()` without canonical-path containment (zip-slip); a canonical check BEFORE opening the file is bypassed with a symlink; `getResourceAsStream` on a user path = classpath reads (WEB-INF, secrets).
  - **Commands**: `Runtime.exec(String)` — NOT a shell (tokenizes on spaces, `;`/backticks are dead); real injection = an assembled `sh -c` wrapper or option injection (`-D...`, `--config path`). Falsification: the string form without metacharacters is not a finding.
  - **Crypto/RNG**: `java.util.Random` for tokens (predictable), MD5/SHA1 for secrets, `Cipher.getInstance("AES")` = ECB by default; remember-me/reset tokens from `Random` = the predictable-token class.
  - **Authz model**: REST endpoints without `@RolesAllowed`/`@PreAuthorize` where neighbors are covered; permissions checked at the UI-render level but not on the state-changing endpoint; tenant/wiki-farm scope confusion (monolith IDOR); web.xml filter chains bypassed via path normalization (`..;`, encoding, dispatch FORWARD/ERROR).
- Tools: a manual grep pre-pass over sink idioms (CodeQL/semgrep bots cover the generic, not the idioms); `mvn dependency:tree` for the gadget inventory; JUnit/curl regression on the patcher; the stand is the vendor's official docker image (tomcat/jetty + WAR + DB), multi-role seeds, a JDK on the pinned line (Nashorn removed in JDK 15+).
- Artifact: a two-role request pair for authz; a gadget trace (stack trace readObject→gadget→sink) for deserialization; a marker file/process + the registering vs executing user's permissions for RCE via script macro; the content of a known file for traversal/XXE.

### Go

- Surface: argument injection into helper binaries (git/ssh/docker plumbing — the signature class of Go forges), SSRF-by-feature (webhooks/mirror/proxy = the product), path containment after filepath.Join, ORDER BY injection in xorm/gorm, mass assignment via json.Unmarshal into exported fields, math/rand tokens.
- Checklist:
  - **Argument injection**: `exec.Command` never runs a shell — injection = user data as an argv element of a helper binary: git `-c core.sshCommand=...` / `--upload-pack` / `--config` (= RCE), ssh `-oProxyCommand`, docker `--config`. Falsification: `;`/backticks in argv are inert; real shell injection only with a `sh -c` wrapper.
  - **Path containment**: `filepath.Join(base, "../../x")` cleans the result but does NOT contain it — the check must be on the JOINed/CLEANed path (`filepath.Rel` or a prefix check on Abs+Clean); `http.ServeFile` rejects `..` in r.URL.Path but not programmatic paths from the DB.
  - **SSRF**: http.Client by default follows up to 10 redirects, including scheme downgrades; `url.Parse` accepts backslash/`///host`; no custom `DialContext` = a rebinding window; webhooks/mirror store attacker URLs and fire with the server's permissions.
  - **SQL**: identifiers (ORDER BY/sort/column) are not bound — concatenation; xorm `SQL()/Where()` and gorm `Raw()/Expr()/Order()` with user fragments.
  - **Mass assignment**: `json.Unmarshal(body, &obj)` overwrites every exported field present in the JSON (admin/role/owner) — no DTO/allowlist = a finding; gorm `Updates(struct)` writes all non-zero fields.
  - **RNG**: `math/rand` for tokens (before Go 1.20 the global source is deterministic) instead of crypto/rand; demonstrate predictability on the pinned toolchain.
  - **JWT**: `jwt.Parse` without `ValidMethods` = alg confusion; `subtle.ConstantTimeCompare` missing on token/OTP comparison.
  - **Authz**: routes without auth middleware where neighbors are covered (Go has no annotations — look at the router registration block); an admin check on list but not on sub-actions; the API-token path skips the 2FA checks of the web path.
  - **Archives**: tar/zip `Header.Name` without containment (zip-slip), extraction without size/count limits.
- Tools: golangci-lint pre-pass at intake (signal, not verdict); a grep pre-pass + a `go.mod`/`go.sum` inventory (the dependency-tree analogue — the binary = the surface); the stand is the vendor's official docker image on the pinned tag; `go test` regression on the patcher; the CGO/SQLite driver must match the pinned build (mattn vs modernc).
- Artifact: constructed argv (log/debug) + a marker process for arg injection; the internal listener's log for SSRF; a two-role request pair for authz; object state before/after for mass assignment; a predicted token + an accepted request for RNG.

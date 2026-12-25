# Java stack playbook — stage-by-stage instructions

Operational instructions for hunting in Java targets (wiki/portal monoliths,
Spring Boot apps, servlet WARs, Maven/Gradle libraries, macro/template
engines, JVM deserialization surfaces). The quick checklist lives in
`kb/stack-profiles.md` § Java; this playbook is the deep version: screening,
entry-point map, sink greps, Java semantics, falsification patterns,
sandbox/artifact contracts, and the deltas vs C/C++, PHP and Python runs.
Intake copies BOTH the stack-profiles checklist and this playbook into
`runs/<run>/kb.md`.

## 0. Target shapes and screening

Four shapes, ranked by expected yield for CVSS 3.1 >= 8.0:

1. **Java web monolith with a scripting/rights layer** (wiki/portal class:
   XWiki, Liferay, Nuxeo, Jenkins) — highest yield: the product ships a
   script-macro/template feature (Velocity/Groovy/SpEL/JEXL) guarded by a
   rights model; the bug class is a **missing or incorrect right check or a
   sandbox escape**, which is 8.8–9.8 by construction. Add REST APIs,
   HQL/SQL, import/export, multi-tenant surfaces (wiki farm / folders /
   views) on top.
2. **Spring Boot / Spring MVC app or framework plugin** — controllers +
   Spring Security; bugs are authz per object, SpEL/OGNL injection,
   actuator/dev-tools exposure, multipart/upload handling, SSRF via
   RestTemplate/WebClient.
3. **Java library / parser / format engine** (JSON/XML/YAML/archive,
   template engines, PDF/office readers) — deserialization, XXE, SSRF,
   traversal; gadget value realized only when a host app feeds attacker
   data — check reachability in the flagship app before filing.
4. **Plugin/extension/macro repo** — often outside core's advisory scope;
   check SECURITY.md; macros and renderers commonly escape the core
   sandbox and ARE scored against the host product.

Screening rules (before spending a run):

- **Bug bounty check**: SECURITY.md pointing to HackerOne/Bugcrowd/Intigriti
  (Roundcube→Nextcloud pattern) or huntr.com (MLflow pattern) → skip.
- **Bot saturation check**: `.github/workflows/` or CI config with
  codeql/semgrep/SonarCloud/Snyk → demote. SpotBugs/ErrorProne/Checkstyle/
  PMD are lint — note, don't auto-skip. Jenkins-class targets with
  AI-security-program credits in advisories = saturated, avoid.
- **Pressing metrics**: commits/6mo, security-ish commit fraction (grep
  `secur|cve|xss|inject|traversal|ssrf|rce|csrf|bypass|authz|deserial|escape|sandbox|privilege`),
  same-day freshness, release cadence, supported version lines.
- **History**: NVD CPE-filtered records (`cpe:2.3:a:<vendor>:<product>`) +
  the project's own security page (many Java vendors run their own advisory
  page + JIRA issue tracker: XWiki `security.xwiki.org` + `XWIKI-NNNN`,
  Jenkins advisories, Apache OFBiz) + `scripts/fetch-history.py <product> --osv
  Maven <group:artifact>` for library targets. Record the advisory path:
  GitHub CNA, vendor-reserved CVEs (Apache/Jenkins/XWiki reserve their own),
  or MITRE. NVD lags badly on CNA-fast vendors — count by CVE-ID year, not
  only by published date.
- **Branch reality**: Java vendors maintain long LTS lines (XWiki 15.x/16.x,
  Jenkins weekly/LTS). Check which lines receive fixes and take the newest
  supported line's latest patch as the pin.
- **Threat model**: script-macro and template features executed BY privileged
  users are features, not findings — the finding is privilege-boundary
  crossing (low-priv registration/execution, import bringing scripts in,
  multi-tenant leaks). Read SECURITY.md for declared exclusions (Jenkins:
  plugins each have own scope; XWiki: macros needing programming right are
  admin-feature).
- **Advisory culture**: private advisory route exists, recent advisories
  credit external reporters, no wontfix culture for RCE/auth-bypass/SQLi.
  High self-credit share (project team crediting itself) = low competition —
  good for us, verify they accept external reports at all.

## 1. Pinning and "fixed at pin"

Pin by **release tag** of the artifact users deploy (vendor WAR/ZIP, official
docker image tag, Maven release). Record: tag, commit sha, JDK compatibility
line, servlet container (embedded Tomcat/Jetty vs external), build tool
(Maven wrapper version — old targets need old JDKs to build). Verify "fixed
at pin" by **version ranges from the vendor's advisory/JIRA-fix-version and
OSV** — Java fixes land with `fixVersion` in JIRA, and backports to LTS lines
are not commit-ancestors of newer-line tags. Keep HEAD and the latest release
of each supported line available read-only for revalidation; a finding fixed
in an unreleased commit = "fixed-in-develop" card, not a 0day.

Record in `target.json`: JDK version(s), Maven/Gradle wrapper version, DB
engine (HSQLDB default vs MySQL/PostgreSQL prod-parity), servlet container,
install procedure (WAR deploy vs docker image), whether the run needs the
vendor's official image (preferred — matches what users run).

## 2. Entry-point → class map

| entry point | where to hunt |
|---|---|
| Script macros / template execution (Velocity/Groovy/SpEL/JEXL/Nashorn) | sandbox escapes, missing programming/admin-right check at registration vs execution, preview/inline-rendering paths that execute scripts as the RENDERER's rights, comment/chat/inline macro injection |
| REST API (JAX-RS `@Path`, Spring `@RestController`, custom servlets) | missing auth/authz per object (IDOR), rights checks at collection vs item level, mass assignment via bindable DTO fields, HQL/SQL via sort/filter params |
| Web.xml filter/servlet chains | custom auth filters bypassed by path normalization/`..;`/URL-encoding; filter order assumptions; dispatch modes (FORWARD/INCLUDE/ERROR) skipping auth |
| HQL/SQL/Query modules | HQL injection via ORDER BY/sort/column/filter params (CVE-2025-52472 class); Hibernate `createQuery` concatenation; criteria→raw escape hatches |
| Import/export (XAR/office/archive/XML) | XXE on import, zip-slip on package entries, **imported documents carrying script macros** (privilege boundary via import), unprotected import endpoints |
| Attachment upload/serving | traversal in storage path, SVG/HTML content XSS, content-type sniffing, direct object access without ACL |
| Auth/SSO/OAuth/LDAP/SAML | filter bypass, token predictability, alg confusion, LDAP filter injection, session fixation, remember-me with `java.util.Random` |
| Scheduler/job/queue plugins | stored deserialization payloads, jobs running with elevated rights, admin-only job definition reachable by lower roles |
| Multi-tenant / wiki-farm / folder-scoped features | cross-tenant read/write (scope confusion = the IDOR of monoliths), rights inheritance bugs |
| Dev/admin consoles | actuator/JMX exposure only if default config exposes them; install/upgrade wizards left unlocked (fresh-install window) |

## 3. Sink idioms and greps (the bot-blind layer)

Grep pre-pass; a hit is a candidate — confirm data path from an entry point
and the rights boundary.

- **Deserialization**: `ObjectInputStream|readObject\(|XStream\(|Kryo\(|Hessian|SpelExpressionParser` (never), Jackson `enableDefaultTyping|activateDefaultTyping|@JsonTypeInfo` on user JSON; shaded libs in the dependency tree (`commons-collections|commons-beanutils|groovy|rome|xalan|velocity-tools`) = gadget inventory.
- **Expression/script engines**: `ScriptEngine.*eval|Velocity.*evaluate|Velocity.*merge|GroovyShell|GroovyClassLoader|Ognl|MVEL|JexlEngine|jexl.*createExpression|SpelExpressionParser|parseExpression|TemplateManager|renderTemplate` fed request strings or stored user documents.
- **HQL/SQL**: `createQuery\(` with concatenation/`String.format|+\s*\w+\+`; sort/dir/column params bound into query strings; `JdbcTemplate|nativeQuery|EntityManager.createNativeQuery`; criteria → SQL fragment escape hatches.
- **Commands**: `Runtime.getRuntime\(\).exec|ProcessBuilder` — check list-vs-string form AND whether a `sh -c|cmd.exe /c` wrapper is assembled; `exec(String)` tokenizes on whitespace (no shell metachars) — the injection is in the wrapper, not `;`.
- **XXE**: `DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|SAXReader|TransformerFactory|XMLReader` — verify each factory instance has `FEATURE_SECURE_PROCESSING|disallow-doctype-decl|external-general-entities=false` set on THE instance used, not in a helper never called.
- **Paths/archives**: `new File\(` + request data, `Paths.get|Files.(copy|move|readAllBytes|write)|getRealPath|ResourceUtils`, `ZipEntry.getName\(\)` without canonical-path containment check, `ZipInputStream|ZipFile` extraction loops (zip-slip), `getResourceAsStream\(` with user path (classpath file read).
- **SSRF**: `new URL\(` + request data, `openConnection|HttpClient.*execute|RestTemplate|WebClient.*uri|Jsoup.connect`, missing scheme allowlist, `file://|jar://|ftp://|gopher` reachable, redirect following, DNS pinning absent.
- **Reflection/classloading (sandbox escapes)**: `Class.forName|ClassLoader.(loadClass|defineClass)|URLClassLoader|MethodHandles|reflection.*setAccessible` reachable from script/expression contexts; sandbox customizers (`SecureASTCustomizer|ConditionalInterceptor|Whitelist`) and their bypass surface.
- **Auth/session**: `isUserInRole|hasPermission|checkAccess|@RolesAllowed|@PreAuthorize|@Secured` — count endpoints vs annotated coverage (unannotated = candidate); `getSession\(true|request.getSession` on login; cookie `HttpOnly|Secure|SameSite` in filter/web.xml; `MessageDigest.getInstance\("(MD5|SHA1)"` for tokens, `new Random\(` for secrets (predictable — must be `SecureRandom`), `Cipher.getInstance\("AES"\)` (defaults to ECB).
- **Logic/rights (the monolith layer)**: object id from request → fetch → action without owner/tenant/right check; rights checked at UI-render but not at the state-changing endpoint; rights of the LAST EDITOR vs the EXECUTING user (script-content class); scheduled/imported content executing with author's stale elevated rights.

## 4. Java semantics that scanners miss (verify by reading)

- **Runtime.exec vs shell**: `exec(String)` splits on whitespace via
  StringTokenizer — no shell, so `;`/backticks do nothing; `exec(String[])`
  passes args literally; the real injection is when code builds a
  `sh -c <concatenated>` or passes user data as an OPTION (`-Dkey=value`,
  `--config path`) — option injection, not metachar injection. Know which
  one you are claiming.
- **URL/URLConnection**: `URL.equals`/resolution quirks; `openConnection`
  follows redirects to arbitrary hosts; `URL` accepts `file://`, `jar://`,
  `mailto:` — an SSRF filter on http(s) is bypassed by scheme switch unless
  explicitly allowlisted; `InetAddress.getByName(host)` before connect =
  classic rebinding window.
- **Deserialization reachability**: native `ObjectInputStream` needs a
  gadget on the classpath — inventory the SHADED tree (`mvn dependency:tree`,
  uber-JAR contents), not the repo's own classes; XStream < 1.4.18 is
  allow-by-default (RCE by design); Jackson polymorphic typing on a
  user-fed endpoint is the modern variant; verify the readObject is
  attacker-reachable (stored job payload, cookie, import file) — not a
  test-only helper.
- **XML**: feature names and their effect differ per factory
  (`http://apache.org/xml/features/disallow-doctype-decl` vs JAXP
  `accessExternalDTD`); XInclude resolves if enabled; JAX-B/JAX-WS contexts
  have their own factories — check every one on the parse path; JDK-bundled
  parser defaults changed across JDK versions — pin the JDK reality, not
  the blog post.
- **Expression-language sandboxes**: Groovy `SecureASTCustomizer`
  bypasses (static-method-call allowlist escapes, closure casts) are a
  known hunted class; Velocity reference access to `.class` and tool
  configuration decides escape; SpEL `T(...)` type references unless
  `SimpleEvaluationContext` is used — check which context the code builds;
  the sandbox is the bug surface, "macros are a feature" is the threat
  model — the boundary is the rights check, document both.
- **Rights-model timing**: script content carries rights of its LAST EDITOR
  at execution time, and execution contexts (render as another user,
  preview, email rendering, scheduled job) may elevate or downgrade
  silently — trace which principal's rights gate the sink, not just that a
  check exists.
- **Paths**: canonical-path containment checks done BEFORE opening the file
  (`new File(base, name).getCanonicalPath().startsWith(base)` class) are
  bypassable by symlink creation inside the writable dir and by
  case/separator differences on Windows-targeted paths; ZipEntry names with
  absolute paths and drive letters; `getRealPath` on the servlet context
  vs the exploded WAR layout.
- **HQL**: parameters are bindable but identifiers are not — sort/order and
  column-name params are concatenated somewhere; HQL lacks UNION but
  supports subselects and `EXEC`-less function calls depending on dialect;
  Hibernate `Session.createQuery` with entity names from user input =
  arbitrary-entity read/write.
- **Threads**: servlet singletons hold static mutable state (counters,
  caches, `SimpleDateFormat` — not thread-safe, corrupts on concurrent
  requests) — race windows on check-then-act (`if (hasAccess()) { do(); }`
  across shared state) are real but usually <8 alone; chain to state
  corruption on auth objects when present.
- **Config assumptions**: `-Djavax.xml...` system properties, container
  `server.xml`, `web.xml` security-constraints — deployment details, not
  proof of safety; document the sandbox model honestly (default configs
  only).

## 5. Sandbox and artifact contracts per class

Sandbox: vendor's official docker image when one exists (matches what users
run — e.g. `xwiki:lts-*-postgres`), else `tomcat:<ver>-jdk<ver>`/`jetty` +
the target's WAR + DB (HSQLDB embedded acceptable only if it's the default
distribution; MySQL/PostgreSQL for prod-parity claims). Install the pinned
release as the image prescribes; seed an own stand with users of each role
(anonymous, authenticated, admin) and, for multi-tenant targets, a second
tenant. PoCs over HTTP against localhost; capture request/response, server
log (`catalina.out`/app log), DB state, FS effects. `CVE_SANDBOX_NET=none`;
SSRF listener on 127.0.0.1 inside the same container. JDK on the stand must
match the target's supported line (script-engine availability differs —
Nashorn removed in JDK 15+, GraalJS optional).

| class | artifact standard |
|---|---|
| script-macro / expression RCE | exact HTTP request + rendered output / marker file / process in sandbox; rights of the registering user vs executing principal both shown |
| deserialization (native/XStream/Jackson) | payload + gadget call trace (stack trace readObject→gadget→sink) + final effect (file/process) |
| SQLi / HQLi | extracted/modified data, or boolean/time-oracle divergence with request/response pair; sort-injection shown via extracted column data |
| authz / IDOR / privilege escalation | request pair: same object id, tokens of two roles, unauthorized action observed on the lower role |
| rights-boundary via import/macro | imported/stored content defined by a low-priv user, executed with elevated rights, + the right check absent/incorrect (code line) |
| XXE | local file content echoed into parse result/response |
| SSRF | internal listener log (request line + source = target process); scheme-bypass variant shows the allowlist absence |
| zip-slip / archive / XAR import | file created outside extraction dir (`ls` before/after), or imported document executed |
| path traversal / classpath read | known file content echoed (WEB-INF config with a secret marker) |
| command/option injection | process artifact + marker output; for option-injection, the mutated process invocation shown |
| auth bypass / session / token | request pair with/without crafted token; accepted forged token or fixedation demonstrated |
| weak RNG / token prediction | prediction script (replicated PRNG state) + accepted forged token/session |

## 6. Stage deltas vs C/C++, PHP and Python runs

- **Intake**: pin by release tag of the shipped artifact; history from the
  vendor security page + NVD CPE-filtered + `fetch-history.py --osv Maven
  <group:artifact>`; copy stack-profiles § Java + this playbook into kb.md;
  map version branches and the rights-model threat model; record
  JDK/container/DB sandbox needs; build gadget inventory is a scout job.
- **Scout**: slice by **module family** (REST resources, macro/rendering,
  import/export, auth/SSO, scheduler, tenant/scoping, admin/install), not by
  directories alone; LoC band 5–15%; prioritize JIRA `fixVersion` set but
  unreleased commits (fresh-fix neighborhoods) and REST/macro surfaces.
- **Analyst**: checklist + falsification mandatory; trace the rights model
  (which principal, which right, which layer — UI vs endpoint vs filter) to
  the actual sink; run the gadget/dependency inventory for deserialization
  claims; skip sites fixed at pin by fix-version ranges; prefer pre-auth and
  low-priv paths; card includes route/macro, required role, rights crossed,
  payload sketch, impact hypothesis.
- **Triage**: docker vendor image at pin, multi-role seeds, curl PoC loop;
  no ASAN (JVM); behavioral artifacts per the table; HQLi time-based needs
  calibrated baselines; own stand only, network none.
- **Exploitdev**: chains are the norm (HQLi → credential/admin hash → macro
  RCE; import → stored script → RCE; SSRF → internal admin endpoint; tenant
  confusion → admin content → script execution). Calibrate CVSS 3.1 honestly
  (AV:N, PR per the vendor's convention, UI, S:C when crossing tenant/admin
  boundaries); pre-auth sandbox escape = 9.8 lane, low-priv RCE = 8.8.
- **Patcher**: minimal patch + JUnit regression test (or curl script against
  the stand), RED-GREEN discipline; ripgrep variant sweep of the root cause
  across sibling endpoints/macros.
- **Report**: route per SECURITY.md (vendor security page / JIRA security
  issue / private GHSA — never a public issue first); affected version
  ranges per maintained line; include the two-role evidence, exact pinned
  version and docker image digest, the CVSS 3.1 vector justification, and
  the rights-model explanation (vendor triage needs the boundary, not just
  the sink).

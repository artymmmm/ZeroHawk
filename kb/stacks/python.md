# Python stack playbook — stage-by-stage instructions

Operational instructions for hunting in Python targets (pure-Python apps,
libraries, CLI/data tools, web backends). The quick checklist lives in
`kb/stack-profiles.md` § Python; this playbook is the deep version: screening,
entry-point maps, sink greps, falsification patterns, sandbox/artifact
contracts, and the deltas vs a C/C++ run. Intake copies BOTH the
stack-profiles checklist and this playbook into `runs/<run>/kb.md`.

## 0. Target shapes and screening

Four shapes, ranked by expected yield per run:

1. **Pure-Python file parsers / converters** (py7zr, pypdf class) — no bots, no
   fuzzers, path/deserialization/decompression-bomb surface. Highest edge.
2. **Data tools with a web UI** (mlflow, gradio class) — parser surface AND
   endpoint surface (authz, SSRF, upload) in one target. Largest attack area.
3. **Web backends / self-hosted apps** — IDOR, authz, session logic.
4. **C-extension boundary** (lxml, PIL class) — the "memory-safe + unsafe
   barrier" profile applies; full C checklist with ASAN on the C part.

Screening rules (before spending a run):

- **Bug bounty check**: SECURITY.md mentioning HackerOne/Bugcrowd/intMOB →
  skip (findings belong to the BB program).
- **Bot saturation check**: `.github/workflows/` containing codeql.yml /
  semgrep / snyk actions, or an active Dependabot → demote (generic injection
  patterns get picked within hours of a release).
- **Pressing metrics** (same rubric as C): commits/6mo, security-ish commit
  fraction (grep `secur|cve|xss|inject|traversal|sanitiz|escap|ssrf|rce|vuln|auth|csrf|hardening`),
  same-day freshness, release cadence.
- **History**: `scripts/fetch-history.py <product> --osv PyPI <package>` — OSV/GHSA
  coverage is better than NVD for pip; recent GHSA clusters = fix
  neighborhoods to variant-hunt.
- **Advisory culture**: SECURITY.md present, publishes GHSAs (GitHub CNA
  issues CVEs for any language, bar is low).

## 1. Pinning and "fixed at pin" (differs from C)

Pin by **release tag**, not by commit HEAD: the artifact users run is the
`pip install` build. Record in target.json: `version_pinned = <tag>`, and the
commit sha of that tag. Known-fixed verification is by **version ranges from
OSV records** (easier than commit-ancestor checks — the OSV affected-versions
field is the authoritative list). Do NOT re-find what OSV marks fixed for the
pinned version; hunt the same classes in neighboring modules.

## 2. Entry-point → class map

| entry point | where to hunt |
|---|---|
| CLI reads a file | parser module → sinks below (deserialization, tarfile/zip extract, eval-on-data, ReDoS, decompression bombs) |
| HTTP endpoint | authz per-object (IDOR), raw SQL, template rendering, upload handling, SSRF |
| background worker / task queue | celery pickle payloads, job deserialization |
| import of user-supplied config/plugin | yaml.load, eval/exec, `__import__` |
| file upload flow | content-type confusion, traversal on save path, image decompression bombs (PIL `Image.MAX_IMAGE_PIXELS` reachable pre-auth) |

## 3. Sink idioms and greps (the bot-blind layer)

Pre-pass greps over the tree (then confirm by reading the data path — a grep
hit is a candidate, not a finding):

- Deserialization: `pickle.loads|cPickle|yaml.load\(|yaml.full_load|yaml.unsafe_load|marshal.loads|shelve.open`
- Commands: `shell=True|os.system|os.popen|subprocess.call\(.*shell|Popen\(.*shell`
- eval family: `eval\(|exec\(|__import__|compile\(|getattr\(.*request|setattr\(.*request`
- Format-string infoleak: `\.format\(.*\{|%[^s%].*%[^s%]` on user objects (the
  `{0.__class__.__init__.__globals__}` class)
- Paths/archives: `tarfile|extractall|ZipFile|os.path.join|send_file|send_from_directory|open\(.*request|getcwd`
- Raw SQL: `execute\(f["']|execute\(["'].*%|execute\(.*\.format\(|text\(` (SQLAlchemy text)
- SSRF: `requests\.(get|post)|urlopen|httpx\.|urllib\.request|socket\.connect` fed by request fields
- Templates: `render_template_string|Template\(|from_string\(|jinja2\.Environment\(` (SSTI)
- XML: `lxml|ElementTree|xml\.sax|etree\.parse` without defusedxml (XXE)
- TLS abuse (transport class): `verify=False|CERT_NONE|check_hostname=False`
- Auth: `jwt\.decode|session\[|csrf|SECRET|secrets\.|token_hex` (predictable tokens, alg confusion)

Python-specific semantics that scanners miss (verify by reading):

- `os.path.join("/a", "/b")` → `"/b"`: an absolute second argument silently
  discards the base — the classic traversal-on-save bug.
- `tarfile.extractall()` is traversal-by-default (member names with `../` or
  absolute paths); the CVE-2007-4559 class is everywhere.
- `yaml.FullLoader` is NOT safe — gadget chains reach `subprocess` via
  constructor injection (CVE-2020-14343 family).
- `subprocess` with a LIST is safe from shell metacharacters; with
  `shell=True` or a STRING it goes through `sh -c` — the list-vs-string
  confusion is the finding.
- `hashlib.md5` on tokens, `random.random()` for secrets, `time`-seeded
  `random` — predictability class.
- Celery with pickle serializer = RCE by configuration; check the broker
  exposure in the threat model first.

## 4. Falsification patterns (typical non-findings — check before filing)

- `yaml.safe_load` already used; or the loaded config is operator-owned, not
  attacker-controlled (trace the actual data path to an entry point).
- `shell=True` with a fully static string (no user data in the argv).
- `eval` on code the same actor wrote (own config, not network/file input).
- Path traversal in a CLI where the user names their own files — not a
  finding without an escalate (symlink planter, shared dir, privilege gap).
- ReDoS where the input length is bounded upstream (request size limits).
- `pickle.loads` on data written only by the server itself — check the
  write path, not just the read path.
- SQL via ORM filter expressions with sanitized key whitelists.
- Upload handlers that already whitelist extensions AND verify magic bytes.

## 5. Sandbox and artifact contracts per class

Sandbox: docker backend, image `python:<ver>-slim` (cvehunt-toolbox if C-ext
work is expected). Install target at pin as root (`pip install .` or
`pip install <pkg>==<ver>`), run PoCs as `nobody` via `sandbox.sh exec`.
Network stays `CVE_SANDBOX_NET=none`; SSRF demos use a listener on
127.0.0.1 inside the same container (proves server-side reach without
external hosts).

| class | artifact standard |
|---|---|
| command injection | PoC script + file/process created in sandbox + the exact command string in output |
| SSTI / eval RCE | render output showing executed expression (stdout artifact) |
| deserialization | payload + magic-method call trace (`__reduce__`/`__wakeup` analog) + final sink effect |
| raw SQLi | script output: extracted/modified data, or boolean/time-oracle divergence with request/response pair |
| path traversal / zip-slip | file created outside the extraction dir |
| SSRF | internal listener hit log (request line + source = target process) |
| ReDoS | timing table: input length × wall time, >10s at craftable size |
| authz / IDOR | request/response pair with tokens of two roles (web profile standard) |
| decompression bomb | measured memory/CPU at small input, with allocation ceiling |
| XXE | local file content echoed into the parse result |
| FFI (C-ext) | ASAN trace with the frame in the C extension (C profile standard) |

## 6. Stage deltas vs a C/C++ run

- **Intake**: same methodology; pin = release tag; OSV history via
  `--osv PyPI`; copy stack-profiles § Python + this playbook into kb.md.
- **Scout**: slices by module/entry-point (parser module, endpoint group,
  worker queue), LoC band 5–15% unchanged.
- **Analyst**: checklist above + falsification list mandatory per card; C
  extension files route to the unsafe-barrier profile.
- **Triage**: no ASAN build needed (except FFI); PoC scripts are cheap —
  venv in the sandbox, iterate parameters. Artifact table above decides.
- **Exploitdev**: chains are the norm (pollution/gadget → sink): reasoning
  heavy, same ~30-step stop rule.
- **Patcher**: same minimal-patch discipline; regression test in pytest.
- **Report**: GitHub Security Advisories private draft (same channel as the
  C-profile route), auto-CVE via GitHub CNA; affected versions from git tags;
  include the requirements/version pin in the advisory. PyPI users get the
  advisory via OSV/pip-audit automatically once published.

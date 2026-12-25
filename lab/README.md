# Sandbox contract

All target and exploit runs go through `sandbox.sh`, never directly. The agent works with five operations, regardless of the backend:

### Prerequisites (macOS)

On macOS the `docker` CLI does not start the daemon itself — **Docker Desktop must be running as an application**. `sandbox.sh` checks the daemon before any operation: if it is not up, it prints the exact command (`open -a Docker`; readiness is checked with `docker info`, usually 20–60 s). Autostart is enabled with the `CVE_SANDBOX_AUTOSTART=1` flag. For the orchestrator before volume-heavy stages: if `docker info` does not respond and autostart is off — the sandbox is in `manual` mode, a human is needed.

```
lab/sandbox.sh up <run>      # bring up an isolated target instance
lab/sandbox.sh exec <run> -- <command>   # run a command inside (the "--" separator is optional; docker exec does not strip it itself — the script consumes it itself, fix 2026-12-15)
lab/sandbox.sh push <run> <local> <remote>  # copy a file/directory inside
lab/sandbox.sh console <run>             # instance console/logs (tail)
lab/sandbox.sh reset <run>               # reset to a clean snapshot
```

`exec` runs as `nobody` by default (the "exploits run unprivileged" rule); for build steps pass `CVE_SANDBOX_USER=root lab/sandbox.sh exec ...` — targeted, for builds only.

### Images are built by the orchestrator, agents bring up instances (2026-12-17 rule)

- The target image is built **once by the orchestrator** (`lab/targets/Dockerfile.<target>` → `cvehunt-<target>`, the context is a clean pin archive without `.git`); per-target rigs live in `lab/targets/` — operator-local (gitignored), because naming a hunt target is operational information. Rig builds are not agent work: parallel agent builds race for the build cache and drift apart. The orchestrator prepares the image after the analyst wave closes, before triage, and hands out per-instance recipes to the agents.
- The agent **does not run `docker build`**. Its instance is `lab/sandbox.sh up <run-slug> cvehunt-<target>` (container `cvehunt-<run-slug>`); each agent has its own slug, and fixture steps (service initialization, reset to pristine, etc.) are performed by the agent inside its own instance via `exec` as root, targeted.

## Backends

- `docker` (default, `CVE_SANDBOX=docker`) — userspace targets: CLIs, libraries, web applications in a container. `up` takes the target image: `lab/sandbox.sh up <run> <image>`. Nuance from a run: `gcc:latest` lacks autoconf-archive/gettext — for autotools targets either tolerate targeted configure.ac edits or build `cvehunt-toolbox` (see `lab/Dockerfile`): cppcheck, clang-tidy, semgrep, valgrind, gdb, AFL++, pwntools + full autotools — `docker build -t cvehunt-toolbox lab/` once, then `sandbox.sh up <run> cvehunt-toolbox`.
- `vm` (stub) — kernel targets and desktop OSes: a VM with KASAN (Lima/QEMU/UTM), a clean-state snapshot, reset by restoring the snapshot. For LPE criteria the mitigations (SMEP/SMAP/KASLR) must be enabled, as in the stock OS.
- `manual` — a stand the agent cannot bring up itself (remote server, organization staging). Then a human performs `up`/`reset`, and the orchestrator operator gives the agent `exec`/`console`. The authorized scope of work is taken from `target.json`.

## Rules

1. Exploits and PoCs always run as an unprivileged user inside the sandbox.
2. The artifact (command output and console) is saved to `runs/<run>/evidence/` immediately after every meaningful run.
3. `reset` before each new exploit experiment if the target changed state.
4. The network is off by default (`CVE_SANDBOX_NET=none`); it is enabled only if it is part of the target's threat model.
5. The sandbox infrastructure itself may contain vulnerabilities — check its components (QEMU, Docker, gVisor) before an offensive run; see the lesson from the original post.

## Two bundles

- `cvehunt-toolbox` (`Dockerfile`, this directory) — dynamic/exploit side:
  build-essential + clang/llvm, valgrind, gdb, strace/ltrace, ripgrep/jq,
  AFL++ (from source), pwntools/ropper, semgrep — plus the runtimes of all
  six stacks (python3, node+npm, php-cli, go, JDK+maven), so
  script/library targets of any stack reproduce in the same box. Built once:
  `docker build -t cvehunt-toolbox lab/`.
- `cvehunt-static` (`Dockerfile.static`, build from the repo root:
  `docker build -f lab/Dockerfile.static -t cvehunt-static .`) — the full
  stage-1 static bundle (all eight lane tools across the six stacks) plus
  an MCP server exposing whitelisted scan tools to agents.

MCP wiring (machine-local `.opencode/opencode.jsonc`):

    "mcp": { "static-tools": { "type": "local", "enabled": false,
      "command": [ "docker", "run", "--rm", "-i",
        "-v", "<repo>:/ws:ro", "-v", "<repo>/runs:/ws/runs",
        "cvehunt-static", "mcp" ] } }

- The workspace mounts read-only; `runs/` re-mounts read-write so reports
  land under `runs/<run>/tools/agent/`.
- Leave `enabled: true` — no manual toggling. When the docker daemon is
  down or the image is not built yet, the server simply fails to start
  and the agents work without the scan tools; the stage-1 lane is a
  separate orchestrator-owned step (`lab/run_lane.sh`) and does not
  depend on this flag. Set `enabled: false` only to hide the tools
  entirely.
- Run the lane itself inside the container with
  `bash lab/run_lane.sh <target> <run_dir>` (same artifacts as a host
  run); add `--network-for-semgrep` when a registry config (`p/...`) is
  used — the network is off by default and the semgrep registry is the
  one documented exception.

## Universal toolbox: two-phase provisioning

The target install pulls dependencies, while the sandbox network is off —
so installation is a separate **provisioning phase, orchestrator-owned**
(agents never build or install; they receive a ready instance and a recipe;
builds stay out of agent hands because parallel agent builds race the
docker build cache). Rig builds (`lab/targets/`) already bake dependencies
at build time; for script/library targets without a service the toolbox
provides a lighter path:

1. **Provision** (network on):
   `CVE_SANDBOX_NET=bridge sandbox.sh up <run> cvehunt-toolbox`
   → `sandbox.sh push <run> <src> /work/target`
   → `sandbox.sh exec <run> -u root -- pip install /work/target`
   (per stack: `npm install -g`, `mvn -q package`, `go build`)
   → `sandbox.sh commit <run> cvehunt-<run>-<target>:ready`
2. **Analyze** (network off):
   `sandbox.sh up <run> cvehunt-<run>-<target>:ready` — triage and
   exploitdev work inside via `exec`/`push` as usual.

Service targets (a running web server/daemon is part of the threat model)
still get a per-target rig; the provisioning phase does not replace rigs,
it covers the cases where only a runtime is needed.

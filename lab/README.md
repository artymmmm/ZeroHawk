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
  AFL++ (from source), pwntools/ropper, semgrep. Built once:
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
- Keep `enabled: false` by default and flip it per run: the MCP tools are
  for interactive variant analysis (analyst/patcher per `kb/craft.md`),
  NOT a replacement for the stage-1 lane, which stays orchestrator-owned
  and agent-free.
- Run the lane itself inside the container with
  `bash lab/run_lane.sh <target> <run_dir>` (same artifacts as a host
  run); add `--network-for-semgrep` when a registry config (`p/...`) is
  used — the network is off by default and the semgrep registry is the
  one documented exception.

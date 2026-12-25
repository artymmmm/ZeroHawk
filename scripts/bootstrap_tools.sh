#!/usr/bin/env bash
# bootstrap_tools.sh — one-bundle installer for the stage-1 tool lane.
#
# Installs every static-analysis tool scripts/tool_prepass.py can drive:
#   semgrep, ruff, golangci-lint, cppcheck, clang-tidy, phpstan, eslint, pmd
#
# Idempotent: skips what is already present. Honest at the end: prints the
# same statuses the tool lane records. A tool that fails to install means
# unknown coverage for its stack, never "clean".
#
# Platforms: macOS (Homebrew), Debian/Ubuntu (apt), Fedora (dnf).
# Runners used per tool: native package where it exists, else pip3/uv
# (semgrep, ruff), composer (phpstan), npm (eslint), GitHub release
# binaries into ~/.local/bin (golangci-lint, pmd).
#
# Usage:
#   bash scripts/bootstrap_tools.sh            # install everything missing
#   bash scripts/bootstrap_tools.sh --check    # only print the status table

set -u -o pipefail

CHECK=0
[ "${1:-}" = "--check" ] && CHECK=1

BIN_DIR="$HOME/.local/bin"
mkdir -p "$BIN_DIR"

say() { printf '%s\n' "$*"; }

have() { command -v "$1" >/dev/null 2>&1; }

# --- package manager ------------------------------------------------------
PKG=""
if have brew; then PKG="brew";
elif have apt-get; then PKG="apt";
elif have dnf; then PKG="dnf";
fi

# --- per-tool installers --------------------------------------------------

install_semgrep() {
    if [ "$PKG" = "brew" ]; then brew install semgrep && return 0; fi
    if have uv; then uv tool install --force semgrep && return 0; fi
    pip3 install --user semgrep
}

install_ruff() {
    if [ "$PKG" = "brew" ]; then brew install ruff && return 0; fi
    if have uv; then uv tool install --force ruff && return 0; fi
    pip3 install --user ruff
}

install_golangci_lint() {
    if [ "$PKG" = "brew" ]; then brew install golangci-lint && return 0; fi
    # Official installer, binary into ~/.local/bin.
    curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/HEAD/install.sh \
        | sh -s -- -b "$BIN_DIR"
}

install_cppcheck() {
    case "$PKG" in
        brew) brew install cppcheck ;;
        apt)  sudo apt-get update && sudo apt-get install -y cppcheck ;;
        dnf)  sudo dnf install -y cppcheck ;;
        *) return 1 ;;
    esac
}

install_clang_tidy() {
    case "$PKG" in
        brew)
            brew install llvm
            # llvm is keg-only: expose clang-tidy via ~/.local/bin.
            if ! have clang-tidy; then
                ln -sf "$(brew --prefix llvm)/bin/clang-tidy" "$BIN_DIR/clang-tidy"
                say "hint: ensure $BIN_DIR is on PATH"
            fi ;;
        apt)  sudo apt-get update && sudo apt-get install -y clang-tidy ;;
        dnf)  sudo dnf install -y clang-tools-extra ;;
        *) return 1 ;;
    esac
}

install_phpstan() {
    # phpstan needs PHP + composer; install the runtimes if missing.
    case "$PKG" in
        brew)
            have php || brew install php
            have composer || brew install composer ;;
        apt)
            have php || { sudo apt-get update; sudo apt-get install -y php-cli php-mbstring unzip; }
            if ! have composer; then
                curl -sS https://getcomposer.org/installer \
                    | php -- --install-dir="$BIN_DIR" --filename=composer
            fi ;;
        dnf)
            have php || sudo dnf install -y php-cli php-mbstring
            if ! have composer; then
                curl -sS https://getcomposer.org/installer \
                    | php -- --install-dir="$BIN_DIR" --filename=composer
            fi ;;
    esac
    have composer || { say "composer missing (phpstan needs PHP + composer)"; return 1; }
    composer global require phpstan/phpstan \
        && say "hint: ensure ~/.composer/vendor/bin is on PATH"
}

install_eslint() {
    have npm || { say "npm missing (eslint ships via npm)"; return 1; }
    npm install -g eslint
}

install_pmd() {
    if [ "$PKG" = "brew" ]; then brew install pmd && return 0; fi
    # Binary zip release into ~/.local/bin (asset name resolved from the API,
    # so pmd release-tag/naming changes do not break the URL).
    local url tmp
    url=$(curl -s https://api.github.com/repos/pmd/pmd/releases/latest \
        | python3 -c "import json,sys; d=json.load(sys.stdin); print(next(a['browser_download_url'] for a in d['assets'] if a['name'].endswith('-bin.zip')))")
    [ -n "$url" ] || return 1
    tmp=$(mktemp -d)
    curl -sL "$url" -o "$tmp/pmd.zip" \
        && unzip -qo "$tmp/pmd.zip" -d "$tmp" \
        && cp -r "$tmp"/pmd-bin-* "$HOME/.local/share/pmd" \
        && ln -sf "$HOME/.local/share/pmd/bin/pmd" "$BIN_DIR/pmd" \
        && rm -rf "$tmp"
}

# --- drive -----------------------------------------------------------------

TOOLS="semgrep ruff golangci-lint cppcheck clang-tidy phpstan eslint pmd"

run_installer() {
    case "$1" in
        semgrep)       install_semgrep ;;
        ruff)          install_ruff ;;
        golangci-lint) install_golangci_lint ;;
        cppcheck)      install_cppcheck ;;
        clang-tidy)    install_clang_tidy ;;
        phpstan)       install_phpstan ;;
        eslint)        install_eslint ;;
        pmd)           install_pmd ;;
    esac
}

if [ "$CHECK" -eq 0 ]; then
    for t in $TOOLS; do
        if have "$t"; then
            say "✓ $t already installed — skip"
        else
            say "→ installing $t ..."
            run_installer "$t" || say "✗ $t failed to install (its stack stays unknown-coverage)"
        fi
    done
fi

echo
say "Tool lane readiness (statuses mirror scripts/tool_prepass.py):"
for t in $TOOLS; do
    if have "$t"; then
        say "  installed       $t -> $(command -v "$t")"
    else
        say "  not-installed   $t (its stack gets unknown coverage, not 'clean')"
    fi
done

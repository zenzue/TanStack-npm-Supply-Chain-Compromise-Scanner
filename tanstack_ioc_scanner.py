"""
TanStack npm supply-chain compromise scanner.

Offline-safe checks:
- package-lock.json / npm-shrinkwrap.json
- pnpm-lock.yaml
- yarn.lock
- package.json dependency declarations
- installed node_modules/@tanstack/* package manifests
- TanStack IOC strings in project files
- optional GitHub Actions workflow risk pattern: pull_request_target + fork code checkout/build/cache

This scanner never runs npm/pnpm/yarn and never executes install scripts.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Iterable

AFFECTED: dict[str, set[str]] = {
    "@tanstack/arktype-adapter": {"1.166.12", "1.166.15"},
    "@tanstack/eslint-plugin-router": {"1.161.9", "1.161.12"},
    "@tanstack/eslint-plugin-start": {"0.0.4", "0.0.7"},
    "@tanstack/history": {"1.161.9", "1.161.12"},
    "@tanstack/nitro-v2-vite-plugin": {"1.154.12", "1.154.15"},
    "@tanstack/react-router": {"1.169.5", "1.169.8"},
    "@tanstack/react-router-devtools": {"1.166.16", "1.166.19"},
    "@tanstack/react-router-ssr-query": {"1.166.15", "1.166.18"},
    "@tanstack/react-start": {"1.167.68", "1.167.71"},
    "@tanstack/react-start-client": {"1.166.51", "1.166.54"},
    "@tanstack/react-start-rsc": {"0.0.47", "0.0.50"},
    "@tanstack/react-start-server": {"1.166.55", "1.166.58"},
    "@tanstack/router-cli": {"1.166.46", "1.166.49"},
    "@tanstack/router-core": {"1.169.5", "1.169.8"},
    "@tanstack/router-devtools": {"1.166.16", "1.166.19"},
    "@tanstack/router-devtools-core": {"1.167.6", "1.167.9"},
    "@tanstack/router-generator": {"1.166.45", "1.166.48"},
    "@tanstack/router-plugin": {"1.167.38", "1.167.41"},
    "@tanstack/router-ssr-query-core": {"1.168.3", "1.168.6"},
    "@tanstack/router-utils": {"1.161.11", "1.161.14"},
    "@tanstack/router-vite-plugin": {"1.166.53", "1.166.56"},
    "@tanstack/solid-router": {"1.169.5", "1.169.8"},
    "@tanstack/solid-router-devtools": {"1.166.16", "1.166.19"},
    "@tanstack/solid-router-ssr-query": {"1.166.15", "1.166.18"},
    "@tanstack/solid-start": {"1.167.65", "1.167.68"},
    "@tanstack/solid-start-client": {"1.166.50", "1.166.53"},
    "@tanstack/solid-start-server": {"1.166.54", "1.166.57"},
    "@tanstack/start-client-core": {"1.168.5", "1.168.8"},
    "@tanstack/start-fn-stubs": {"1.161.9", "1.161.12"},
    "@tanstack/start-plugin-core": {"1.169.23", "1.169.26"},
    "@tanstack/start-server-core": {"1.167.33", "1.167.36"},
    "@tanstack/start-static-server-functions": {"1.166.44", "1.166.47"},
    "@tanstack/start-storage-context": {"1.166.38", "1.166.41"},
    "@tanstack/valibot-adapter": {"1.166.12", "1.166.15"},
    "@tanstack/virtual-file-routes": {"1.161.10", "1.161.13"},
    "@tanstack/vue-router": {"1.169.5", "1.169.8"},
    "@tanstack/vue-router-devtools": {"1.166.16", "1.166.19"},
    "@tanstack/vue-router-ssr-query": {"1.166.15", "1.166.18"},
    "@tanstack/vue-start": {"1.167.61", "1.167.64"},
    "@tanstack/vue-start-client": {"1.166.46", "1.166.49"},
    "@tanstack/vue-start-server": {"1.166.50", "1.166.53"},
    "@tanstack/zod-adapter": {"1.166.12", "1.166.15"},
}

PATCHED: dict[str, str] = {
    "@tanstack/arktype-adapter": "1.166.16",
    "@tanstack/eslint-plugin-router": "1.161.13",
    "@tanstack/eslint-plugin-start": "0.0.8",
    "@tanstack/history": "1.161.13",
    "@tanstack/nitro-v2-vite-plugin": "1.154.16",
    "@tanstack/react-router": "1.169.9",
    "@tanstack/react-router-devtools": "1.166.20",
    "@tanstack/react-router-ssr-query": "1.166.19",
    "@tanstack/react-start": "1.167.72",
    "@tanstack/react-start-client": "1.166.55",
    "@tanstack/react-start-rsc": "0.0.51",
    "@tanstack/react-start-server": "1.166.59",
    "@tanstack/router-cli": "1.166.50",
    "@tanstack/router-core": "1.169.9",
    "@tanstack/router-devtools": "1.166.20",
    "@tanstack/router-devtools-core": "1.167.10",
    "@tanstack/router-generator": "1.166.49",
    "@tanstack/router-plugin": "1.167.42",
    "@tanstack/router-ssr-query-core": "1.168.7",
    "@tanstack/router-utils": "1.161.15",
    "@tanstack/router-vite-plugin": "1.166.57",
    "@tanstack/solid-router": "1.169.9",
    "@tanstack/solid-router-devtools": "1.166.20",
    "@tanstack/solid-router-ssr-query": "1.166.19",
    "@tanstack/solid-start": "1.167.69",
    "@tanstack/solid-start-client": "1.166.54",
    "@tanstack/solid-start-server": "1.166.58",
    "@tanstack/start-client-core": "1.168.9",
    "@tanstack/start-fn-stubs": "1.161.13",
    "@tanstack/start-plugin-core": "1.169.27",
    "@tanstack/start-server-core": "1.167.37",
    "@tanstack/start-static-server-functions": "1.166.48",
    "@tanstack/start-storage-context": "1.166.42",
    "@tanstack/valibot-adapter": "1.166.16",
    "@tanstack/virtual-file-routes": "1.161.14",
    "@tanstack/vue-router": "1.169.9",
    "@tanstack/vue-router-devtools": "1.166.20",
    "@tanstack/vue-router-ssr-query": "1.166.19",
    "@tanstack/vue-start": "1.167.65",
    "@tanstack/vue-start-client": "1.166.50",
    "@tanstack/vue-start-server": "1.166.54",
    "@tanstack/zod-adapter": "1.166.16",
}

IOCS: dict[str, str] = {
    "malicious_git_ref": "github:tanstack/router#79ac49eedf774dd4b0cfa308722bc463cfe5885c",
    "malicious_package": "@tanstack/setup",
    "payload_file": "router_init.js",
    "helper_file": "tanstack_runner.js",
    "poisoned_cache_key": "Linux-pnpm-store-6f9233a50def742c09fde54f56553d6b449a535adf87d4083690539f49ae4da11",
    "session_upload": "filev2.getsession.org",
    "session_seed1": "seed1.getsession.org",
    "session_seed2": "seed2.getsession.org",
    "session_seed3": "seed3.getsession.org",
    "stage2_js": "https://litter.catbox.moe/h8nc9u.js",
    "stage2_mjs": "https://litter.catbox.moe/7rrc6l.mjs",
}

LOCKFILE_NAMES = {
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "pnpm-lock.yml",
    "yarn.lock",
    "package.json",
}

DEFAULT_SKIP_DIRS = {
    ".git", ".hg", ".svn",
    ".next", ".nuxt", ".svelte-kit", ".turbo",
    "dist", "build", "coverage",
    ".venv", "venv", "__pycache__",
}

DEEP_SKIP_DIRS = {
    ".git", ".hg", ".svn",
    ".venv", "venv", "__pycache__",
}

@dataclass
class Finding:
    severity: str
    kind: str
    path: str
    evidence: str
    package: str | None = None
    version: str | None = None
    recommendation: str | None = None


def clean_version(raw: str) -> str:
    raw = raw.strip().strip('"').strip("'")
    raw = raw.replace("npm:", "")
    raw = re.sub(r"^[\^~<>=\s]+", "", raw)
    return raw


def affected_hit(pkg: str, version: str) -> bool:
    return pkg in AFFECTED and clean_version(version) in AFFECTED[pkg]


def recommend(pkg: str | None = None) -> str:
    if pkg and pkg in PATCHED:
        return (
            f"Remove node_modules and lockfile, upgrade {pkg} to >= {PATCHED[pkg]}, "
            "reinstall on a clean host, and rotate secrets if this version was installed."
        )
    return (
        "Remove node_modules and lockfile, reinstall from clean versions, and rotate secrets "
        "if an install happened on an exposed developer/CI host."
    )


def is_binaryish(data: bytes) -> bool:
    return b"\x00" in data


def safe_read_text(path: Path, max_bytes: int = 5_500_000) -> str | None:
    try:
        if path.stat().st_size > max_bytes:
            return None
        data = path.read_bytes()
        if is_binaryish(data):
            return None
        return data.decode("utf-8", errors="ignore")
    except OSError:
        return None


def add_finding(
    findings: list[Finding],
    severity: str,
    kind: str,
    path: Path,
    evidence: str,
    package: str | None = None,
    version: str | None = None,
    recommendation: str | None = None,
) -> None:
    findings.append(Finding(
        severity=severity,
        kind=kind,
        path=str(path),
        evidence=evidence,
        package=package,
        version=version,
        recommendation=recommendation or recommend(package),
    ))


def walk_files(root: Path, deep: bool = False) -> Iterable[Path]:
    skip_dirs = DEEP_SKIP_DIRS if deep else DEFAULT_SKIP_DIRS
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        base = Path(dirpath)
        for name in filenames:
            yield base / name


def json_walk(obj: Any) -> Iterable[dict[str, Any]]:
    if isinstance(obj, dict):
        yield obj
        for value in obj.values():
            yield from json_walk(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from json_walk(item)


def scan_package_manifest(path: Path, findings: list[Finding]) -> None:
    text = safe_read_text(path)
    if not text:
        return

    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        scan_text_locklike(path, text, findings)
        return

    name = obj.get("name")
    version = obj.get("version")
    if isinstance(name, str) and isinstance(version, str) and affected_hit(name, version):
        add_finding(
            findings, "CRITICAL", "installed_or_packed_affected_package",
            path, f"{name}@{version} is an affected TanStack version",
            name, version
        )

    optional = obj.get("optionalDependencies", {})
    if isinstance(optional, dict) and optional.get("@tanstack/setup") == IOCS["malicious_git_ref"]:
        add_finding(
            findings, "CRITICAL", "malicious_optional_dependency",
            path, f"optionalDependencies contains @tanstack/setup -> {IOCS['malicious_git_ref']}",
            name if isinstance(name, str) else None,
            version if isinstance(version, str) else None
        )

    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = obj.get(section, {})
        if not isinstance(deps, dict):
            continue
        for pkg, spec in deps.items():
            if pkg not in AFFECTED or not isinstance(spec, str):
                continue
            v = clean_version(spec)
            if v in AFFECTED[pkg]:
                add_finding(
                    findings, "HIGH", "package_json_pins_affected_version",
                    path, f"{section}.{pkg} is pinned to affected version {spec}",
                    pkg, v
                )
            elif spec.startswith(("^", "~", ">", ">=", "*")) or " - " in spec or "||" in spec:
                add_finding(
                    findings, "MEDIUM", "package_json_range_needs_lockfile_review",
                    path, f"{section}.{pkg} uses range '{spec}'. Check lockfile/resolved install.",
                    pkg, None,
                    f"Pin {pkg} to a clean version. Patched version listed by advisory: {PATCHED.get(pkg, 'check npm advisory')}."
                )


def scan_package_lock(path: Path, findings: list[Finding]) -> None:
    text = safe_read_text(path)
    if not text:
        return

    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        scan_text_locklike(path, text, findings)
        return

    for node in json_walk(obj):
        name = node.get("name")
        version = node.get("version")
        if isinstance(name, str) and isinstance(version, str) and affected_hit(name, version):
            add_finding(
                findings, "CRITICAL", "lockfile_affected_version",
                path, f"lockfile resolves {name}@{version}",
                name, version
            )

        for key, value in node.items():
            if not isinstance(key, str) or not isinstance(value, dict):
                continue
            if "node_modules/@tanstack/" in key and isinstance(value.get("version"), str):
                pkg = "@tanstack/" + key.split("node_modules/@tanstack/", 1)[1].split("/", 1)[0]
                version2 = clean_version(value["version"])
                if affected_hit(pkg, version2):
                    add_finding(
                        findings, "CRITICAL", "lockfile_affected_version",
                        path, f"lockfile resolves {pkg}@{version2} at {key}",
                        pkg, version2
                    )

        opt = node.get("optionalDependencies")
        if isinstance(opt, dict) and opt.get("@tanstack/setup") == IOCS["malicious_git_ref"]:
            add_finding(
                findings, "CRITICAL", "lockfile_malicious_optional_dependency",
                path, f"lockfile contains @tanstack/setup -> {IOCS['malicious_git_ref']}"
            )

    scan_ioc_text(path, text, findings)


def scan_text_locklike(path: Path, text: str, findings: list[Finding]) -> None:
    for pkg, bad_versions in AFFECTED.items():
        epkg = re.escape(pkg)
        for version in bad_versions:
            ev = re.escape(version)
            patterns = [
                rf"{epkg}[^@\w.-]*@?[^0-9A-Za-z]{{0,10}}{ev}\b",
                rf"{epkg}.*?\n(?:.*?\n){{0,3}}.*?version[:\s]+['\"]?{ev}['\"]?",
                rf"{epkg}@{ev}",
            ]
            for pat in patterns:
                if re.search(pat, text, flags=re.IGNORECASE | re.DOTALL):
                    add_finding(
                        findings, "CRITICAL", "lockfile_text_affected_version",
                        path, f"found text pattern for {pkg}@{version}",
                        pkg, version
                    )
                    break

    scan_ioc_text(path, text, findings)


def scan_ioc_text(path: Path, text: str, findings: list[Finding]) -> None:
    for ioc_name, ioc_value in IOCS.items():
        if ioc_value in text:
            severity = "CRITICAL" if ioc_name in {
                "malicious_git_ref", "malicious_package", "payload_file", "helper_file"
            } else "HIGH"
            add_finding(
                findings, severity, f"ioc_{ioc_name}",
                path, f"found IOC string: {ioc_value}"
            )


def scan_node_modules(root: Path, findings: list[Finding]) -> None:
    for nm in root.rglob("node_modules/@tanstack"):
        if not nm.is_dir():
            continue
        for pkg_dir in nm.iterdir():
            if not pkg_dir.is_dir():
                continue

            manifest = pkg_dir / "package.json"
            if manifest.exists():
                scan_package_manifest(manifest, findings)

            payload = pkg_dir / "router_init.js"
            if payload.exists():
                try:
                    size = payload.stat().st_size
                except OSError:
                    size = -1
                add_finding(
                    findings, "CRITICAL", "payload_file_present",
                    payload, f"router_init.js exists in package root; size={size} bytes"
                )


def scan_payload_files(root: Path, findings: list[Finding], deep: bool) -> None:
    for path in walk_files(root, deep=deep):
        if path.name in {"router_init.js", "tanstack_runner.js"}:
            severity = "CRITICAL" if path.name == "router_init.js" else "HIGH"
            try:
                size = path.stat().st_size
            except OSError:
                size = -1
            add_finding(
                findings, severity, "suspicious_payload_filename",
                path, f"found {path.name}; size={size} bytes"
            )


def scan_lockfiles(root: Path, findings: list[Finding]) -> None:
    for path in walk_files(root, deep=False):
        if path.name not in LOCKFILE_NAMES:
            continue
        if path.name in {"package-lock.json", "npm-shrinkwrap.json"}:
            scan_package_lock(path, findings)
        elif path.name == "package.json":
            scan_package_manifest(path, findings)
        else:
            text = safe_read_text(path)
            if text:
                scan_text_locklike(path, text, findings)


def scan_deep_iocs(root: Path, findings: list[Finding]) -> None:
    interesting_suffixes = {".json", ".lock", ".yaml", ".yml", ".js", ".mjs", ".cjs", ".txt", ".log"}
    for path in walk_files(root, deep=True):
        if path.suffix.lower() not in interesting_suffixes and path.name not in LOCKFILE_NAMES:
            continue
        text = safe_read_text(path)
        if text:
            scan_ioc_text(path, text, findings)


def scan_github_actions(root: Path, findings: list[Finding]) -> None:
    workflows = root / ".github" / "workflows"
    if not workflows.exists():
        return

    for path in workflows.glob("*"):
        if path.suffix.lower() not in {".yml", ".yaml"}:
            continue
        text = safe_read_text(path, max_bytes=1_000_000)
        if not text:
            continue

        has_pr_target = "pull_request_target" in text
        checks_out_fork_ref = bool(re.search(r"refs/pull/|\bgithub\.event\.pull_request\b|\bhead\.ref\b", text))
        runs_dependency_code = bool(re.search(
            r"\b(npm\s+(install|ci)|pnpm\s+(install|i|nx|run)|yarn\s+(install|run)|bun\s+install|nx\s+run)\b",
            text
        ))
        uses_cache = "actions/cache" in text or "/cache@" in text

        if has_pr_target and checks_out_fork_ref and runs_dependency_code:
            sev = "HIGH" if uses_cache else "MEDIUM"
            evidence = "pull_request_target workflow appears to checkout PR/fork-controlled code and run package/build commands"
            if uses_cache:
                evidence += " while using cache"
            add_finding(
                findings, sev, "github_actions_pwn_request_cache_poisoning_risk",
                path, evidence,
                recommendation=(
                    "Do not run fork-controlled code under pull_request_target. Use pull_request with read-only permissions, "
                    "separate trusted comment/label jobs from untrusted build jobs, pin actions to SHAs, and isolate cache keys/scopes."
                )
            )


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str, str | None, str | None]] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.severity, f.kind, f.path, f.package, f.version)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def print_human(findings: list[Finding]) -> None:
    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    print("TanStack supply-chain scanner report")
    print("=" * 40)
    print(f"Findings: {len(findings)}  "
          f"CRITICAL={counts.get('CRITICAL', 0)} "
          f"HIGH={counts.get('HIGH', 0)} "
          f"MEDIUM={counts.get('MEDIUM', 0)}")
    print()

    if not findings:
        print("No known TanStack compromise IOCs or affected exact versions found.")
        return

    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    for f in sorted(findings, key=lambda x: (severity_order.get(x.severity, 9), x.path, x.kind)):
        print(f"[{f.severity}] {f.kind}")
        print(f"  path: {f.path}")
        if f.package:
            print(f"  package: {f.package}")
        if f.version:
            print(f"  version: {f.version}")
        print(f"  evidence: {f.evidence}")
        if f.recommendation:
            print(f"  recommendation: {f.recommendation}")
        print()


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan a project for the TanStack npm supply-chain compromise.")
    parser.add_argument("path", nargs="?", default=".", help="Project/repository path to scan. Default: current directory.")
    parser.add_argument("--deep", action="store_true", help="Search text/code/log files for IOC strings. Slower.")
    parser.add_argument("--no-actions", action="store_true", help="Disable GitHub Actions workflow risk scan.")
    parser.add_argument("--json", dest="json_out", help="Write JSON report to this file.")
    args = parser.parse_args()

    root = Path(args.path).expanduser().resolve()
    if not root.exists():
        print(f"Path does not exist: {root}", file=sys.stderr)
        return 64

    findings: list[Finding] = []
    scan_lockfiles(root, findings)
    scan_node_modules(root, findings)
    scan_payload_files(root, findings, deep=args.deep)
    if args.deep:
        scan_deep_iocs(root, findings)
    if not args.no_actions:
        scan_github_actions(root, findings)

    findings = dedupe(findings)
    print_human(findings)

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps([asdict(f) for f in findings], indent=2),
            encoding="utf-8",
        )
        print(f"JSON report written to: {args.json_out}")

    if any(f.severity == "CRITICAL" for f in findings):
        return 2
    if any(f.severity == "HIGH" for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

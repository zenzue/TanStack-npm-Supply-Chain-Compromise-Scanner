# TanStack npm Supply-Chain Compromise Scanner

Offline-safe scanner for detecting indicators related to the TanStack npm supply-chain compromise described in the TanStack postmortem:

https://tanstack.com/blog/npm-supply-chain-compromise-postmortem

This scanner is designed for developers, SOC analysts, DevSecOps teams, and CI/CD maintainers who need to quickly check JavaScript/TypeScript projects for known affected TanStack package versions and related indicators of compromise.

---

## What This Scanner Checks

The scanner performs static, offline checks only. It does **not** install packages, run package managers, execute scripts, or contact external services.

It checks for:

- Known affected `@tanstack/*` package versions
- Malicious `optionalDependencies` entry:
  - `@tanstack/setup`
  - `github:tanstack/router#79ac49eedf774dd4b0cfa308722bc463cfe5885c`
- Suspicious payload files:
  - `router_init.js`
  - `tanstack_runner.js`
- IOC strings found in lockfiles, manifests, source files, or logs
- Suspicious URLs and domains associated with the compromise
- GitHub Actions workflow risk patterns such as:
  - `pull_request_target`
  - fork-controlled code checkout
  - dependency install/build commands
  - shared cache usage

---

## Files Scanned

By default, the scanner checks common Node.js project files:

- `package.json`
- `package-lock.json`
- `npm-shrinkwrap.json`
- `pnpm-lock.yaml`
- `pnpm-lock.yml`
- `yarn.lock`
- installed `node_modules/@tanstack/*/package.json`
- `.github/workflows/*.yml`
- `.github/workflows/*.yaml`

With `--deep`, it also scans more text/code files for IOC strings.

---

## Requirements

- Python 3.9 or newer
- No external Python packages required

The scanner uses only Python standard library modules.

---

## Installation

Download the scanner:

```bash
wget -O tanstack_ioc_scanner.py <scanner-file-url>
chmod +x tanstack_ioc_scanner.py
```

Or save the file manually and make it executable:

```bash
chmod +x tanstack_ioc_scanner.py
```

---

## Basic Usage

Scan the current project:

```bash
./tanstack_ioc_scanner.py .
```

Scan a specific project directory:

```bash
./tanstack_ioc_scanner.py /path/to/project
```

Run a deeper IOC scan:

```bash
./tanstack_ioc_scanner.py /path/to/project --deep
```

Write a JSON report:

```bash
./tanstack_ioc_scanner.py /path/to/project --deep --json tanstack-scan-report.json
```

Disable GitHub Actions workflow checks:

```bash
./tanstack_ioc_scanner.py /path/to/project --no-actions
```

---

## Example Output

```text
TanStack supply-chain scanner report
========================================
Findings: 1  CRITICAL=1 HIGH=0 MEDIUM=0

[CRITICAL] lockfile_affected_version
  path: /repo/package-lock.json
  package: @tanstack/react-router
  version: 1.169.5
  evidence: lockfile resolves @tanstack/react-router@1.169.5
  recommendation: Remove node_modules and lockfile, upgrade @tanstack/react-router to >= 1.169.9, reinstall on a clean host, and rotate secrets if this version was installed.
```

---

## Exit Codes

| Exit Code | Meaning |
|---:|---|
| `0` | No high or critical findings |
| `1` | High-severity finding detected |
| `2` | Critical finding detected |
| `64` | Invalid usage, such as a missing scan path |

This makes the scanner suitable for CI/CD pipelines.

---

## CI/CD Usage

Example GitHub Actions job:

```yaml
name: TanStack IOC Scan

on:
  pull_request:
  push:
    branches:
      - main

jobs:
  tanstack-ioc-scan:
    runs-on: ubuntu-latest

    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Run TanStack IOC scanner
        run: |
          python3 tanstack_ioc_scanner.py . --deep --json tanstack-scan-report.json

      - name: Upload scan report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: tanstack-scan-report
          path: tanstack-scan-report.json
```

For stricter CI, keep the default behavior. The script returns non-zero exit codes when high or critical findings are detected.

---

## Recommended Response If Findings Are Detected

If the scanner reports a critical finding:

1. Stop using the affected workspace, CI runner, or developer host until reviewed.
2. Preserve evidence if incident response is required.
3. Remove installed dependencies:

   ```bash
   rm -rf node_modules
   ```

4. Remove the lockfile only after preserving a copy for investigation:

   ```bash
   cp package-lock.json package-lock.json.evidence 2>/dev/null || true
   cp pnpm-lock.yaml pnpm-lock.yaml.evidence 2>/dev/null || true
   cp yarn.lock yarn.lock.evidence 2>/dev/null || true
   ```

5. Upgrade affected TanStack packages to patched versions.
6. Reinstall dependencies from a clean environment.
7. Rotate secrets that may have been exposed, including:
   - GitHub tokens
   - npm tokens
   - cloud provider credentials
   - Kubernetes tokens
   - Vault tokens
   - SSH keys
   - CI/CD environment secrets
8. Review CI/CD logs and workflow cache usage.
9. Audit package manager cache directories.
10. Review outbound network logs if available.

---

## Clean Reinstall Examples

### npm

```bash
rm -rf node_modules package-lock.json
npm install
npm audit
```

### pnpm

```bash
rm -rf node_modules pnpm-lock.yaml
pnpm install
pnpm audit
```

### yarn

```bash
rm -rf node_modules yarn.lock
yarn install
yarn audit
```

Be careful before deleting lockfiles in production projects. For incident response, preserve old lockfiles as evidence first.

---

## GitHub Actions Hardening Notes

The scanner can flag risky workflow patterns related to `pull_request_target`.

Avoid this dangerous pattern:

```yaml
on:
  pull_request_target:

steps:
  - uses: actions/checkout@v4
    with:
      ref: ${{ github.event.pull_request.head.ref }}

  - run: pnpm install
  - run: pnpm build
```

Why it is risky:

- `pull_request_target` runs with permissions from the base repository.
- If it checks out fork-controlled code and runs install/build scripts, attacker-controlled code may execute with elevated token access.
- Shared dependency caches can be poisoned.

Safer approach:

- Use `pull_request` for untrusted code.
- Keep permissions read-only unless write access is truly required.
- Avoid running dependency install/build commands from fork-controlled code with privileged tokens.
- Separate trusted label/comment automation from untrusted build/test automation.
- Pin third-party GitHub Actions to commit SHAs for high-security projects.
- Use isolated cache keys and avoid restoring privileged caches into untrusted jobs.

---

## What a Clean Result Means

A clean result means the scanner did not find known affected versions or known static IOCs in the scanned path.

It does **not** prove that:

- the host was never compromised,
- secrets were not exposed,
- package manager cache is clean,
- CI/CD runners were not affected,
- unrelated supply-chain malware is absent.

Use this scanner as one part of a broader incident response process.

---

## Limitations

This tool is a static scanner. It does not:

- execute malware analysis,
- inspect memory,
- inspect live network traffic,
- verify if secrets were actually exfiltrated,
- scan private package registries remotely,
- validate every possible package manager format,
- replace full incident response.

For high-risk environments, combine this scanner with:

- endpoint detection logs,
- cloud audit logs,
- npm/GitHub token audit,
- SIEM investigation,
- CI/CD workflow review,
- dependency cache inspection,
- secret rotation.

---

## Security Notes

Do not run compromised package install scripts during investigation.

Avoid commands like:

```bash
npm install
pnpm install
yarn install
```

until you have preserved evidence and understand whether the project lockfile references affected versions.

This scanner is safe to run because it only reads files.

---

## Maintainer Notes

Affected versions and patched versions are embedded inside the scanner source code.

To update the scanner:

1. Review the latest official TanStack advisory.
2. Update the `AFFECTED` dictionary.
3. Update the `PATCHED` dictionary.
4. Update the `IOCS` dictionary if new indicators are published.
5. Re-run the scanner against test fixtures.

---

## License

Use internally or modify as needed for your security workflow.

Recommended license for open-source release: MIT.

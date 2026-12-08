#!/usr/bin/env python3
"""summarize-trivy-report.py — summarize a Trivy JSON image-scan report and
gate the CI job on CRITICAL findings.

Input:  path to a `trivy image --format json` report (argv[1]).
Output: a human-readable table on stdout; under GitHub Actions ($GITHUB_STEP_SUMMARY)
        a Markdown section with per-severity counts; a `::error` annotation when
        the gate trips. Both GitHub integrations are no-ops locally.

Gate policy (mirrors .github/workflows/security-scan.yml):
  * exit 1 iff at least one CRITICAL vulnerability was found (fixes-available
    only — the workflow passes --ignore-unfixed to Trivy);
  * HIGH findings are reported but never fail the job: maintained base images
    carry occasional HIGHs, and a permanently red job trains maintainers to
    ignore it.

Field names follow Trivy's JSON schema (pkg/types/vulnerability.go): the fix
version of a vulnerability is `FixedVersion` (there is no `FixedBy` field).
Fixtures in scripts/fixtures/ pin this schema — extend them when Trivy's
schema changes.

Secret findings (the default image scanner also looks for secrets) are
surfaced as warnings in the output and the step summary but never gate.

Exit codes: 0 clean (or HIGH-only), 1 CRITICAL findings, 2 bad input
(unreadable/unparseable report; non-object JSON at the report level, inside
'Results', or inside the per-result 'Vulnerabilities'/'Secrets' arrays; a
non-string 'Target'; a vulnerability record that is not an object, carries no
recognizable Severity, or holds non-string field values; or a report with no
scan results at all). Malformed input is a broken scan, not a clean one: the
gate fails closed instead of printing a misleading "PASS". Missing per-result
arrays stay valid — Trivy omits empty 'Vulnerabilities'/'Secrets' entries
(omitempty) — so shapes are validated, never the keys' presence.
"""

import json
import os
import sys

# Trivy's severity enum (db/types.Severity). A vulnerability record whose
# Severity is missing or outside this set does not follow the pinned schema
# (see the module docstring) and fails closed with exit 2 — an unknown
# severity string is schema drift, not a finding to silently skip.
SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")

# Optional string fields on a vulnerability record. Absent is valid (Trivy
# omits empty fields; FixedVersion is legitimately absent for unfixed CVEs);
# present-but-not-a-string is a schema violation that would otherwise corrupt
# the table rows (and can crash the sort) further down.
VULN_STRING_FIELDS = ("VulnerabilityID", "PkgName", "InstalledVersion",
                      "FixedVersion")


def gh_sanitize(text: str) -> str:
    """Workflow-command safety: titles/messages must be single-line."""
    return text.replace("\r", " ").replace("\n", " ")


def gh_annotate(title: str, message: str) -> None:
    if os.environ.get("GITHUB_ACTIONS"):
        print(f"::error title={gh_sanitize(title)}::{gh_sanitize(message)}")


def gh_warn(message: str) -> None:
    if os.environ.get("GITHUB_ACTIONS"):
        print(f"::warning::{gh_sanitize(message)}")


def gh_summary_line(line: str) -> None:
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: summarize-trivy-report.py <trivy-report.json>", file=sys.stderr)
        return 2
    try:
        with open(sys.argv[1], encoding="utf-8") as fh:
            report = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"FATAL: cannot read Trivy report {sys.argv[1]!r}: {exc}", file=sys.stderr)
        return 2
    if not isinstance(report, dict):
        print(f"FATAL: Trivy report {sys.argv[1]!r} is not a JSON object", file=sys.stderr)
        return 2

    results = report.get("Results")
    if not isinstance(results, list) or not results:
        # A `trivy image` scan of a real image always yields at least one
        # result entry (the OS package list).  An empty or missing Results
        # array means the report is not a real scan — fail closed rather
        # than printing a misleading clean PASS.
        print("FATAL: Trivy report has no scan results (missing/empty 'Results')",
              file=sys.stderr)
        return 2

    counts = {"CRITICAL": 0, "HIGH": 0}
    secret_count = 0
    rows = []
    for result in results:
        if not isinstance(result, dict):
            # Fail closed on a malformed report shape (a non-object Results
            # entry) with the documented bad-input exit code — an uncaught
            # AttributeError would exit 1, which the workflow reads as a
            # CRITICAL gate trip. Mirrors the fail-closed non-dict-element
            # handling in scripts/audit-dependency-graph.py.
            print(f"FATAL: Trivy report 'Results' entry is not a JSON object: {result!r}",
                  file=sys.stderr)
            return 2
        # Fail closed on malformed nested findings, mirroring the non-dict
        # 'Results' check above: a non-string 'Target', a 'Vulnerabilities'
        # or 'Secrets' value that is not an array, or a Secrets array
        # holding non-object records must not read as a clean report — and
        # several such shapes would instead die mid-loop with an uncaught
        # traceback whose exit 1 the workflow reads as a CRITICAL gate trip.
        # Missing keys stay valid: Trivy omits empty per-result arrays
        # (omitempty), so the *shape* is validated here, never presence.
        target = result.get("Target")
        vulnerabilities = result.get("Vulnerabilities", [])
        secrets = result.get("Secrets", [])
        if (not isinstance(target, str) or not isinstance(vulnerabilities, list)
                or not isinstance(secrets, list)
                or any(not isinstance(secret, dict) for secret in secrets)):
            print(f"FATAL: invalid Trivy result target or findings arrays "
                  f"for {target!r}", file=sys.stderr)
            return 2
        for vuln in vulnerabilities:
            # Per-record fail-closed: a non-object record would die with an
            # AttributeError traceback (exit 1 — the CRITICAL-gate code),
            # and a missing/unknown Severity or non-string field would
            # silently count the record as clean.
            if (not isinstance(vuln, dict)
                    or vuln.get("Severity") not in SEVERITIES
                    or any(key in vuln and not isinstance(vuln[key], str)
                           for key in VULN_STRING_FIELDS)):
                print(f"FATAL: invalid Trivy vulnerability record for target "
                      f"{target!r}: {vuln!r}", file=sys.stderr)
                return 2
            sev = vuln["Severity"]
            if sev not in counts:
                continue
            counts[sev] += 1
            rows.append((sev, target, vuln.get("VulnerabilityID", "?"),
                         vuln.get("PkgName", "?"), vuln.get("InstalledVersion", "?"),
                         vuln.get("FixedVersion") or "—"))
        secret_count += len(secrets)

    severity_order = {"CRITICAL": 0, "HIGH": 1}
    rows.sort(key=lambda r: (severity_order.get(r[0], 9), r[1], r[2]))

    print(f"Trivy report summary: {counts['CRITICAL']} CRITICAL, {counts['HIGH']} HIGH "
          f"(fixes-available only)")
    for sev, target, cve, pkg, installed, fixed in rows[:100]:
        print(f"  [{sev}] {cve}  {pkg} {installed} -> fixed by {fixed}  (target: {target})")
    if len(rows) > 100:
        print(f"  ... and {len(rows) - 100} more (see the uploaded trivy-report.json artifact)")
    if not rows:
        print("  no CRITICAL/HIGH findings with a fix available")
    if secret_count:
        print(f"  {secret_count} secret finding(s) — surfaced as a warning, never gated")
        gh_warn(f"Trivy reported {secret_count} secret finding(s) in a distro build image; "
                "inspect the uploaded trivy-report.json artifact")

    gh_summary_line("")
    gh_summary_line("## Distro image vulnerability scan (Trivy)")
    gh_summary_line("")
    gh_summary_line(f"- CRITICAL (gate): **{counts['CRITICAL']}**")
    gh_summary_line(f"- HIGH (report-only): **{counts['HIGH']}**")
    if secret_count:
        gh_summary_line(f"- Secret findings (warning-only): **{secret_count}**")
    gh_summary_line("- Scope: vulnerabilities with a fix available (--ignore-unfixed).")
    if rows:
        gh_summary_line("")
        gh_summary_line("| Severity | CVE | Package | Installed | Fixed by | Target |")
        gh_summary_line("|---|---|---|---|---|---|")
        for sev, target, cve, pkg, installed, fixed in rows[:50]:
            gh_summary_line(f"| {sev} | {cve} | {pkg} | {installed} | {fixed} | {target} |")

    if counts["CRITICAL"]:
        gh_annotate("CRITICAL vulnerabilities with available fixes in a distro build image",
                    f"{counts['CRITICAL']} CRITICAL finding(s). Review the job summary/table; "
                    "these are the distro base images used by distro-build.yml — check whether "
                    "the distribution's security channel has a pending update the image predates.")
        print(f"GATE FAIL: {counts['CRITICAL']} CRITICAL finding(s) with available fixes")
        return 1

    print("GATE PASS: no CRITICAL findings (HIGH findings are report-only)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
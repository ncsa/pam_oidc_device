# Software Development Life Cycle

Single entry point mapping the `pam_oidc_device` development lifecycle end to
end: intake, standards, review, verification gates, release, distribution, and
the security lifecycle.

This document is deliberately a **pointer map**: each stage is a one-line
summary plus links to the authoritative source. The full prose lives in the
linked documents, and those remain the single source of truth — when a stage's
source changes, update the link here, never duplicate the content (that is how
this document avoids drift). It serves three audiences: **contributors** (where
each workflow is documented), **maintainers** (the release procedure, section
5), and **auditors** (how each claim is enforced, primarily the gate matrix in
section 4).

Current status: the project is **released at 1.0.0** (2026-12-15 — the
stable-interface release: module arguments, configuration keys, and return
codes are documented public interface), distributes **source only** (no
binaries or package repositories), and the repository is public (since
2026-11-24).

## Table of Contents

* [1. Roles & Intake](#1-roles--intake)
* [2. Development Standards](#2-development-standards)
* [3. Code Review](#3-code-review)
* [4. Verification Gate Matrix](#4-verification-gate-matrix)
* [5. Release Process](#5-release-process)
* [6. Distribution & Support](#6-distribution--support)
* [7. Security Lifecycle](#7-security-lifecycle)

---

## 1. Roles & Intake

Contributions arrive as issues and pull requests; the day-to-day contribution
workflow — code style, the local gate loop, pre-commit hook, PR guidelines, and
developing on non-Linux hosts — is documented in the
[Contributing Guide](../../CONTRIBUTING.md). Maintainers are NCSA
CyberInfrastructure at the University of Illinois; security reports follow a
separate private channel ([SECURITY.md](../../SECURITY.md#reporting-a-vulnerability)).
Work intentionally deferred is tracked in the
[Roadmap](roadmap.md).

## 2. Development Standards

C99/C11 compiled to a zero-warning bar under both `gcc` and `clang`
(`-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wformat=2 -Wformat-security`),
with secure-memory-scrub, monotonic-timing, HTTPS-only-transport, and
fail-closed guardrails; documentation must stay WCAG 2.1 AA conformant. The
rules are specified in the [Contributing Guide](../../CONTRIBUTING.md) and, in
machine-readable form (also consumed by AI coding agents), in
[`.agents/context.md`](../../.agents/context.md) sections
[4 (guardrails)](../../.agents/context.md#4-code--security-guardrails) and
[8 (quality bar)](../../.agents/context.md#8-contributor--pull-request-quality-bar).

## 3. Code Review

Every change reaches `main` through a reviewed pull request (branch protection
enforces required reviews and passing status checks, configured 2026-12-08).
Security-focused review areas — memory hygiene, POSIX filesystem hardening,
terminal-injection defense, cryptography and protocol compliance, transport and
timing — are enumerated for reviewers in the
[Developer Review Guide](review.md#3-key-areas-for-review-focus).

## 4. Verification Gate Matrix

Nothing merges unless every CI-enforced gate exits cleanly (the completion
criteria are in [`.agents/context.md` §3.2](../../.agents/context.md#32-completion-criteria);
the mandatory local loop is
[§3.1](../../.agents/context.md#31-the-mandatory-loop)). One row per gate:

| Gate | Local command | What it catches | Where it runs |
|---|---|---|---|
| Pre-commit lint | `git config core.hooksPath .githooks` (once per clone; then automatic) | Style and static-analysis regressions before a commit exists | Local, opt-in |
| Lint suite | `make lint` | clang-format drift; clang-tidy diagnostics (warnings-as-errors); cppcheck defects; flawfinder risky patterns; memory-scrub discipline violations | Local and CI ([lint.yml](../../.github/workflows/lint.yml), on push/PR to main) |
| Dual-compiler build + unit tests | `make clean && make CC=gcc EXTRA_CFLAGS=-Werror && make test CC=gcc EXTRA_CFLAGS=-Werror`, then `make clean && make CC=clang EXTRA_CFLAGS=-Werror && make test CC=clang EXTRA_CFLAGS=-Werror` | Compiler-portability problems and zero-warning violations; the 95-case CMocka suite (claim binding, JWT checks, PKCE, validators, QR golden render) | Local and CI ([build.yml](../../.github/workflows/build.yml) `compile-matrix`) |
| Sanitizer run | `make test-sanitize CC=clang` | Heap/stack errors, use-after-free, undefined behavior, leaks (ASan + UBSan + LSan) | Local and CI ([build.yml](../../.github/workflows/build.yml) `sanitize-test`) |
| E2E sandbox | `make sandbox` | Device-flow regressions through a real PAM stack against the in-repo HTTPS mock IdP (9 scenarios, including failure paths) | Local (Docker) and CI ([build.yml](../../.github/workflows/build.yml) `e2e-sandbox`) |
| QR round-trip | Part of the CMocka suite (`test_qr_scan_roundtrip`) | QR render/decode integrity | Local, and CI ([build.yml](../../.github/workflows/build.yml) `qr-scan-audit` decodes the rendered art) |
| Distro package builds | `make rpm` (EL/SUSE), `make deb` (Debian/Ubuntu) | Packaging-path breakage on the six supported distros; package install, on-disk layout, and embedded-SBOM checks | CI ([distro-build.yml](../../.github/workflows/distro-build.yml), on push/PR to main); local only on matching distros |
| License compliance | `make check-licenses` | Missing notices/attribution/provenance pins; copyleft in `third_party/`; undeclared spec runtime dependencies | Local (works on macOS) and CI ([license-audit.yml](../../.github/workflows/license-audit.yml)) |
| Dependency-graph audit | ([scripts/audit-dependency-graph.py](../../scripts/audit-dependency-graph.py)) | Off-allowlist licenses among indexed packages | CI ([license-audit.yml](../../.github/workflows/license-audit.yml); currently a no-op — no package manifest exists) |
| Vendor drift audit | `sh scripts/check_qrcodegen_upstream.sh` | Tampering or semantic drift in the vendored QR encoder; upstream advancing past the provenance pin | Local (network-required) and CI ([vendor-audit.yml](../../.github/workflows/vendor-audit.yml), monthly and on `third_party/**` PRs) |
| CVE exposure scan | ([scripts/summarize-trivy-report.py](../../scripts/summarize-trivy-report.py) over a Trivy report) | CRITICAL vulnerabilities with available fixes in the distro build images (HIGH findings are report-only) | CI ([security-scan.yml](../../.github/workflows/security-scan.yml), monthly) |
| Fuzz harnesses | [tests/fuzz/](../../tests/fuzz/) (opt-in, clang/libFuzzer) | Crash, UB, and leak inputs over the pure-logic parsers and validators | Local, opt-in (not a CI gate) |

Two notes on enforcement: branch protection makes the **PR-running** CI checks
binding for merges; the scheduled-only jobs (`vendor-audit`, `security-scan`)
are maintenance signals and must stay off the required-checks list, because a
required check that never runs on a PR would block every merge. The local
commands above mirror CI exactly where the host allows — macOS hosts cannot run
the native build/test gates ([CONTRIBUTING.md](../../CONTRIBUTING.md#developing-on-a-non-linux-host-macos)
and [`.agents/context.md` §3.3](../../.agents/context.md#33-non-linux-macos--windows-hosts)
cover the container recipe).

## 5. Release Process

The project releases **source versions only** — no binaries, no package
repositories are published. The canonical sequence (also implemented by the
[release-bump agent skill](../../.agents/skills/release-bump/SKILL.md); keep
the two in sync) is:

1. **Confirm readiness.** Every gate in the section 4 matrix exits cleanly on
   `main`, and the CHANGELOG's `[Unreleased]` entries are final.
2. **Sync the version across the five synced sources:**
   * [`include/metadata.h`](../../include/metadata.h) — `MODULE_VERSION`
     (canonical; it also feeds the User-Agent string, so a bump is observable
     on the wire);
   * [`Makefile`](../../Makefile) — the `VERSION ?=` default;
   * [`packaging/pam_oidc_device.spec`](../../packaging/pam_oidc_device.spec) —
     the `%global mod_version` default;
   * [`packaging/gen-changelog.py`](../../packaging/gen-changelog.py) — its
     `default_ver` fallback;
   * [`.agents/context.md`](../../.agents/context.md) — wherever the version is
     stated (project-identity line).
3. **Finalize the changelog.** In [`CHANGELOG.md`](../../CHANGELOG.md), move
   the `[Unreleased]` entries into a new dated `## [X.Y.Z] - YYYY-MM-DD`
   section. Never rewrite historical entries' version strings.
4. **Verify the sync** (example for releasing 1.0.0 — escape the dots or use
   the literal new version):
   `grep -n '1\.0\.0' include/metadata.h Makefile packaging/pam_oidc_device.spec packaging/gen-changelog.py`
   and confirm `.agents/context.md` references the new version.
5. **Regenerate the SBOM.** Run `make sbom-static` — `SBOM.spdx.json` (the
   checked-in SPDX 2.3 inventory) must carry the new version, so this runs
   *after* the version sync (the generator reads `include/metadata.h`).
   Review the diff: beyond the version, pins, and creation timestamp, nothing
   should change (see [docs/packaging.md](../packaging.md#software-bill-of-materials-sbom)).
   If the release date moves after the SBOM was generated (e.g. the
   CHANGELOG section is re-dated), re-run `make sbom-static` as the final
   content step so its `created` timestamp matches the `## [X.Y.Z] - date`
   release date.
6. **Merge, verify, then tag.** Merge the release PR and confirm the required
   CI checks pass on the final release commit on `main`. Create and push an
   annotated tag for that exact commit using the existing `vX.Y.Z` naming
   pattern (for example, `v0.3.7`).
7. **RPM changelog generation is automatic** — the `make rpm` target appends
   `packaging/gen-changelog.py CHANGELOG.md include/metadata.h` output to the
   spec copy it builds from ([Makefile](../../Makefile), `rpm` target); no
   manual spec changelog editing is needed or correct.
8. **Post-tag.** The CI distro builds validate the packaging path on every push
   to `main`; operators build from the tagged source using
   [docs/packaging.md](../packaging.md). Nothing binary is published, so there
   is no release-asset upload step.

## 6. Distribution & Support

Distribution is source plus build instructions: users clone the repository (or
download a tagged source archive) and build with the provided scripts — the
[packaging guide](../packaging.md) documents RPM/DEB builds and carries the
[supported-distribution EOL table](../packaging.md#supported-distributions--end-of-life-dates);
day-to-day deployment is the
[Getting Started guide](../getting-started.md). The project does not maintain
packages or package repositories; the CI distro jobs exist to validate the
packaging path, not to distribute artifacts.

## 7. Security Lifecycle

Vulnerability disclosure and incident response are documented in
[SECURITY.md](../../SECURITY.md) (private reporting channel;
[incident-response checklist](../../SECURITY.md#incident-response)); the
[threat model](../threat-model.md) carries the trust boundaries, threat matrix,
mitigation deep-dives, and a dated [Reassessment Record](../threat-model.md#reassessment-record).
Automated security auditing runs continuously through the CI gates (the license,
vendor-drift, and CVE rows of the section 4 matrix) plus documented review
passes ([`.agents/context.md` §10](../../.agents/context.md#10-specialized-review-workflows-audit-passes)).
The OWASP A01–A10:2025 question baseline for those reviews is preserved in
[`.agents/context.md` §10.5](../../.agents/context.md#105-code-risk-discussion-question-baseline)
(the standalone Q&A document `CODE_RISK_DISCUSSION.md` was retired 2026-12-09;
its answers live in the living documents cited in this section). **Outstanding:** the
formal third-party security review is still pending — tracked as a dated open
item in the [threat model's Reassessment Record](../threat-model.md#reassessment-record)
(the README's former pre-release notice was removed with the 1.0.0 release; the
review remains open and is recorded there).

---

*Drift-control rule for maintainers: this document maps stages to sources; it
does not restate them. If a linked document's procedure changes, the link (and
at most the one-line summary) changes here — the procedure itself is edited in
exactly one place.*
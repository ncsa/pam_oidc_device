# Security Policy

`pam_oidc_device` is a Linux Pluggable Authentication Module (PAM) that authenticates system users via the [OAuth 2.0 Device Authorization Grant](https://www.rfc-editor.org/rfc/rfc8628). Security is a priority for this project. This document defines how to report security vulnerabilities and indexes the project's security documentation.

## Table of Contents

* [Reporting a Vulnerability](#reporting-a-vulnerability)
* [Incident Response](#incident-response)
* [Security Documentation](#security-documentation)

---

## Reporting a Vulnerability

> [!IMPORTANT]
> **Found a vulnerability? Do not open a public issue or discuss it publicly.**
> Report it privately by email to the University of Illinois Cybersecurity Team:
> **[securitysupport@illinois.edu](mailto:securitysupport@illinois.edu)**.

`pam_oidc_device` is developed by NCSA CyberInfrastructure at the University of
Illinois, and security disclosures follow the
[University of Illinois Cybersecurity Vulnerability Disclosure](https://go.illinois.edu/vulnerability)
program.

### How to disclose a vulnerability

Send an email to [securitysupport@illinois.edu](mailto:securitysupport@illinois.edu).

To help the Cybersecurity Team review, investigate, and validate your report,
please include as much detail as possible:

1. A detailed description of your discovery and its impact — what could happen
   if the vulnerability were exploited.
2. Clear, concise, reproducible steps or a working proof of concept. If
   applicable, include screenshots or videos — these can assist in reproducing
   the issue.
3. Relevant environment details, affected operating systems, and dependency
   versions (`libcurl`, `json-c`, `glibc`, etc.).
4. Any additional related logs or supporting information.
5. A recommended solution (optional, but appreciated).

Reports are reviewed, investigated, and validated per the disclosure program;
please allow **four weeks** before contacting the team for an update.

### Safe harbor and rules of engagement

Vulnerability research conducted within the terms of the disclosure program and
Illinois IT policies is considered **lawful, helpful to the Illinois
cybersecurity posture, and conducted in good faith**. In particular, you must:

* **Work with the team.** Promptly report any findings, stop after you find the
  first vulnerability, and request permission to continue testing.
* **Respect privacy.** Contact the team immediately if you access anyone else's
  data — usernames, passwords, or other credentials — and do not save, store, or
  transmit that information.
* **Act in good faith.** Report the vulnerability with no conditions attached,
  and do not publicly disclose any vulnerability without explicit written
  permission from Technology Services.

You must not perform tests that disrupt services (including denial-of-service or
resource-exhaustion attacks), exfiltrate data (use a proof of concept instead),
or use a vulnerability to disable further security controls.

The full terms — including what else not to do, and examples of vulnerabilities
in and out of scope — are documented on the
[Vulnerability Disclosure](https://go.illinois.edu/vulnerability) page. If you
are uncertain whether your security research is consistent with the program,
email your question to [security@illinois.edu](mailto:security@illinois.edu).

> [!NOTE]
> The University of Illinois does not offer compensation for vulnerability
> disclosures.

---

## Incident Response

The procedure above covers *reported* vulnerabilities. This section is the
project-level checklist for incidents in which the module, its source
repository, or its release channel is suspected **compromised** (malicious code
merged or pushed, tampered release artifacts, or leaked release/automation
credentials). Anything touching institutional systems or data is additionally
governed by the University's incident process — coordinate with the
Cybersecurity Team rather than acting alone.

1. **Contain.** Stop distribution of the affected artifacts: yank/withdraw any
   affected GitHub releases or tags. The project publishes **source only** (no
   binary packages), so the exposure path is operators who built from the
   affected commits or tags — they are the population to notify in step 4. If
   repository write access or an automation credential is suspected leaked,
   rotate it immediately and audit recent pushes, tags, and workflow runs.
2. **Assess.** Bound the affected version range using the provenance records:
   the signed Git history, `CHANGELOG.md` (version boundaries), and the
   vendored-component pins (`third_party/qrcodegen/vendor-provenance.txt`).
   Identify the operators who could have built from a compromised tag or
   `main` in that range. Third-party repackaging is outside the project's
   control but should be considered when assessing exposure.
3. **Remediate.** Build and verify the fix through the normal CI-mirrored gates
   (zero-warning build, CMocka suite, sanitizers, lint, e2e sandbox); re-cut a
   clean release from a verified commit. If user credentials or provider data
   could be implicated, involve the Cybersecurity Team before publishing
   anything.
4. **Communicate.** Publish an advisory: a `CHANGELOG.md` entry (severity and
   affected versions), a status note in the README, and release notes for the
   clean version. When institutional accounts or data are implicated, follow
   the University's notification process instead of publishing details
   independently.
5. **Review.** Add regression coverage (unit/e2e/CI gate) for the failure mode
   that allowed the incident, record the lessons in the maintainers' working
   notes, and — if trust boundaries changed — append an entry to the threat
   model's [Reassessment Record](docs/threat-model.md#reassessment-record).

> [!NOTE]
> The project does not publish binary packages: operators build from source
> using the provided scripts, so artifact integrity rests on the Git repository
> itself (tagged releases). The CI RPM/DEB builds validate the packaging path —
> they are not distributed. If release signing is introduced, suspected key
> compromise additionally requires key rotation and revocation of every
> artifact signed with the exposed key.

---

## Security Documentation

The project's security architecture and threat analysis are documented in:

* [Threat Model & Security Architecture](docs/threat-model.md) — trust boundaries, the threat matrix, and mitigation deep dives (terminal injection defense, process memory scrubbing, configuration hardening, PKCE device-flow binding, and more).
* [Local JWT Claim Inspection](docs/jwt-validation.md) — pre-flight claims-only inspection (`verify_jwt_claims`), issuer pinning, and audience checks.
* **JWT trust model** — the JWT signature is intentionally **NOT** verified. Token trust rests **entirely** on enforced TLS + the provider's UserInfo endpoint, and there is **no JWKS / `jwks_url` signature path** (`jwks_url`/`introspection_endpoint` are accepted-but-unused). Consuming ID-token claims directly (offline, without a fresh UserInfo call) would be **High severity** and require adding signature verification. See the [threat-model §5](docs/threat-model.md#5-local-jwt-claims-inspection-vs-downstream-signature-enforcement) operator callout.
* [Account & Group Access Control](docs/access-control.md) — restricting access via `allow_users`, `deny_users`, and provider group/role claims (`allow_groups`/`deny_groups`).

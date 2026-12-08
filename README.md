# PAM OAuth 2.0 Device Authorization Grant Module (`pam_oidc_device`)

[![Build verification workflow status](https://github.com/ncsa/pam_oidc_device/actions/workflows/build.yml/badge.svg)](https://github.com/ncsa/pam_oidc_device/actions/workflows/build.yml)
[![Lint and static analysis workflow status](https://github.com/ncsa/pam_oidc_device/actions/workflows/lint.yml/badge.svg)](https://github.com/ncsa/pam_oidc_device/actions/workflows/lint.yml)
[![Project license: MIT](https://img.shields.io/github/license/ncsa/pam_oidc_device?color=green)](LICENSE)

> [!WARNING]
> **Pre-Release Notice**:
> This module is in active pre-release. It has passed initial functional testing and automated test suites, but awaits formal security review (see the [Developer Review Guide](docs/developer/review.md)). We encourage community testing and feedback, but advise against deploying to live production systems without prior internal audit.

`pam_oidc_device` is a Linux PAM module — a small program that plugs into the
PAM authentication stack of services such as OpenSSH — that enables
OpenID Connect sign-in via the **OAuth 2.0 Device Authorization Grant**
([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628)). Users approve logins in a
browser — on another device, or on the same machine — instead of entering passwords directly into SSH;
once the provider approves the code, the module validates the provider's
identity claims and completes the login sequence. It works with any
[OIDC](https://openid.net/) identity provider (e.g., Keycloak, Okta,
Auth0, CILogon, or Microsoft Entra ID) and — because it is a standard PAM module — extends
beyond SSH to any PAM-managed service that gives the user a terminal.

Designed for Linux servers, HPC systems, bastion hosts, research computing
environments, and other systems that need browser-based authentication without
running a local web login flow.

## Table of Contents

* [Use Cases](#use-cases)
* [Device Flow Is Not MFA By Itself](#device-flow-is-not-mfa-by-itself)
* [How It Works](#how-it-works)
* [Key Features](#key-features)
* [Quickstart](#quickstart)
* [Beyond SSH: Other PAM Services](#beyond-ssh-other-pam-services)
* [Logging & Auditing](#logging--auditing)
* [Documentation](#documentation)
* [Security & Credential Handling](#security--credential-handling)
* [Third-Party Components & Licenses](#third-party-components--licenses)
* [Accessibility](#accessibility)
* [End-of-Life & Support](#end-of-life--support)
* [License & Community](#license--community)

---

## Use Cases

`pam_oidc_device` is useful when:

* SSH passwords should never be typed into shared systems.
* Local accounts need to be tied to identities in your organization's identity provider.
* Password authentication has been disabled.
* MFA enforcement should occur at the identity provider.
* HPC, research, or bastion hosts need centralized identity management.

---

## Device Flow Is Not MFA By Itself

This module enforces one thing: that the login was approved **out-of-band** by your identity
provider through the device flow, plus any claim, group, and role policies you configure. By
itself it does not require a second factor — a user whose provider sign-in is just a password has
completed exactly one factor through this module.

That is why this module is normally deployed *as one layer of a larger control*. When your PAM
stack combines the device-flow sign-in with other PAM modules, or when your identity provider
enforces a second step (e.g., a phishing-resistant MFA challenge) during the browser sign-in, the
resulting login *is* multi-factor; the module is the out-of-band step in that combination, not an
MFA guarantee on its own. See the [Use Cases](#use-cases) above and the
[Threat Model](docs/threat-model.md) for the deployment guidance.

---

## How It Works

### The Device Authorization Grant (RFC 8628)

The **OAuth 2.0 Device Authorization Grant** ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628)) is the standard authorization flow for **limited-input clients** — systems with no comfortable place to type a username and password. It splits sign-in across two sessions: the limited-input client requests a short, single-use **user code** and a **verification URL**, displays both, and then polls the identity provider; on *another* device — or in a browser on the same machine — the user opens the URL, signs in, and approves the code. No password ever travels through the limited-input client — the only secret it handles is the short, expiring user code. The same pattern powers smart-TV and streaming apps, game consoles, and headless devices.

The full background, and how it maps onto a Linux PAM module, is in the [device-flow guide](docs/device-flow.md).

### The Authentication Sequence

The device flow delivers out-of-band sign-in without any client-side software on the login host.

**Figure 1 — Device-flow authentication sequence.** The SSH terminal (limited-input client) and
the browser — usually on a second device — are both operated by the user; the PAM module talks only to the
identity provider:

```mermaid
sequenceDiagram
    autonumber
    actor U1 as User (SSH terminal)
    participant M as pam_oidc_device
    actor U2 as User (browser session)
    participant IdP as OIDC Identity Provider

    U1->>M: ssh user@host (PAM auth stack)
    M->>IdP: Device authorization request (device_authorization_endpoint)
    IdP-->>M: user_code + verification URL
    M-->>U1: Sign-in prompt: URL + user code
    U1->>M: Press Enter (flushes prompt, begins polling)
    U2->>IdP: Open URL, sign in, approve user_code
    loop Monotonic-clock polling (with backoff)
        M->>IdP: Token request (device_code, PKCE)
        IdP-->>M: authorization_pending …
    end
    IdP-->>M: access token + identity claims
    M->>M: Validate token & claims against local user
    M-->>U1: Login granted (or failed closed)
```

What the SSH session looks like (built-in default prompt; the optional QR code is omitted here):

```text
Sign in via browser:
  https://auth.example.com/oauth2/device/code?user_code=ABCD-EFGH

Manual entry: https://auth.example.com/oauth2/device/code  |  Code: ABCD-EFGH
Waiting for approval (expires in 2m).
Open the sign-in link above in a browser, then press [Enter].
```

No passwords cross the wire in this flow, and no provider credentials live on the host beyond the `client_id`/`client_secret` in the root-only config file.

---

## Key Features

* **Standard RFC 8628 Flow:** Monotonic-clock (`CLOCK_MONOTONIC`) polling immune to wall-clock time adjustments, resilient backoff for transient network errors, and real-time prompt streaming over SSH `keyboard-interactive` sessions. The first token poll fires immediately once you press Enter, so approval in the browser is detected the moment polling begins — even if it happened while the confirmation prompt was still waiting.
* **PKCE (RFC 7636):** Optional S256 code-verifier/code-challenge pairs bind the token exchange to the originating device-flow attempt; enabled via `use_pkce = true|false|auto` (`auto` probes the provider's discovery document once and fails safe to off).
* **Flexible Claim Mapping:** Extract local system usernames from OIDC UserInfo claims (`sub`, `preferred_username`, etc.) using POSIX Extended Regular Expressions.
* **Pre-Flight Access Controls:** Reject unauthorized local accounts *before* contacting the identity provider, limiting identity mapping risks.
* **Group & Role Authorization:** Restrict access to users belonging to specific provider groups or roles.
* **Optional Local JWT Claim Inspection:** `verify_jwt_claims` (off by default) adds a pre-flight `exp`/`nbf`/`iss`/`aud` check plus the JWT-`sub` vs UserInfo-`sub` consistency check — recommended wherever token substitution is a realistic threat. It is claims-only by design: cryptographic signature enforcement stays at the provider's UserInfo endpoint ([JWT validation guide](docs/jwt-validation.md)).
* **Fail-Closed Validation:** Once the provider approves the code, the module validates the returned token and identity claims against the local system user — plus any configured group/role and JWT claim checks — before completing the login; any mismatch or error blocks the login instead of passing it through.
* **Sign-In Confirmation:** The module shows the sign-in URL and code, then waits for a single Enter before polling the token endpoint begins — giving you time to note the URL and code on a secondary device. The Enter keystroke also reliably flushes the prompt to OpenSSH `keyboard-interactive` clients, which otherwise buffer informational text until a prompt triggers a round-trip.
* **Security & Memory Hardening:** Zeroes sensitive memory buffers in process RAM (`secure_memzero`), enforces strict root ownership (`0600`/`0640` permissions), and sanitizes terminal output against ANSI escape sequence injection.
* **Clickable Sign-In Links (Opt-In):** The built-in default prompt can render the verification URL(s) as clickable terminal hyperlinks (OSC 8) via `[prompt] clickable_url = true`; the default is `false`. Enable `true` only where every client terminal is known to implement OSC 8 — macOS Terminal.app and xterm do not. The URL is always also displayed in full as plain, selectable text (the hyperlink's visible label is the URL itself), so no terminal or screen reader depends on the link decoration.
* **Convenience: Terminal QR Sign-In:** As a usability enhancement, the opt-in `[qr]` section renders the device-flow sign-in URL as a scannable QR code on TTY logins so users can open it with a phone camera. The QR code plays no role in the authentication architecture: it is off by default, authentication never depends on it, and when it is disabled or rendering fails, the plain text prompt is still shown.

---

## Quickstart

Deploy `pam_oidc_device` in 4 steps. The complete walkthrough — prerequisites, provider configuration values, `authselect` on Enterprise Linux, and logging — lives in the [Getting Started guide](docs/getting-started.md). The project distributes **source only** (no prebuilt binaries); to build and install RPM/DEB packages from source instead of running `make install` directly, see the [RPM/DEB packaging guide](docs/packaging.md).

### Step 1: Install the Module

```bash
git clone https://github.com/ncsa/pam_oidc_device.git
cd pam_oidc_device
# install your distro's build dependencies first —
# see the per-distro lists in Getting Started §2
make
sudo make install
```

---

### Step 2: Configure `/etc/pam_oidc_device.conf`

Create or edit `/etc/pam_oidc_device.conf` (owned by `root:root`, permissions `0600`) with the four
required provider settings (`client_id` plus the device-authorization, token, and userinfo
endpoints) and your claim mapping:

```ini
[oauth]
client_id = your-oauth-client-id
device_authorization_endpoint = https://auth.example.com/oauth2/v2.0/devicecode
token_endpoint = https://auth.example.com/oauth2/v2.0/token
userinfo_endpoint = https://auth.example.com/oauth2/v2.0/userinfo
scopes = openid profile email

[claim]
# claim_regex is REQUIRED (there is no default)
claim_field = preferred_username
claim_regex = ^jdoe$
```

The full annotated template — every option including `use_pkce`, access controls, prompt
customization, and the opt-in `[qr]` section — is in
[Getting Started §3](docs/getting-started.md).

---

### Step 3: Enable OpenSSH Keyboard-Interactive Mode

Ensure `/etc/ssh/sshd_config` permits interactive PAM prompting:

```sshd_config
UsePAM yes
KbdInteractiveAuthentication yes
AuthenticationMethods keyboard-interactive
```

Reload SSH configuration:

```bash
sudo systemctl reload sshd
```

(Extended hardening — connection-burst throttling, rate-limiting, and idle pre-auth timeouts — is in [Getting Started §4](docs/getting-started.md).)

---

### Step 4: Add Module to PAM (`/etc/pam.d/sshd`)

Append `pam_oidc_device.so` into your PAM SSH authentication stack (`/etc/pam.d/sshd`):

```pam
# /etc/pam.d/sshd
auth        required      pam_sepermit.so
auth        substack      password-auth
# Guard non-system accounts (UID >= 1000)
auth        required      pam_succeed_if.so uid >= 1000 quiet
auth        required      pam_oidc_device.so
auth        include       postlogin
```

> [!WARNING]
> **Use `required` (or `requisite`), not `sufficient`.** If `pam_oidc_device.so` fails for any reason — a rejected user code, a claim/identity mismatch, a network/IdP error, or an invalid `/etc/pam_oidc_device.conf` — a device-flow login can't complete, and with `sufficient` that failure does **not** block login: PAM moves on to the next module and can authenticate the user through your fallback method **without ever completing the OIDC flow**. `required` / `requisite` keeps the module fail-closed so a misconfiguration can't silently downgrade authentication. See [Getting Started §5](docs/getting-started.md) for the full discussion, and §6 for keeping the integration across `authselect` profile re-applications on Enterprise Linux.
>
> Fail-closed also means availability follows your identity provider: an IdP outage blocks every login that routes through this module. Do not make it — or any single PAM module — your only authentication path; keep an independent break-glass path such as the distribution's default local console stack (see [Getting Started §5](docs/getting-started.md)).

---

## Beyond SSH: Other PAM Services

OpenSSH is the primary, best-documented use case for this module, but `pam_oidc_device` is a standard PAM module: the same device-flow sign-in works with **any Linux service that authenticates through PAM** and gives the user a terminal to read the verification prompt:

* **`sudo` and `su`** — device-flow step-up before privilege escalation (`/etc/pam.d/sudo`, `/etc/pam.d/su`);
* **Local console and display-manager logins** (`login`/`getty`, GDM, SDDM) — where the optional terminal QR code makes approval especially quick, since a phone is usually right there;
* **PAM-aware daemons and stacks** (LXD, Proxmox VE, and similar services that gate their operations through PAM).

Two rules apply outside SSH:

1. **The user needs an interactive terminal.** The flow requires reading the URL/code and pressing Enter, so services without an interactive user — cron jobs, `sudo -n`, non-interactive PAM policy checks — cannot complete it.
2. **The fail-closed rule applies everywhere.** Use `required` or `requisite`, never `sufficient`, in every PAM stack you add the module to (the Step 4 warning above).

For service-specific stack placement and the `authselect` interaction, see [Getting Started §5–§6](docs/getting-started.md).

---

## Logging & Auditing

All module authentication events write to `syslog` under facility `LOG_AUTHPRIV` (typically `/var/log/secure` or systemd journal).

To trace live logins and troubleshoot issues:

```bash
sudo journalctl -f -u sshd | grep pam_oidc_device
```

To enable detailed tracing temporarily, set `loglevel = debug` or `loglevel = verbose` in the `[runtime]` section of `/etc/pam_oidc_device.conf`. Note that `verbose` additionally writes **every provider claim value — personal data — to the system log**: keep it enabled only while troubleshooting a specific login, and do not forward its output to centralized log collection while it is on (see [Getting Started §7](docs/getting-started.md#7-logging--auditing)).

---

## Documentation

Pick the guide that matches what you are about to do:

| I want to… | Read |
| --- | --- |
| **Deploy it from scratch** (install, config, OpenSSH, PAM stack, `authselect`, logging) | [Getting Started](docs/getting-started.md) |
| **Understand the device flow protocol** (RFC 8628 background, where you've seen it before, how it maps to PAM) | [Device-Flow Guide](docs/device-flow.md) |
| **Protect something other than SSH** (`sudo`, `su`, console logins, PAM-aware daemons) | [Beyond SSH: Other PAM Services](#beyond-ssh-other-pam-services) |
| **Connect my identity provider** (discover endpoints, PKCE support, complete config templates) | [Provider Examples & Discovery](examples/README.md) |
| **Test it before relying on it** (one-command e2e sandbox, `pamtester`, trial IdP, pre-production audit) | [Testing & Pre-Production Audit Guide](docs/testing.md) |
| **Restrict who can log in** (local users, provider groups/roles) | [Account & Group Access Control](docs/access-control.md) |
| **Harden token acceptance** (issuer pinning, audience, `exp`/`nbf`) | [Local JWT Claim Inspection](docs/jwt-validation.md) |
| **Understand the security model** (threat matrix, injection defense, memory scrubbing, credential handling) | [Security Policy](SECURITY.md), [Threat Model](docs/threat-model.md) |
| **Review accessibility & compliance posture** (WCAG 2.1 AA, terminal UX) | [Accessibility](docs/accessibility.md) |
| **Build RPM/DEB packages** | [Building RPM & DEB Packages](docs/packaging.md) |
| **Review the software bill of materials** (SPDX 2.3 inventory, regenerate with `make sbom-static`) | [SBOM.spdx.json](SBOM.spdx.json) · [packaging guide](docs/packaging.md#software-bill-of-materials-sbom) |
| **Contribute** (build/test gates, developing on non-Linux hosts) | [Contributing Guide](CONTRIBUTING.md) |
| **See the full development lifecycle** (intake, review, verification gates, release process, security lifecycle) | [SDLC & Release Process](docs/developer/sdlc.md) |

---

## Security & Credential Handling

The module keeps all provider secret material in process memory only: device
codes, tokens, and response bodies are never written to disk or to swap, and
module-owned secrets (client secret, access/refresh tokens, decoded JSON
fields) are scrubbed with `secure_memzero` before release. Every terminal-facing
value (URLs, user codes, rendered prompts) is validated against ANSI and
control-character injection before display.

The full treatment — threat matrix, attack-vector breakdown, trust boundaries,
memory-scrubbing discipline, user-code format policy, and the
client-authentication method (`client_secret_post`) — is in the
[Threat Model & Security Architecture](docs/threat-model.md).

---

## Third-Party Components & Licenses

The module's own code is MIT-licensed. It vendors exactly one third-party component —
**Project Nayuki's QR Code generator (C edition, MIT)** — and otherwise links against
standard system libraries that ship as distribution packages (Linux-PAM, cURL, json-c,
OpenSSL; CMocka is build/test-only and never shipped).

Full licensing, provenance pins, local-deviation records, and the license-audit procedure
are maintained in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and checked
automatically in CI (the [license audit workflow](.github/workflows/license-audit.yml)
plus the [vendor drift audit](.github/workflows/vendor-audit.yml)).

---

## Accessibility

This project's documentation and terminal user experience are built to
[WCAG 2.1 Level AA](https://www.w3.org/TR/WCAG21/) — the shared technical
baseline of the accessibility mandates governing NCSA / University of
Illinois public-facing content (IITAA 2.1, ADA Title II, and Section 508).

In short: the guides under `docs/` use semantic headings, tables with header
rows, and text alternatives for every image; the terminal sign-in experience
is text-first and screen-reader friendly — the sign-in URL and user code are
always presented as plain, selectable terminal text, and failed attempts
deliver a plain-text, actionable explanation rather than a bare
"permission denied." The optional `[qr]` code is strictly supplemental:
authentication never depends on it, and `style = ascii` renders it for
minimal fonts.

The full details — each mandate, the concrete WCAG criteria in play, and
how to report an accessibility barrier — are in the
[Accessibility guide](docs/accessibility.md).

---

## End-of-Life & Support

**Maintenance & support level.** This product is developed and maintained by
NCSA CyberInfrastructure on a best-effort basis. There is no paid support
tier: issue reports, security disclosures (see [SECURITY.md](SECURITY.md)),
and release updates are handled as maintainer capacity allows.

**End-of-Life status.** As of the last update to this README, no fixed
End-of-Life or End-of-Support date has been set for this product. When one
is decided, it will be stated in this section and announced in the
[CHANGELOG](CHANGELOG.md) ahead of the final release, so operators can plan.
Following the University of Illinois Technology Services guidance on
[end-of-life README language for open-source
tools](https://answers.uillinois.edu/illinois/109544): the End-of-Life date
(the last date updates, releases, or patches will be provided) will be no
later than the end-of-life of the nearest limiting dependency, and the
End-of-Support date (the last date support will be provided) will be no
earlier than the End-of-Life date — for this project the two are expected
to be the same date.

**Dependencies to watch.** The module bundles no libraries: it links against
the host distribution's Linux-PAM, cURL, json-c, and OpenSSL packages. Of
these, only OpenSSL publishes fixed support horizons, and the one this
project tracks is the **OpenSSL 3.5 LTS line, supported by upstream until
2030-04-08** ([OpenSSL release strategy](https://openssl.org/policies/releasestrat.html))
— the nearest dated runtime dependency across the supported distribution
matrix: Rocky 10, openSUSE Leap 16.0, Debian 13, Ubuntu 26.04 LTS, and
current Rocky 9 minors all ship the 3.5 line (RHEL 9.7, November 2025,
rebased Rocky 9's OpenSSL from the upstream-EOL 3.0 line to 3.5), while
Rocky 8 ships the 1.1.1 line, whose upstream support ended in September
2023 and which its vendor patches until Rocky 8's own end-of-life. When
that date approaches — or when upstream announces a
successor LTS — this project re-declares its support horizon here. cURL,
Linux-PAM, and json-c publish no fixed end-of-life dates: their lifetimes
are governed by the host distribution, as documented in the
[packaging guide's end-of-life table](docs/packaging.md#supported-distributions--end-of-life-dates),
which also holds the build-and-test matrix dates (verified against vendor
lifecycle pages). Security updates to these runtime libraries — including a
critical libcurl or OpenSSL fix — are applied through the distribution's
package channel: the module links all four dynamically, so the already-built
module picks the update up at the next authentication, with **no rebuild or
re-link** ([dependency horizons](docs/packaging.md#upstream-dependency-horizons)).

**What end-of-life means here.** Reaching end of life means the project
stops providing updates, releases, and patches — not that installed copies
stop working: a built module keeps authenticating as long as your
distribution and identity provider support it. There is no designated
successor product. On end-of-life the repository will be archived
read-only; the MIT license continues, so operators may keep building from
source, fork, or evaluate alternatives at that point.

This end-of-life statement follows University of Illinois Technology
Services guidance and supports the University's cybersecurity standards for
application development and maintenance: the
[Application Development Security Standard (IT-07)](https://go.illinois.edu/secstd-IT07)
and the [Development Process Standard (IT-08)](https://go.illinois.edu/secstd-IT08).

---

## License & Community

* **License:** This project is licensed under the [MIT License](LICENSE).
* **Release History:** See [CHANGELOG.md](CHANGELOG.md).
* **Security Disclosures:** See [SECURITY.md](SECURITY.md).
* **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md).

Developed and maintained by **NCSA CyberInfrastructure** ([NCSA website](https://www.ncsa.illinois.edu/)).

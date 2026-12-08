# Building RPM & DEB Packages

How to build distributable `pam_oidc_device` packages. Day-to-day deployment
can also use `make && sudo make install` — see the
[Getting Started guide](getting-started.md) §2.

## Supported Distributions & End-of-Life Dates

The module bundles no libraries: its runtime security surface is the host
distribution's `libpam` / `libcurl` / `json-c` / `OpenSSL` stack, which inherits
the distribution's own security-update channel. The support matrix therefore
inherits each distribution's EOL horizon — plan host migrations before a
supported distribution reaches end of life. Dates below were verified against
vendor lifecycle pages on **2026-12-08**; the monthly Trivy scan
(`.github/workflows/security-scan.yml`) reports known-CVE exposure (fixes
available) of these exact base images.

| Distribution | CI build image | Released | End of support | Notes |
|---|---|---|---|---|
| Rocky Linux 8 | `rockylinux/rockylinux:8` | May 2021 | **2029-05-31** | Mirrors the RHEL 8 lifecycle |
| Rocky Linux 9 | `rockylinux/rockylinux:9` | Jul 2022 | **2032-05-31** | Mirrors the RHEL 9 lifecycle |
| Rocky Linux 10 | `rockylinux/rockylinux:10` | Jun 2025 | **2035-05-31** | Mirrors the RHEL 10 lifecycle |
| openSUSE Leap 16.0 | `opensuse/leap:16.0` | Oct 2025 | **Oct 2027** (maintained until the successor release) | Leap 16.x minors get 24 months each; lifecycle aligned with SLE ([openSUSE Lifetime](https://en.opensuse.org/Lifetime)) |
| Debian 13 (trixie) | `debian:13` | 2025-08-09 | full support to 2028-08-09; **LTS to 2030-06-30** | Freexian ELTS extends to 2035-06-30 ([debian.org](https://www.debian.org/releases/)) |
| Ubuntu 26.04 LTS | `ubuntu:26.04` | Apr 2026 | standard maintenance to **May 2031** | Ubuntu Pro ESM to May 2036, Legacy add-on to May 2041 ([ubuntu.com](https://ubuntu.com/about/release-cycle)) |

When a row reaches EOL, the intended response is to retire that matrix entry in
`distro-build.yml` / `security-scan.yml` and add the successor release — not to
keep building against an unsupported base image.

### Upstream Dependency Horizons

The table above governs the build-and-test matrix. The module's runtime
libraries are supplied by the host distribution, and of the four only OpenSSL
publishes fixed support horizons upstream. The horizons below (verified
2026-12-09) are the repo's single source of truth for dependency dates; the
README's [End-of-Life & Support](../README.md#end-of-life--support) section
restates the watch item and links here.

| Dependency | Upstream horizon | Notes |
|---|---|---|
| OpenSSL 3.5 LTS | **2030-04-08** | The watch item: the nearest dated runtime dependency across the matrix. Rocky 10, openSUSE Leap 16.0, Debian 13, Ubuntu 26.04 LTS, and current Rocky 9 minors all ship the 3.5 line (RHEL 9.7, Nov 2025, rebased Rocky 9 from the upstream-EOL 3.0 line); Rocky 8 ships the 1.1.1 line, upstream-EOL since Sept 2023, vendor-patched until its own end-of-life ([OpenSSL release strategy](https://openssl.org/policies/releasestrat.html)) |
| cURL | No fixed EOL | Single rolling release branch (new release about every 8 weeks, no LTS branch); distro-maintained branches live as long as the distribution |
| Linux-PAM | No fixed EOL | "Latest version" model (1.7 current); distro-governed |
| json-c | No fixed EOL | No published support policy; distro-governed |

When the OpenSSL 3.5 LTS date approaches — or when upstream announces a
successor LTS (OpenSSL's published cadence: an LTS every odd April starting
from 3.5, major release 5.0 in October 2027) — the project re-declares its
support horizon in the README's End-of-Life & Support section.

### Runtime Library Security Updates (No Rebuild Required)

The module links Linux-PAM, libcurl, json-c, and OpenSSL dynamically and bundles none of them
(see [Software Bill of Materials (SBOM)](#software-bill-of-materials-sbom)). When the
distribution ships a security update for any of them — for example a critical libcurl fix —
applying an ABI-compatible update requires no module rebuild or relink. A running process can
retain the old library; follow the distribution's restart or reboot guidance to pick up the fix.
Supported distributions typically backport fixes without changing the libraries' soname/ABI. See the
[build-and-test matrix](#supported-distributions--end-of-life-dates) for supported releases.

## Building RPM Packages (EL8 / EL9 / EL10 / SUSE)

Building RPM packages locally requires `libcmocka-devel` (on EL, available in the CRB / CodeReady Builder repository):

```bash
# Enable CRB repository (EL only)
sudo dnf install -y dnf-plugins-core
sudo dnf config-manager --set-enabled crb

# Install build dependencies & compile RPM
sudo dnf builddep -y packaging/pam_oidc_device.spec
make rpm
```

The resulting packages will be generated under `rpmbuild/RPMS/x86_64/`:

```bash
sudo dnf localinstall -y rpmbuild/RPMS/x86_64/pam_oidc_device-0.3.0-1.el9.x86_64.rpm
```

The same `make rpm` target works on **SUSE** (openSUSE Leap / SLES) — the spec's
`%if 0%{?suse_version}` branch selects the SUSE binary package names
(`pam-devel`, `libcurl-devel`, `libjson-c-devel`, `libopenssl-devel`,
`libcmocka-devel` at build time; `pam`, `libcurl4`, `libjson-c5`, `openssl` at
runtime):

```bash
# openSUSE Leap / SLES
sudo zypper install -y gcc make rpm-build pam-devel libcurl-devel libjson-c-devel libopenssl-devel libcmocka-devel python3
make rpm
sudo zypper install rpmbuild/RPMS/x86_64/pam_oidc_device-*.rpm
```

## Building DEB Packages (Debian / Ubuntu)

`make deb` hand-crafts a binary `.deb` with `dpkg-deb` — no debhelper /
`dpkg-buildpackage` toolchain needed. `dpkg-shlibdeps` derives
distribution-correct runtime `Depends` from the built module, the module is
installed to `/lib/<multiarch>/security` (the PAM module directory Debian /
Ubuntu libpam searches), and `/etc/pam_oidc_device.conf` ships as a `0600`
conffile:

```bash
# Debian 13 / Ubuntu 26.04 LTS
sudo apt-get install -y build-essential dpkg-dev python3 \
  libpam0g-dev libcurl4-openssl-dev libjson-c-dev libcmocka-dev libssl-dev
make deb
sudo dpkg -i build/pam-oidc-device_0.3.0_$(dpkg --print-architecture).deb
```

The output `.deb` is generated under `build/` (e.g.,
`build/pam-oidc-device_0.3.0_amd64.deb`). The package is named
`pam-oidc-device` (dash form) because Debian package names may not contain
underscores; the installed files keep the module name
(`pam_oidc_device.so`, `/etc/pam_oidc_device.conf`).

> [!NOTE]
> **CI coverage:** EL8/EL9/EL10 (Rocky Linux) + SUSE (openSUSE Leap 16.0) RPM builds
> and Debian 13 + Ubuntu 26.04 LTS DEB builds all run in the `distro-build` jobs of
> `.github/workflows/distro-build.yml` (zero-warning build, unit tests, native
> package build, install, on-disk layout check including the embedded SBOM,
> and a per-distro environment SBOM upload) on every push/PR to `main`.

## Software Bill of Materials (SBOM)

The project maintains an [SPDX 2.3](https://spdx.dev/specifications/spdx-version-2.3/)
SBOM checked in at [`SBOM.spdx.json`](../SBOM.spdx.json). It lists the module
itself, the vendored qrcodegen component (with its provenance pins), the four
runtime dependencies (Linux-PAM, libcurl, json-c, OpenSSL), and the build-only
CMocka test dependency.

Two forms, generated by the same script (`scripts/generate-sbom.py`):

- **`make sbom-static`** — the checked-in **evergreen** inventory
  (`SBOM.spdx.json`): identity from `include/metadata.h`, pins from
  `third_party/qrcodegen/vendor-provenance.txt`, and the runtime dependency
  list from the packaging spec's `Requires:` lines. It deliberately carries
  **no host-version claims** for the runtime libraries — their versions are
  supplied by the host distribution and differ per distro. The generator
  **fails** if the spec's `Requires:` set and the SBOM dependency table drift
  apart, so the checked-in SBOM cannot go stale against packaging.
- **`make sbom`** — an **environment-specific** SBOM generated from the
  *built* module: every linked library is resolved with `ldd` and mapped to
  its distro package and version (`dpkg`/`rpm`), giving concrete versions for
  the host (or container) it runs on. Output lands in `build/`
  (git-ignored). Requires a Linux host with the module built — on other
  hosts, use a CI-mirror container (see [CONTRIBUTING.md](../CONTRIBUTING.md)).

Both package formats **embed** the environment-specific SBOM at build time:
the RPM spec's `%install` and `packaging/build-deb.sh` run the same
generator against the built module (the packaging-spec drift check runs
there too, so a `Requires:` set that disagrees with the SBOM dependency
table fails the package build) and ship it as `SBOM.spdx.json` under
the package documentation directory. The RPM uses the spec's
`%{_docdir}/%{name}` (so `/usr/share/doc/pam_oidc_device/` on EL, or
`/usr/share/doc/packages/pam_oidc_device/` on SUSE); the DEB uses
`/usr/share/doc/pam-oidc-device/`. Every built package is therefore
self-describing about the runtime library versions it resolved on the
building distribution. The `distro-build` CI job additionally runs
`make sbom` per distro and uploads each SBOM as a workflow artifact
(`sbom-<slug>`, 30-day retention).

The release procedure includes regenerating `SBOM.spdx.json` on every version
bump (the generator reads `include/metadata.h`), so the checked-in SBOM always
carries the released version — see the
[SDLC release process](developer/sdlc.md#5-release-process), step 5.

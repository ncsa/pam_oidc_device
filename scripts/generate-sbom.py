#!/usr/bin/env python3
"""generate-sbom.py — generate an SPDX 2.3 JSON Software Bill of Materials
for pam_oidc_device.

Two modes:

  --static        Emit the evergreen, checked-in SBOM (SBOM.spdx.json): the
                  module itself, the vendored qrcodegen component (pins read
                  from third_party/qrcodegen/vendor-provenance.txt), the
                  runtime dependencies (from packaging/pam_oidc_device.spec
                  Requires:), and the build/test-only CMocka dependency —
                  WITHOUT host-specific versions, because the runtime
                  libraries are supplied by the host distribution and their
                  versions vary per distro. The dependency list is validated
                  against the spec so the SBOM cannot drift from packaging.

  default         Emit an environment-specific SBOM by scanning the BUILT
                  module (path argument) with ldd and resolving each linked
                  library to its distro package and version (dpkg or rpm);
                  generation fails closed if ldd cannot resolve any linked
                  library. The packaging-spec drift check runs in this mode
                  too (the RPM %install and build-deb.sh embed steps run it
                  and rely on it failing the package build on drift).
                  Output defaults to build/pam_oidc_device-<version>.spdx.json
                  (build/ is git-ignored). Requires a Linux host with the
                  module built — use a CI-mirror container on other hosts.

All identity data comes from the project's single sources of truth:
include/metadata.h (name/version/maintainer), vendor-provenance.txt (pins),
and the packaging spec (runtime dependencies).

Exit codes: 0 success, 1 drift/validation failure, 2 environment/input error.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
METADATA_H = os.path.join(REPO_ROOT, "include", "metadata.h")
SPEC = os.path.join(REPO_ROOT, "packaging", "pam_oidc_device.spec")
PROVENANCE = os.path.join(REPO_ROOT, "third_party", "qrcodegen",
                          "vendor-provenance.txt")

SPDX_DOC_LICENSE = "CC0-1.0"  # license of the SPDX document itself (mandatory)
MODULE_LICENSE = "MIT"
MODULE_COPYRIGHT = ("Copyright (c) 2026 The Board of Trustees of the "
                    "University of Illinois.")
MODULE_REPO = "https://github.com/ncsa/pam_oidc_device"
QR_REPO = "https://github.com/nayuki/QR-Code-generator"

# Runtime (link-time) dependencies, keyed by the project-level component name.
# The values are the per-distro spec `Requires:` package spellings (EL / SUSE
# branch). The generator FAILS if the spec's Requires set no longer matches
# this table — update the table (and the SBOM) when packaging changes.
RUNTIME_DEPS = {
    "Linux-PAM": ["pam"],
    "libcurl": ["libcurl", "libcurl4"],
    "json-c": ["json-c", "libjson-c5"],
    "OpenSSL": ["openssl", "openssl-libs"],
}
BUILD_ONLY_DEPS = ["cmocka"]  # unit-test framework; never shipped with the .so

DEP_COMMENT = ("Runtime (dynamic-link) dependency. The version is supplied by "
               "the host distribution — see the per-distro `Requires:` in "
               "packaging/pam_oidc_device.spec and the supported-distro EOL "
               "table in docs/packaging.md. Licensing: THIRD_PARTY_NOTICES.md.")
BUILD_DEP_COMMENT = ("Build/test dependency only (CMocka unit suite); not "
                     "part of the shipped module.")


def die(msg, code=2):
    print(f"FATAL: {msg}", file=sys.stderr)
    sys.exit(code)


def parse_metadata():
    """Parse include/metadata.h — the single source of truth for identity."""
    meta = {}
    with open(METADATA_H, encoding="utf-8") as fh:
        for line in fh:
            m = re.match(r'^\s*#define\s+([A-Z_]+)\s+"([^"]*)"', line)
            if m:
                meta[m.group(1)] = m.group(2)
    for key in ("MODULE_NAME", "MODULE_VERSION", "MODULE_DESCRIPTION",
                "MODULE_MAINTAINER"):
        if key not in meta:
            die(f"{METADATA_H} does not define {key}")
    return meta


def parse_provenance():
    """Parse third_party/qrcodegen/vendor-provenance.txt pins."""
    pins = {}
    with open(PROVENANCE, encoding="utf-8") as fh:
        for line in fh:
            if "=" in line and not line.startswith("#"):
                k, _, v = line.partition("=")
                pins[k.strip()] = v.strip()
    for key in ("qrcodegen_c_pin", "qrcodegen_h_pin", "pinned_at"):
        if key not in pins:
            die(f"{PROVENANCE} does not define {key}")
    return pins


def spec_requires():
    """Return (runtime_tokens, build_tokens) from the packaging spec."""
    runtime, build = [], []
    with open(SPEC, encoding="utf-8") as fh:
        for line in fh:
            m = re.match(r"^\s*Requires:\s*(.+)$", line)
            if m:
                runtime += [t.strip() for t in m.group(1).split(",") if t.strip()]
            m = re.match(r"^\s*BuildRequires:\s*(.+)$", line)
            if m:
                build += [t.strip() for t in m.group(1).split(",") if t.strip()]
    return set(runtime), set(build)


def check_dep_drift(runtime_tokens, build_tokens):
    """Fail (exit 1) unless the SBOM dependency table matches the spec."""
    problems = []
    for component, spellings in RUNTIME_DEPS.items():
        if not runtime_tokens.intersection(spellings):
            problems.append(f"spec Requires no longer declares {component} "
                            f"(expected one of {spellings})")
    known = {s for spellings in RUNTIME_DEPS.values() for s in spellings}
    for token in sorted(runtime_tokens - known):
        problems.append(f"spec declares runtime dependency '{token}' that the "
                        "SBOM dependency table does not know — update "
                        "RUNTIME_DEPS in scripts/generate-sbom.py")
    for dep in BUILD_ONLY_DEPS:
        if not any(dep in t for t in build_tokens):
            problems.append(f"spec BuildRequires no longer declares {dep}")
    if problems:
        for p in problems:
            print(f"DRIFT: {p}", file=sys.stderr)
        die("SBOM dependency table has drifted from "
            "packaging/pam_oidc_device.spec — reconcile the two (the SBOM "
            "must list exactly the spec's runtime dependencies)", 1)


def spdx_id(name):
    """Sanitize to an SPDX element identifier fragment."""
    return "SPDXRef-Package-" + re.sub(r"[^A-Za-z0-9.-]+", "-", name)


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def module_package(meta):
    return {
        "name": meta["MODULE_NAME"],
        "SPDXID": spdx_id(meta["MODULE_NAME"]),
        "versionInfo": meta["MODULE_VERSION"],
        "supplier": "Organization: NCSA CyberInfrastructure",
        "downloadLocation": MODULE_REPO,
        "filesAnalyzed": False,
        "licenseConcluded": MODULE_LICENSE,
        "licenseDeclared": MODULE_LICENSE,
        "copyrightText": MODULE_COPYRIGHT,
        "summary": meta["MODULE_DESCRIPTION"],
        "externalRefs": [{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator":
                f"pkg:github/ncsa/pam_oidc_device@{meta['MODULE_VERSION']}",
        }],
    }


def qrcodegen_package(pins):
    version = (f"vendored: qrcodegen.c@{pins['qrcodegen_c_pin'][:12]}, "
               f"qrcodegen.h@{pins['qrcodegen_h_pin'][:12]} "
               f"(pin set refreshed {pins['pinned_at']})")
    return {
        "name": "qrcodegen (Project Nayuki QR Code generator library, C)",
        "SPDXID": spdx_id("qrcodegen"),
        "versionInfo": version,
        "originator": "Person: Project Nayuki",
        "supplier": "Organization: NCSA CyberInfrastructure (vendored copy)",
        "downloadLocation": QR_REPO,
        "filesAnalyzed": False,
        "licenseConcluded": "MIT",
        "licenseDeclared": "MIT",
        "copyrightText": "Copyright (c) Project Nayuki. (MIT License)",
        "summary": "ISO/IEC 18004 QR encoding, vendored in third_party/qrcodegen",
        "comment": ("Vendored under a provenance pin "
                    "(third_party/qrcodegen/vendor-provenance.txt) with a "
                    "monthly upstream-drift audit "
                    "(.github/workflows/vendor-audit.yml); re-vendoring is a "
                    "documented deliberate procedure "
                    "(third_party/qrcodegen/AUTHORS)."),
        "externalRefs": [{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": "pkg:github/nayuki/QR-Code-generator",
        }],
    }


def name_only_package(name, comment):
    return {
        "name": name,
        "SPDXID": spdx_id(name),
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "comment": comment,
    }


def build_document(meta, packages, describes, depends_on, contains, namespace):
    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": SPDX_DOC_LICENSE,
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{meta['MODULE_NAME']}-{meta['MODULE_VERSION']}",
        "documentNamespace": namespace,
        "creationInfo": {
            "created": now_iso(),
            "creators": [
                "Organization: NCSA CyberInfrastructure",
                f"Tool: scripts/generate-sbom.py ({meta['MODULE_VERSION']})",
                f"Person: {meta['MODULE_MAINTAINER']}",
            ],
            "comment": ("pam_oidc_device SBOM. Static mode: evergreen "
                        "inventory; runtime library versions are supplied by "
                        "the host distribution. Environment mode: generated "
                        "from ldd of the built module on the generating host."),
        },
        "packages": packages,
        "relationships": [],
    }
    rid = describes["SPDXID"]
    doc["relationships"].append({
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": rid,
    })
    for dep in depends_on:
        doc["relationships"].append({
            "spdxElementId": rid,
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": dep["SPDXID"],
        })
    for dep in contains:
        doc["relationships"].append({
            "spdxElementId": rid,
            "relationshipType": "CONTAINS",
            "relatedSpdxElement": dep["SPDXID"],
        })
    return doc


def content_uuid(doc):
    """uuid5 over the document content, per SPDX 2.3 §6.5.2: 'a version 5 UUID
    generated from a sha1 checksum known to be unique for this specific SPDX
    Document version' (uuid5 is SHA-1 based). The per-run creation timestamp is
    excluded, so a no-op regeneration of identical content keeps the same
    namespace (the document was re-stamped, not updated); any content change
    mints a new namespace, as §6.5.1 requires ('If the SPDX Document is
    updated, thereby creating a new version, a new URI for the updated
    document shall be used')."""
    material = dict(doc)
    material["creationInfo"] = {k: v for k, v in doc["creationInfo"].items()
                                if k != "created"}
    return uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(material, sort_keys=True))


def run(cmd):
    # stdout/stderr=PIPE + universal_newlines instead of the capture_output /
    # text aliases: those kwargs are Python 3.7+, and the packaging spec's
    # %install embeds this SBOM by running `make sbom` under EL8's `python3`
    # package (3.6). Same behavior on every Python 3 version.
    try:
        out = subprocess.run(cmd, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE,
                             universal_newlines=True, check=False)
        return out.returncode, out.stdout.strip()
    except OSError:
        return 1, ""


def ldd_libraries(module_path):
    """Parse `ldd` output: (soname, resolved path) pairs."""
    rc, out = run(["ldd", module_path])
    if rc != 0:
        die(f"ldd failed for {module_path} (is this a Linux host with the "
            f"module built?): {out}")
    libs = []
    missing = []
    for line in out.splitlines():
        unresolved = re.match(r"^\s*(\S+) => not found\s*$", line)
        if unresolved:
            missing.append(unresolved.group(1))
            continue
        m = re.match(r"^\s*(\S+) => (\S+)", line)
        if m and m.group(2).startswith("/"):
            libs.append((m.group(1), m.group(2)))
    if missing:
        # ldd exits 0 even while reporting "=> not found" for individual
        # dependencies — without this check the unresolved library would be
        # silently dropped and a partial SBOM emitted as if every linked
        # library were accounted for (docs/packaging.md promises exactly
        # that). Fail closed: an SBOM that omits a linked library is worse
        # than a failed generation.
        die(f"ldd could not resolve {', '.join(missing)} for {module_path} — "
            f"refusing to emit a partial SBOM that omits a linked library "
            f"(install the package that provides it, then re-run)")
    if not libs:
        die("ldd reported no resolved libraries for " + module_path)
    return libs


def distro_package(path):
    """Best-effort (package, version) for a library path via dpkg or rpm."""
    # ldd may report alias paths (/lib/... on merged-/usr systems) that are
    # not in dpkg's database — resolve to the canonical real path first.
    path = os.path.realpath(path)
    rc, out = run(["dpkg", "-S", path])
    if rc == 0 and out:
        pkg = out.split(":")[0].strip()
        rc2, ver = run(["dpkg-query", "-W", "-f=${Version}", pkg])
        if rc2 == 0 and ver:
            return pkg, ver
        return pkg, "NOASSERTION"
    rc, out = run(["rpm", "-qf", path, "--queryformat", "%{NAME}"])
    if rc == 0 and out and "not owned" not in out:
        rc2, ver = run(["rpm", "-q", out, "--queryformat",
                        "%{VERSION}-%{RELEASE}"])
        if rc2 == 0 and ver:
            return out, ver
        return out, "NOASSERTION"
    return "NOASSERTION", "NOASSERTION"


def generate_static(meta, pins, output):
    runtime_tokens, build_tokens = spec_requires()
    check_dep_drift(runtime_tokens, build_tokens)

    module = module_package(meta)
    qr = qrcodegen_package(pins)
    deps = [name_only_package(c, DEP_COMMENT) for c in RUNTIME_DEPS]
    build_deps = [name_only_package(c, BUILD_DEP_COMMENT)
                  for c in BUILD_ONLY_DEPS]
    packages = [module, qr] + deps + build_deps
    # SPDX 2.3 §6.5: the documentNamespace must be unique for this specific
    # document version. A vendor-pin refresh regenerates the inventory with
    # different content under the SAME module version, and those two
    # documents must not share a namespace and element IDs — so the base
    # namespace carries a uuid5 derived from the document content (see
    # content_uuid; the creation timestamp is excluded). A no-op
    # regeneration therefore stays byte-stable except for created, while any
    # content change mints a new namespace. (The environment mode appends a
    # random uuid4 for the same reason — every env SBOM is a distinct
    # document.)
    namespace = (f"https://spdx.org/spdxdocs/"
                 f"{meta['MODULE_NAME']}-"
                 f"{meta['MODULE_VERSION']}-sbom")
    doc = build_document(meta, packages, module, deps + build_deps, [qr],
                         namespace=namespace)
    doc["documentNamespace"] = f"{namespace}-{content_uuid(doc)}"
    write(doc, output)
    print(f"static SBOM: {output} ({len(packages)} packages: module, "
          f"vendored qrcodegen, {len(deps)} runtime deps, "
          f"{len(build_deps)} build-only)")


def generate_env(meta, pins, module_path, output):
    # The packaging embed steps (the RPM spec's %install and
    # packaging/build-deb.sh) run this mode, and their comments promise the
    # same drift enforcement the static mode performs: if the spec's
    # Requires: set and the SBOM tooling's dependency table disagree, the
    # package build fails HERE — at the point where the spec is the source
    # of truth — rather than surviving to the next sbom-static
    # regeneration. (The spec ships in the source tarball, so SPEC is
    # present in both packaging environments.)
    check_dep_drift(*spec_requires())
    qr = qrcodegen_package(pins)
    module = module_package(meta)
    lib_pkgs, by_name = [], {}
    for soname, path in ldd_libraries(module_path):
        pkg, ver = distro_package(path)
        name = pkg if pkg != "NOASSERTION" else soname
        if name in by_name:
            # Two sonames can resolve to the same distro package (e.g.
            # libc.so.6 and the ld-linux dynamic linker both map to libc6):
            # one package entry, both sonames recorded in its comment.
            by_name[name]["comment"] += f", {soname}"
            continue
        entry = {
            "name": name,
            "SPDXID": spdx_id(name),
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "comment": (f"Resolved from {soname} ({path}) on the generating "
                        "host; version is specific to that host's "
                        "distribution."),
        }
        if ver != "NOASSERTION":
            entry["versionInfo"] = ver
        lib_pkgs.append(entry)
        by_name[name] = entry
    packages = [module, qr] + lib_pkgs
    doc = build_document(meta, packages, module, lib_pkgs, [qr],
                         namespace=(f"https://spdx.org/spdxdocs/"
                                    f"{meta['MODULE_NAME']}-"
                                    f"{meta['MODULE_VERSION']}-"
                                    f"env-{uuid.uuid4()}"))
    write(doc, output)
    print(f"environment SBOM: {output} ({len(lib_pkgs)} linked libraries "
          f"resolved from {module_path})")


def write(doc, output):
    os.makedirs(os.path.dirname(os.path.abspath(output)), exist_ok=True)
    with open(output, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--static", action="store_true",
                    help="emit the evergreen checked-in SBOM (no host "
                         "versions; deps validated against the packaging spec)")
    ap.add_argument("--output", "-o",
                    help="output path (default: SBOM.spdx.json in static "
                         "mode, build/<name>-<version>.spdx.json otherwise)")
    ap.add_argument("module", nargs="?",
                    help="built module path (environment mode only)")
    args = ap.parse_args()

    meta = parse_metadata()
    pins = parse_provenance()
    if args.static:
        output = args.output or os.path.join(REPO_ROOT, "SBOM.spdx.json")
        generate_static(meta, pins, output)
        return 0
    if not args.module:
        die("environment mode requires the built module path (or use "
            "--static); e.g. make sbom")
    if not os.path.exists(args.module):
        die(f"module not found: {args.module} (run `make` first)")
    output = args.output or os.path.join(
        REPO_ROOT, "build",
        f"{meta['MODULE_NAME']}-{meta['MODULE_VERSION']}.spdx.json")
    generate_env(meta, pins, args.module, output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
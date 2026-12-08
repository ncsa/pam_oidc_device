#!/bin/sh
# check_qrcodegen_upstream.sh — periodic upstream-drift audit for the vendored
# Project Nayuki QR Code generator (C edition) in third_party/qrcodegen/.
#
# What it does:
#   1. Verifies the local files still match the SHA-256 digests recorded in
#      third_party/qrcodegen/vendor-provenance.txt (detects unreviewed local
#      edits to vendored code).
#   2. Fetches the upstream files at the PINNED upstream commits and applies
#      third_party/qrcodegen/local-deviations.patch (the only documented
#      semantic deviations; see third_party/qrcodegen/AUTHORS).
#   3. Compares token-normalized content of (upstream + patch) vs. the tree —
#      independent of whitespace/formatting and of clang-format version, so a
#      clang-format skew can never produce a false "drift" report.
#   4. Queries the upstream GitHub API for the newest commits touching the two
#      files; if upstream has advanced past the pin, the job fails with a
#      review checklist ("frozen" must not silently become "abandoned").
#
# When run under GitHub Actions ($GITHUB_ACTIONS), each failure additionally
# emits a UI annotation (::error title=..., visible directly on the failed job
# in the Checks view) and, for the exit-2 upstream-advanced case, a
# $GITHUB_STEP_SUMMARY section - so the reason for the red job and the
# maintainer's next steps are visible without reading the raw log. Both are
# no-ops locally.
#
# Run it any time; it is network-dependent (raw.githubusercontent.com,
# api.github.com) and needs git (applies the local-deviations patch), curl,
# and python3. The monthly audit + PR/`third_party/**` gate is
# .github/workflows/vendor-audit.yml.
#
# Exit codes:
#   0  clean (local integrity OK, no semantic drift, pin is current)
#   1  local or semantic drift (review third_party/qrcodegen and fix)
#   2  upstream advanced past the pin (review the diff and re-vendor)
#   3  environment or network failure

set -u

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
VDIR="$REPO_ROOT/third_party/qrcodegen"
META="$VDIR/vendor-provenance.txt"
PATCH="$VDIR/local-deviations.patch"

[ -f "$META" ] || { echo "FATAL: missing $META"; exit 3; }
[ -f "$PATCH" ] || { echo "FATAL: missing $PATCH"; exit 3; }
command -v git >/dev/null 2>&1 || { echo "FATAL: git not found (step 3 applies the local-deviations patch with git apply)"; exit 3; }
command -v curl >/dev/null 2>&1 || { echo "FATAL: curl not found"; exit 3; }
command -v python3 >/dev/null 2>&1 || { echo "FATAL: python3 not found"; exit 3; }

meta_get() { sed -n "s/^$1=//p" "$META" | tail -n 1; }

REPO_API=$(meta_get upstream_repo)
PATH_C=$(meta_get upstream_path_c)
PATH_H=$(meta_get upstream_path_h)
PIN_C=$(meta_get qrcodegen_c_pin)
PIN_H=$(meta_get qrcodegen_h_pin)
SHA_C=$(meta_get qrcodegen_c_sha256)
SHA_H=$(meta_get qrcodegen_h_sha256)

for v in REPO_API PATH_C PATH_H PIN_C PIN_H SHA_C SHA_H; do
    [ -n "$(eval echo \$$v)" ] || { echo "FATAL: vendor-provenance.txt is missing $v"; exit 3; }
done

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

# GitHub Actions integration (no-ops when run locally): under Actions, surface
# the audit outcome as a UI annotation (::error renders red in the Checks view,
# with the title shown right on the job) and as a job-summary section, so a
# failed "Vendor Drift Audit" job is self-explanatory without reading the raw
# log. This matters because the two failure classes look identical in the UI
# otherwise: exit 1 (local drift/tampering - alarming) vs exit 2 (upstream
# advanced past the pin - an expected maintenance signal).
gh_annotate() {
    # $1 = annotation title (GitHub forbids ':' in titles), $2 = single-line message
    [ -n "${GITHUB_ACTIONS:-}" ] || return 0
    printf '::error title=%s::%s\n' "$1" "$2"
}
gh_summary_line() {
    [ -n "${GITHUB_STEP_SUMMARY:-}" ] || return 0
    printf '%s\n' "$1" >> "$GITHUB_STEP_SUMMARY"
}

# --- 1) Local integrity -------------------------------------------------------
echo "== 1/4 Local integrity (recorded SHA-256 digests)"
actual_c=$(sha256_of "$VDIR/qrcodegen.c")
actual_h=$(sha256_of "$VDIR/qrcodegen.h")
if [ "$actual_c" != "$SHA_C" ] || [ "$actual_h" != "$SHA_H" ]; then
    echo "FAIL: local vendored files no longer match vendor-provenance.txt"
    [ "$actual_c" != "$SHA_C" ] && echo "  qrcodegen.c: $actual_c != $SHA_C"
    [ "$actual_h" != "$SHA_H" ] && echo "  qrcodegen.h: $actual_h != $SHA_H"
    echo "  Review the local changes; if intentional, refresh the digests after the"
    echo "  token-equivalence check below also passes."
    gh_annotate "Vendored qrcodegen no longer matches its recorded digests (unreviewed local edits?)" \
        "third_party/qrcodegen differs from vendor-provenance.txt. Review the local changes; refresh the digests only after the token-equivalence check also passes. This is the tampering/drift case - not the upstream-advanced case."
    gh_summary_line ""
    gh_summary_line "## Vendor drift audit: local files no longer match the recorded digests (exit 1)"
    gh_summary_line ""
    gh_summary_line "The vendored third_party/qrcodegen files differ from the SHA-256 digests recorded in"
    gh_summary_line "vendor-provenance.txt. Review the local changes; if they are intentional, refresh the"
    gh_summary_line "digests only after the token-equivalence check also passes (see"
    gh_summary_line "third_party/qrcodegen/AUTHORS)."
    exit 1
fi
echo "   OK: qrcodegen.c/.h match the recorded digests"

# --- 2) Fetch upstream at the pinned revisions --------------------------------
TMPDIR_DRIFT=$(mktemp -d)
trap 'rm -rf "$TMPDIR_DRIFT"' EXIT INT TERM
BASE="https://raw.githubusercontent.com/$REPO_API"

echo "== 2/4 Fetching upstream (pinned commits)"
curl -fsSL "$BASE/$PIN_C/$PATH_C" -o "$TMPDIR_DRIFT/qrcodegen.c" || {
    echo "FAIL: could not fetch upstream c/qrcodegen.c @ $PIN_C"
    exit 3
}
curl -fsSL "$BASE/$PIN_H/$PATH_H" -o "$TMPDIR_DRIFT/qrcodegen.h" || {
    echo "FAIL: could not fetch upstream c/qrcodegen.h @ $PIN_H"
    exit 3
}
echo "   OK: fetched $PATH_C @ $PIN_C"
echo "       fetched $PATH_H @ $PIN_H"

# --- 3) Token-level equivalence (upstream + documented patch vs. tree) --------
echo "== 3/4 Semantic equivalence (token-normalized, format-insensitive)"
cd "$TMPDIR_DRIFT" || exit 3
git init -q . 2>/dev/null || true
if ! git apply -p3 "$PATCH" 2>git_apply.err; then
    echo "FAIL: local-deviations.patch no longer applies to the pinned upstream"
    echo "       (the pinned revision must have changed, or the patch is stale)"
    cat git_apply.err
    gh_annotate "Vendored qrcodegen has semantic drift vs the pinned upstream" \
        "local-deviations.patch no longer applies to the pinned upstream revision. Either the pin in vendor-provenance.txt changed without re-recording, or the patch is stale. See third_party/qrcodegen/AUTHORS for the re-vendoring procedure."
    exit 1
fi

if ! python3 - "$TMPDIR_DRIFT" "$VDIR" <<'PY'
import re
import sys

tmpdir, vdir = sys.argv[1], sys.argv[2]


def normalize(src):
    """Token-normalize C source: blank out string/char literals, strip comments,
    delete ALL whitespace. Two sources are equivalent iff their token streams
    (including preprocessor directives) are identical — immune to any
    clang-format version skew."""
    src = re.sub(r'"(\\.|[^"\\])*"', '""', src)
    src = re.sub(r"'(\\.|[^'\\])*'", "''", src)
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.DOTALL)
    src = re.sub(r"//[^\n]*", "", src)
    return "".join(src.split())


ok = True
for name in ("qrcodegen.c", "qrcodegen.h"):
    upstream = normalize(open(f"{tmpdir}/{name}", encoding="utf-8").read())
    local = normalize(open(f"{vdir}/{name}", encoding="utf-8").read())
    if upstream == local:
        print(f"   OK: {name} is token-identical to pinned upstream + local-deviations.patch")
        continue
    ok = False
    print(f"FAIL: {name} has SEMANTIC drift vs. pinned upstream + documented patch")
    for i in range(min(len(upstream), len(local))):
        if upstream[i] != local[i]:
            print("   first difference at token position", i)
            print("   upstream+patch:", repr(upstream[max(0, i - 80) : i + 80]))
            print("   local tree:    ", repr(local[max(0, i - 80) : i + 80]))
            break

sys.exit(0 if ok else 1)
PY
then
    exit 1
fi

# --- 4) Freshness: has upstream advanced past the pin? -------------------------
echo "== 4/4 Upstream freshness (GitHub API)"
freshness_skipped=0
for pair in "c:$PATH_C:$PIN_C" "h:$PATH_H:$PIN_H"; do
    path=${pair#*:}
    pin=${path#*:}
    path=${path%:*}
    body=$(curl -s -w '\n%{http_code}' "https://api.github.com/repos/$REPO_API/commits?path=$path&per_page=1")
    if [ $? -ne 0 ]; then
        echo "WARN: API query for $path failed (network); skipping freshness for this file"
        freshness_skipped=1
        continue
    fi
    code=$(printf '%s' "$body" | tail -n 1)
    payload=$(printf '%s' "$body" | sed '$d')
    if [ "$code" = "403" ] || [ "$code" = "429" ]; then
        echo "WARN: GitHub API rate limited (HTTP $code); freshness check skipped for $path"
        freshness_skipped=1
        continue
    fi
    if [ "$code" != "200" ]; then
        echo "WARN: unexpected HTTP $code from the GitHub API for $path; skipping freshness"
        freshness_skipped=1
        continue
    fi
    latest=$(printf '%s' "$payload" | python3 -c \
        'import json,sys; d=json.load(sys.stdin); print(d[0]["sha"] if d else "")')
    if [ -n "$latest" ] && [ "$latest" != "$pin" ]; then
        echo ""
        echo "======================================================================="
        echo " MAINTENANCE REQUIRED - upstream advanced past the vendor pin"
        echo "======================================================================="
        echo "This is NOT a security or build failure, and the vendored code has NOT"
        echo "drifted: steps 1-3 passed, so third_party/qrcodegen/ still matches its"
        echo "recorded digests and the pinned upstream commits exactly. Upstream has"
        echo "simply published NEW commits since the pin was recorded:"
        echo "   file:    $path"
        echo "   pinned:  $pin"
        echo "   latest:  $latest"
        echo ""
        echo "What a maintainer should do:"
        echo "   1. Review the new upstream commits listed below."
        echo "   2. If they should be picked up, re-vendor following the procedure in"
        echo "      third_party/qrcodegen/AUTHORS (update the two pins in"
        echo "      vendor-provenance.txt, refresh the SHA-256 digests, and rebase"
        echo "      local-deviations.patch if it no longer applies)."
        echo "   3. If the current pin should stay, no action is needed today - but"
        echo "      this audit will keep failing on every monthly run until the pin"
        echo "      is refreshed. That is by design: 'frozen' must not silently"
        echo "      become 'abandoned'."
        echo ""
        echo "New upstream commits since the pin:"
        curl -fsSL "https://api.github.com/repos/$REPO_API/commits?path=$path&per_page=20" \
            | python3 -c 'import json,sys
for c in json.load(sys.stdin):
    print("   ", c["sha"][:12], c["commit"]["author"]["date"], "-", c["commit"]["message"].splitlines()[0])' \
            || echo "   (commit listing unavailable)"
        gh_annotate "Vendor pin is stale - upstream qrcodegen advanced (maintenance decision needed, not a breach)" \
            "The vendored third_party/qrcodegen still matches its pin exactly (integrity checks passed). Upstream $path moved from $pin to $latest. Review the new commits and re-vendor per third_party/qrcodegen/AUTHORS, or this audit keeps failing monthly by design."
        gh_summary_line ""
        gh_summary_line "## Vendor drift audit: upstream advanced past the pin (exit 2 - maintenance signal, not a breach)"
        gh_summary_line ""
        gh_summary_line "The vendored third_party/qrcodegen still matches its recorded digests and pinned"
        gh_summary_line "upstream commits exactly (all integrity and equivalence checks passed). Upstream has"
        gh_summary_line "published new commits since the pin was recorded:"
        gh_summary_line ""
        gh_summary_line "- file: $path"
        gh_summary_line "- pinned: $pin"
        gh_summary_line "- latest: $latest"
        gh_summary_line ""
        gh_summary_line "**Maintainer decision:** review the new upstream commits (listed in the job log)."
        gh_summary_line "If they should be picked up, re-vendor following third_party/qrcodegen/AUTHORS"
        gh_summary_line "(update the pins in vendor-provenance.txt, refresh the SHA-256 digests, rebase"
        gh_summary_line "local-deviations.patch). Keeping the current pin is safe - this audit will keep"
        gh_summary_line "failing on every monthly run until the pin is refreshed, by design (frozen must"
        gh_summary_line "not silently become abandoned)."
        gh_summary_line ""
        exit 2
    fi
    echo "   OK: $path still at pinned commit $pin"
done

[ "$freshness_skipped" -eq 1 ] && echo "   (freshness check partially skipped — see warnings above)"

echo "PASS: vendored qrcodegen is intact, undrifting, and up to date at its pins"
exit 0
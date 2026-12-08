# Project LLM Memory Log

> **Purpose.** This file is an accumulating, *machine-oriented* memory of AI-assisted work on
> `pam_oidc_device`. It lets LLM / GenAI tools (Copilot, Cline, Cursor, …) recover prior context,
> decisions, and gotchas without re-deriving them. It is **not** a user-facing release log — that
> is `CHANGELOG.md`.
>
> **How to use it.**
> 1. **Read it first.** Before starting any significant task, read this file (and
>    `AGENTS.md` / `.agents/context.md`) to recover prior context, decisions, and known gotchas.
> 2. **Update it strategically.** After completing a *significant* piece of AI-assisted work — a
>    feature, a refactor, a non-trivial bug fix, or a notable environment/CI decision — append a new
>    entry to the **Interaction Log** (newest first) and fold any durable, reusable takeaway into
>    **Standing Invariants**.
> 3. **Do NOT** log trivial / format-only edits, and do NOT duplicate what `CHANGELOG.md` already
>    records for end users. This log is for *machine memory*: decisions, rationale, gotchas,
>    verification status, and follow-ups.
>
> **Entry format.** One `###` entry per significant session: `### YYYY-MM-DD — <short title>`,
> followed by bullets: **Task**, **Decisions & Rationale**, **Gotchas & Lessons**, **Verification**
> (state explicitly what was verified locally vs. what still requires the Linux gates/CI), and
> **Follow-ups / Open Items**. Keep entries dense and factual.

---

## Standing Invariants (curated, always-true)

- **Release version sources & the agent-docs layout.** The canonical module version lives in
  `include/metadata.h` (`PAM_OIDC_VERSION`, which also feeds the User-Agent string). A release bump
  must keep it consistent with `Makefile` (`VERSION ?=`), `packaging/pam_oidc_device.spec`
  (`%global mod_version`), `packaging/gen-changelog.py` (`default_ver`), and `.agents/context.md`.
  The root `AGENTS.md` is a thin *real* file (build/test commands + hard boundaries); `CLAUDE.md`,
  `.github/copilot-instructions.md`, and the `.*rules` files are all *symlinks* to it — edit only
  the root `AGENTS.md`, never a shim. Deep content lives in `.agents/context.md`.
  `CHANGELOG.md` historical entries keep their original version strings (do not
  rewrite past releases).
- **Linux PAM only.** This is a Linux PAM module; `libpam` has no Homebrew/MacPorts/Windows package
  and `include/pam_oidc_device.h` pulls in `<security/pam_*.h>`. A failing *native* macOS build is an
  **environment limitation, not a code defect** — do NOT change code to make the macOS build pass.
  Authoritative gates run on Linux (CI or a `ubuntu:24.04` container mirroring CI; see
  `AGENTS.md` §3 — Non-Linux Hosts).
- **CI-enforced gate set, in order (see `AGENTS.md` §3, aligned with `lint.yml` + `build.yml`):**
  `make lint` (clang-format → clang-tidy `src/*.c` → cppcheck → flawfinder →
  `scripts/check-memory-scrubbing.sh`, all CI-mirrored; the scrub step is the `memory-scrub`
  job) →
  build + CMocka suite under **both** compilers (`make CC=gcc && make test CC=gcc`,
  `make CC=clang && make test CC=clang` — the `compile-matrix` job) →
  `make test-sanitize CC=clang` (the `sanitize-test` job). `make sanitize` (compile-only) is
  **NOT** a CI gate — no CI job runs it; never report it as a passed gate. CI additionally
  enforces the native-distro `distro-build` jobs (`distro-build.yml`: `make rpm` on
  EL8/EL9/EL10 + openSUSE Leap 16.0; `make deb` on Debian 13 + Ubuntu 26.04 LTS) on
  every push/PR to `main`.
  `build.yml` also enforces the `e2e-sandbox` job: `tests/e2e/run_e2e.sh` drives the
  **installed** module through a real PAM stack (`/etc/pam.d/e2e`) against the in-repo HTTPS
  mock OIDC provider (`tests/e2e/mock_oidc.py`, PKCE S256 enforced) — run it locally with
  `make sandbox` (Docker). The mock's self-signed CA must be in the system trust store, and
  the PAM module dir is architecture-specific (never hardcode `/lib/x86_64-linux-gnu`; on
  Apple-Silicon Docker the image is arm64). Linux-PAM status codes are **not** classic PAM
  numbering: `PAM_SERVICE_ERR=3, PAM_PERM_DENIED=6, PAM_AUTH_ERR=7, PAM_ABORT=26,
  PAM_MODULE_UNKNOWN=28`; app-side PAM code includes `<security/pam_appl.h>` (Debian has no
  `pam_ap.h`).
  `.clang-tidy` has `WarningsAsErrors: '*'` and `HeaderFilterRegex: 'include/.*'`; `tests/*.c` is
  not clang-tidy-gated in CI. Do not mark a task complete until these pass **on Linux**.
- **Never suppress clang-tidy checks** to make a gate pass — fix the underlying code. The single
  justified `misc-no-recursion` NOLINT is on the intentionally-recursive `secure_zero_json_tree()`.
- **Memory scrubbing:** never `memset()` sensitive buffers (`client_secret`, `device_code`,
  `access_token`, app-owned `Authorization` header). Use `secure_memzero()` / `explicit_bzero()`.
  Zero json-c string leaves via `secure_zero_json_tree()` before `json_object_put()`. libcurl's
  internal `Authorization` header copy cannot be securely zero-filled through the public cURL API.
   This is mechanically enforced by `scripts/check-memory-scrubbing.sh` (`make check-scrub`;
   `lint.sh` step 5; CI `memory-scrub` job). Its S3 allowlist currently exempts only `doc`
   (http.c OIDC discovery metadata — endpoints/methods only, no tokens/PII); any NEW
   `json_object_put(handle)` without a same-file `secure_zero_json_tree(handle)` FAILS the gate.
- **json-c `*_add()` return convention:** `json_object_object_add()` / `json_object_array_add()`
  (and friends) return **0 on success, -1 on failure** — the *opposite* of the "nonzero = success"
  convention most libc helpers use. To test for failure write `json_object_object_add(...) != 0`;
  NEVER `!json_object_object_add(...)` (that is true on success). The F2 commit's `group_claim_uinfo()`
  test helper had exactly this inversion and failed the whole CMocka suite on Linux (both compilers)
  with `assert_non_null(uinfo)` — no module code is affected (src/ never calls `*_add()`), but it is
  easy to repeat in new tests that build `json_object` trees by hand.
- **`pam_user` buffer ownership:** the string returned by `pam_get_user()` is owned and freed by
  PAM — the module must NOT free it. (History had a leak↔double-free back-and-forth; the invariant
  is that PAM owns these buffers.)
- **RFC 8628 polling invariants:** only `authorization_pending` and `slow_down` keep the loop alive;
  any other well-formed `4xx` OAuth `error` aborts immediately. Treat `429`/`5xx` (including empty,
  `{}`, or HTML proxy bodies) as transient and retry with backoff *within* the device-authorization
  deadline. Use `CLOCK_MONOTONIC` + `clock_nanosleep`; never wall-clock `time()` for deadlines.
- **Test-binary curl shadowing:** `tests/test_suite.c` defines weak overrides of
  `curl_easy_setopt`/`curl_easy_perform` (TLS-options test) — the test binary therefore never
  performs real HTTP transfers; no test may rely on real curl transport. (`url_encode_param`
  uses `curl_easy_escape`, which is NOT overridden.) Because naming the `curl_easy_setopt`
  override would collide with libcurl's `typecheck-gcc.h` argument-checking macro under real
  GCC, the test TU starts with `#define CURL_DISABLE_TYPECHECK` — keep that define *before*
  the project-header include, and keep the test TU free of direct `curl_easy_setopt` calls.
- **clang-format version skew (CI = 18.1.x):** CI's `formatting` job installs `clang-format`
  from Ubuntu 24.04 apt → **clang-format 18.1.x**; this host has MacPorts 19.1.7. The two can
  *oppositely* disagree on the same line — e.g. anonymous function-pointer type-ids inside
  `va_arg(args, size_t (*)(…))` (18 wants `size_t(*)(`, 19 wants `size_t (*(`). Keep such
  type-ids out of the clang-format CI scope (`src/*.c include/*.h tests/*.c`) — use named
  typedefs (see `test_write_cb` in `tests/test_suite.c`) — and when in doubt, verify with a
  pinned 18.1.8 binary (`python3 -m venv /tmp/cf18 && /tmp/cf18/bin/pip install
  clang-format==18.1.8`) in addition to the local one.
- **Documentation honesty:** local JWT inspection is **claims-only** (`exp`, `nbf`, `iss`, `aud`) —
  no signature verification, no replay protection; enforce token authenticity via the provider's
  UserInfo endpoint. `jwks_url` and `introspection_endpoint` are accepted-but-unused (load-time
  notice). Do not overclaim "zero-trust" / "replay protection."
- **Config schema:** `[access]` is now the *single* section for all access control (`allow_users`,
  `deny_users`, `allow_groups`, `deny_groups`, `enforce_groups`, `group_claim_field`). Deny lists
  take precedence; local user lists are enforced before any provider contact. Legacy
  `[group]`/`[groups]`/`[roles]` sections and the `verify_group`/`group_field`/`required_group`/
  `verify_jwt` keys are removed.
- **EL8 pthread linking:** the Makefile links `-lpthread` explicitly (in `LIBS`). On EL8
  (glibc < 2.34) libpthread is a separate library and `src/http.c`'s `pthread_once` makes it
  required for the `tests/runner` link; on EL9+/Debian/macOS `-lpthread` is a harmless no-op.
  Do not remove it when the only CI matrix entries are EL9/EL10 — an EL8 `make test` (RPM
  `%check`) will fail with `undefined reference to symbol 'pthread_once@@GLIBC_2.2.5'`.
- **Spec comments must never contain section keywords, and spec-time Python must stay 3.6-compatible:**
  rpm 4.14/4.16 (EL8/9/10) treat a `%install`-style token written inside a spec *comment* as a
  section marker ("warning: Macro expanded in comment" + "error: line N: second %install") —
  this kills `make rpm` on all three ELs, while newer rpm (openSUSE Leap 16) tolerates it, so
  the breakage only reproduces on the EL matrix entries. And EL8's `python3` is **3.6.8**:
  anything the spec executes (today: the SBOM embed — `make sbom` → `scripts/generate-sbom.py`)
  must avoid 3.7+ stdlib APIs — notably `subprocess.run(capture_output=…, text=…)`; use
  `stdout/stderr=subprocess.PIPE` + `universal_newlines=True` (identical behavior on every
  Python 3). `packaging/gen-changelog.py` never hit this only because it uses no subprocesses.
- **Config-parsing seam:** `parse_config_file(FILE*, config_t*, pam_handle_t*)` (src/config.c,
  declared in the public header) is the pure parsing counterpart of `load_config()` — line loop,
  section handling, `parse_config_kv` dispatch, `regcomp`, and mandatory-field checks. It does not
  `fclose` (caller owns the stream), does not apply defaults, and zeroes `cfg` via
  `secure_memzero` on failure. Unit tests drive it with `fmemopen` + the `init_config_defaults()`
  helper in `tests/test_suite.c`. Key ownership is section-strict: `verify_jwt_claims`,
  `clock_skew_leeway`, `require_exp_claim`, `use_pkce` are `[oauth]` keys; `case_sensitive` is a `[claim]`
  key; `[runtime]` only accepts `max_poll_seconds` and `loglevel`.
- **Terminal output defense-in-depth:** `render_prompt_message()` validates the fully rendered
  prompt line-by-line via `is_safe_terminal_string` (newlines permitted; all other bytes must be
  printable ASCII; lines longer than `MAX_INIT_MSG_LEN` fail closed) and returns -1 on
  rejection — so `init_message` templates are limited to printable ASCII + escaped `\n` (tabs no
  longer render). Raw `is_safe_terminal_string` still rejects `\n`; never apply it to a whole
  multi-line string. Client authentication is form-body only (`client_secret_post`, RFC 6749
  s2.3.1) — `client_secret_basic` (HTTP Basic) / `client_secret_jwt` / `private_key_jwt` are not
  supported; keep this documented in the `client_secret` header doc, `pam_sm_authenticate`
  comments, README, and CHANGELOG.

---

- **Vendored third-party C lives in `third_party/`, never in `src/`/`include/`:** CI
  clang-tidy gates `src/*.c` (and cppcheck/flawfinder `src/`) with `WarningsAsErrors: '*'`;
  unmodified third-party code there will fail the gate. The Makefile needs a matching
  pattern rule for `third_party/.../*.o` and the rpm tarball file list must include
  `third_party` (see the `third_party/qrcodegen/` precedent, 2026-11-08).

- **Vendored code carries provenance + a drift gate:** each `third_party/` payload keeps
  machine-readable pins + local SHA-256 (`vendor-provenance.txt`), a human `AUTHORS`
  (upstream, pin commits, license, re-vendoring procedure), and a minimal
  `local-deviations.patch` (the ONLY semantic deviations from upstream; everything else
  is clang-format). A scheduled audit workflow (`vendor-audit.yml` → `scripts/check_*.sh`)
  verifies local integrity, token-normalized equivalence vs. pinned upstream + patch, and
  fails when upstream advances past the pin. Drift primitive: token-normalize (blank
  string/char literals, strip comments, delete all whitespace) — immune to clang-format
  version skew (local 19 vs CI 18) and whitespace churn.

- **Prompt flushing over OpenSSH keyboard-interactive:** OpenSSH buffers PAM_TEXT_INFO
  (the sign-in URL / QR / user code) and only renders it to the client when a subsequent
  PAM_PROMPT_* forces a USERINFO round-trip. The module therefore polls immediately by
  default and only issues a best-effort `PAM_PROMPT_ECHO_ON` "Press [Enter]" flush prompt
  when `[prompt] require_keypress = true` (that round-trip flushes the prompt AND acts as a
  sync barrier; the keystroke is ignored). The earlier in-place PAM_TEXT_INFO repaint /
  `[prompt] show_countdown` feature was removed (2026-11-09) because a live countdown cannot
  be reliably updated on an SSH keyboard-interactive terminal.
- **Never name a local function after a PAM API symbol** (`pam_prompt`, `pam_get_user`,
  `pam_get_authtok`, …): libpam exports those names, so a same-named static helper in
  `pam_module.c` collides with / silently shadows the real PAM API — the helper stops calling
  PAM. Call the native PAM functions directly (the 2026-11-08 hybrid-flush work removed such a
  static `pam_prompt`).
- **RPM tarball packages the working tree:** `make rpm`'s source tarball includes stale
  `src/*.o` left by earlier local/CI builds; a newer `.o` than its `.c` makes rpmbuild
  `%build` skip recompilation and `%check` link the wrong-toolchain objects (symptom:
  `undefined reference to '__isoc23_strtol'` + DWARF FORM 0x25 errors on EL9 aarch64).
  Run `make clean` (and `rm -rf rpmbuild`) before mirroring the rpm gate locally.
- **Third-party licensing:** every `third_party/<name>/` must carry license text (a
  LICENSE/COPYING file or the upstream in-source license header), an `AUTHORS`/`NOTICE`
  attribution, and a `vendor-provenance.txt` pin; root `THIRD_PARTY_NOTICES.md` must declare
  every RPM-spec `Requires:` runtime dependency; any copyleft (GPL/LGPL/AGPL) text in
  `third_party/` fails the gate. Enforced by `scripts/check-licenses.sh` (`make check-licenses`;
  CI `license-audit.yml` → `license-compliance` job), the GitHub dependency-graph audit
  (`scripts/audit-dependency-graph.py`; `dependency-graph-audit` job — no-op until GitHub
  indexes a recognized manifest; the `dependencyGraph` GraphQL field is feature-gated per
  account, so the job falls back to the REST `dependencies` endpoint on the schema-level
  "Field 'dependencyGraph' doesn't exist" error, and a REST 404 — the current state, since
  all dependency-graph REST endpoints 404 even for public repos and this repo is private —
  is a clean INFO no-op; the auditor accepts both payload shapes, REST has no license data),
  and the `vendor-audit.yml` drift gate. The notices file is
  shipped in the RPM source tarball.
- **`dpkg-shlibdeps` (dpkg >= 1.17; trixie/resolute ship 1.22) is a source-build tool with
  two traps.** (1) It does not print a bare dependency list: without `-O` it writes to
  `debian/substvars` in the cwd (stdout empty); with `-O` it prints substvars lines —
  `shlibs:Depends: <deps>` and, because `libc6` is `Essential:yes` on Debian/Ubuntu,
  `shlibs:Pre-Depends: libc6 (>= ...)`. (2) It unconditionally loads `debian/control` from
  the cwd (`Dpkg::Control::Info->new()` with no args → `error 'cannot read debian/control'`
  otherwise) and needs a parseable `Build-Depends` in the source stanza — so it cannot be
  pointed at a .so from an arbitrary directory. `packaging/build-deb.sh` therefore builds a
  scratch source tree (`mktemp -d` + minimal `debian/control` with `Source:` +
  `Build-Depends: dpkg-dev`), runs `dpkg-shlibdeps -O <abs .so path>` from that cwd, strips
  the `shlibs:(Pre-)?Depends:` prefixes (extended-regex sed — BSD/macOS sed lacks `\?` in
  BRE, so the script uses `sed -nE`), merges both fields into the single control-file
  `Depends:` line, and captures stderr to a mktemp file that is printed on failure.

## Interaction Log (newest first)

### 2026-12-15 — CHANGELOG rebase #2: [Unreleased] folded into [1.0.0] (user-directed, pre-tag)

- **Task:** User directed a second CHANGELOG rebase: all changes since 0.3.7 under `[1.0.0]` with today's date — i.e., fold this session's review-fix `[Unreleased]` section (4 Fixed bullets: SBOM ldd fail-closed, config-log secret leak, SBOM content-derived namespace, env-mode drift check) into the existing `## [1.0.0] - 2026-12-15` entry (the date already was today; no re-date needed).
- **Decisions & Rationale:** Bullets appended at the END of 1.0.0's Fixed subsection in chronological commit order (the release-cut round's convention). The SBOM-namespace bullet was reflowed so its first physical line is self-contained ("…unique per document version:**" / "per SPDX 2.3 §6.5, …") — gen-changelog takes only the first line of each column-0 bullet into the RPM %changelog (the A-1 lesson; the old wrap ended mid-phrase at "(SPDX 2.3"). No version change: all five synced sources already say 1.0.0 and SBOM.spdx.json was regenerated at current content (b5b0e99) — nothing to re-sync. The doc-accuracy rounds (3f27f14, c6694c3, ef32f04, 0803529, bdc489f) deliberately carry no CHANGELOG bullets (triage convention) — the fold moves exactly the four code/behavior fixes.
- **Gotchas & Lessons:** Same as the A-1 round: any bullet whose first physical line will reach the RPM %changelog must be wrapped so that line stands alone.
- **Verification:** Section structure greps: `[Unreleased]` gone, `## [1.0.0] - 2026-12-15` first, 0.3.7-and-older untouched (git diff 33+/37− = the removed wrapper + the one reflow). `gen-changelog.py` output: `* Tue Dec 15 2026 … - 1.0.0-1`, Upgrade note first, all four folded bullets' first lines self-contained, 0.3.7's entry unchanged.
- **Follow-ups / Open Items:** commit/push is the user's call (the v1.0.0 tag is still pending, so these fixes ship in the actual 1.0.0).

### 2026-12-15 — verify_jwt_claims recommendation requires JWT access tokens (Copilot Low finding; 4-site sweep)

- **Task:** Copilot finding (Low) on docs/jwt-validation.md's TIP: the recommendation to enable `verify_jwt_claims` can lock out every user when the provider issues **opaque access tokens** — the pre-flight requires a strict three-part JWT (exactly two dots, jwt.c:230-247) and a Base64URL-decodable JSON payload (249-284); a non-conforming token returns -1, and pam_module.c:1071-1078 turns that into `PAM_AUTH_ERR` **before** the UserInfo query (1081+). Providers issuing JWT *ID* tokens but opaque *access* tokens are the trap.
- **Decisions & Rationale:** The failure mode was already documented in jwt-validation.md's troubleshooting (`Invalid token structure: missing header/payload delimiter` → "Set `verify_jwt_claims = false`") — but the recommendation sites didn't carry the precondition. Fixed all four: the TIP (now "provided the provider issues JWT access tokens… not opaque access tokens, and not merely JWT ID tokens… rejects an opaque token before UserInfo is contacted — locking out every login"), README's Key Features bullet, threat-model §'s "enable it wherever token substitution is a realistic threat" blockquote (now "…and the provider issues three-part JWT access tokens"), and testing.md's real-IdP trial checklist step (the natural operator-confirmation point, mirroring the adjacent "record whether the provider supports device-flow PKCE" step). No CHANGELOG entry (doc-accuracy convention).
- **Gotchas & Lessons:** A recommendation must carry its preconditions — the troubleshooting section documented the lockout, yet the TIP sent operators there blind. "Issues JWT" is ambiguous: many providers issue JWT ID tokens while access tokens stay opaque — the docs now say "three-part JWT **access** tokens".
- **Verification:** Pre-flight ordering + structural requirements traced in jwt.c/pam_module.c (opaque token → step-1/2 rejection → PAM_AUTH_ERR before UserInfo). Docs-only change — no gates.
- **Follow-ups / Open Items:** commit/push is the user's call; folds into the MR squash.

### 2026-12-15 — §8 forwarding caveat: privacy controls at every log level (Copilot Low finding)

- **Task:** Copilot finding (Low) on getting-started §8: the forwarding caveat said default-level logs are "safe for alerting" to centralized logging because they carry no provider claim values — but "no claim values" ≠ "safe to forward without review": INFO/ERR lines carry local usernames (`initiated for user '<u>'`, `Authentication refused/failed ... user '<u>'`, `Authentication successful ...`) and provider error text (`Non-retryable OAuth authorization error: <error>`, `UserInfo query failed (HTTP status ...)`), which remain personal data.
- **Decisions & Rationale:** Reworded the caveat: kept the true fact (no provider claim values at default levels) but replaced the "safe for alerting" conclusion with the operator duty — apply privacy, access, redaction, and retention controls before forwarding; the verbose clause now says to keep claim-value records out of central logging AND handle anything already forwarded under those controls until rotation. Sweep: §7's WARNING block (verbose-specific, accurate), access-control.md:129, and testing.md:272 (both "keep verbose output out of centralized collection while it is on" — accurate) untouched. No CHANGELOG entry (doc-accuracy convention).
- **Gotchas & Lessons:** "No provider claim values" is a claim-payload statement, not a PII statement — usernames are personal data too; a forwarding-safety claim must be scoped to the full content of the records, not one category of content.
- **Verification:** Default-level username/error-text content confirmed from the pam_oauth_log call sites (INFO/ERR lines in pam_module.c). Docs-only change — no gates.
- **Follow-ups / Open Items:** commit/push is the user's call; folds into the MR squash.

### 2026-12-15 — §8 monitoring docs: initiated line counts device-flow attempts only (Copilot Low finding)

- **Task:** Copilot finding (Low) on getting-started §8: the docs called the `OAuth 2.0 device authentication initiated` line "the per-attempt baseline" for counting attempts — but the line is emitted (pam_module.c:986-987) only after `load_config` succeeds (:967) and `verify_user_access` passes (:978); config failures (PAM_SERVICE_ERR) and local denials (PAM_PERM_DENIED) exit before it, logging only their cause.
- **Decisions & Rationale:** Reworded the §8 intro (the line "counts attempts that passed configuration loading and the local account checks and entered the device flow"; total attempts come from the calling service's own authentication records) and the log-phrase table row ("the baseline for counting **device-flow** attempts (earlier failures log their cause without this line)"). Kept "one or more syslog lines per attempt" from the C7 round (still accurate at info: every attempt logs at least its cause). Sweep: testing.md's scenario 4 already *pins* the correct semantics (root denial → "no 'device authentication initiated' line") — untouched; the alert-rules table doesn't count attempts via the line — untouched. No CHANGELOG entry (doc-accuracy convention).
- **Gotchas & Lessons:** A "baseline for counting attempts" claim must state WHICH attempts a log line covers — emission point defines the counted population (this line: post-config, post-local-checks, device-flow-entry only).
- **Verification:** Emission ordering traced in pam_sm_authenticate (load :967 → access check :978 → initiated :986); pre-flow exits confirmed to log cause lines only. Docs-only change — no gates.
- **Follow-ups / Open Items:** commit/push is the user's call; folds into the MR squash.

### 2026-12-15 — loglevel= directive docs: phases + last-valid-wins documented (Copilot Low finding)

- **Task:** Copilot finding (Low) on getting-started §5's module-args table: the `loglevel=` row said only "overrides the config-file log level" — silent on WHEN the override applies, on the loader's own diagnostics, and on last-valid-value behavior.
- **Decisions & Rationale:** Verified every claim against pam_module.c/config.c before writing: (1) pre-load messages (incl. the argument-warning pass) run at the last valid directive value or the INFO default — pam_module.c:902 — so only a valid `loglevel=none` directive can silence the warnings (already pinned by the C5 CMocka test and the code comment at :911-915); (2) the loader's own diagnostics run at its built-in INFO default until the file's `[runtime] loglevel` line is parsed — the override is applied only at :972-975, after a successful load; (3) post-load, a valid override replaces the file level for the rest of the authentication; (4) `parse_loglevel` returns -1 WITHOUT touching the out-param, so the last VALID `loglevel=` wins and an invalid value never unseats an earlier valid one. Table row + NOTE rewritten to state the phases, the Default column now "`info` before the config file loads; the `[runtime] loglevel` value after a successful load", and the NOTE's `confgi=` example now precise ("leaves the default config path in use when no valid `config=` directive is on the line"). §7's override mentions checked — general and accurate, untouched. No CHANGELOG entry (doc-accuracy convention).
- **Gotchas & Lessons:** The docs' one-line "overrides the config-file log level" was true only for the post-load phase — phase-scoped behavior needs phase-scoped docs. `parse_loglevel`'s leave-out-untouched-on-failure contract is what makes "last valid wins" work; a version that scribbled a sentinel on failure would break it.
- **Verification:** Full code trace of pam_sm_authenticate (arg parse :894-900, active_loglevel :902, warning pass :919-945, override application :972-975) and parse_loglevel (config.c:324-346). Docs-only change — no gates; the warning-suppression semantics are already pinned by `test_pam_sm_authenticate_warns_on_unrecognized_module_args`.
- **Follow-ups / Open Items:** commit/push is the user's call; folds into the MR squash.

### 2026-12-15 — Config file-check docs corrected: gid 0 applies only to the 0640 form (Copilot Low finding; 12-site sweep)

- **Task:** Copilot finding (Low) on `docs/getting-started.md`'s module-args table: the row claimed a config file must be "owned by `root:root`" even for mode `0600`, but `load_config()` (src/config.c steps 4-6) requires uid 0 for both modes and checks gid 0 **only** when mode == 0640 — a `0600` root:anygroup file is accepted (correctly: the group holds no access bits at 0600).
- **Decisions & Rationale:** Same-class sweep of every doc/comment stating the enforcement boundary — **12 sites fixed**: getting-started §3 prose + the module-args table row (the finding), testing.md's return-code table ("not `0600`–`0640` root:root") + the ops checklist ("Anything else fails closed" — now enumerates what actually fails), threat-model.md's threat-matrix row ("`uid 0`, `gid 0`" — the security doc where audit-gap precision matters most), review.md's component list, context.md §4.2 (the `st_gid == 0` parenthetical wrongly applied to both modes) + the embedded audit checklist + the §A02 answer, AGENTS.md's never-weaken boundary line, the config.c file-header comment ("root:root, uid 0"), and the security-audit SKILL (added the gid==0-for-0640 audit step). **Kept as-is**: chown root:root setup instructions (recommendation, still best practice: README, getting-started, testing, shipped conf header, e2e/CI scripts' self-descriptions), threat-model §137 and load_config's own docblock (already correctly scoped), historical CHANGELOG/memory entries. No CHANGELOG entry (doc-accuracy per the A-round triage convention). Canonical phrasing now used everywhere: owner root (`st_uid == 0`) always; mode `0600` any group owner; mode `0640` additionally group root (`st_gid == 0`).
- **Gotchas & Lessons:** (a) `.agents/skills/*/SKILL.md` uses 3-space list-continuation indents — a 4-space oldString fails "not found" with a deceptively similar error hint. (b) Multi-phase gate scripts must append (`>>`) to one log or use per-phase logs — a mid-sequence `>` truncates earlier results (lost the lint/gcc lines, re-ran them).
- **Verification:** Enforcement conditions verified against the code (steps 4-6). Full gate set re-run in pamed-review for the comment-only src touch: `make lint` OK, gcc + clang `-Werror` builds, CMocka **95/95 ×2**, `make test-sanitize` **95/95**; tree cleaned. All other edits are docs/agent-docs only.
- **Follow-ups / Open Items:** commit/push is the user's call; folds into the MR squash.

### 2026-12-15 — Env-mode SBOM runs the packaging-drift check (Copilot Medium finding; the packaging comments promised it)

- **Task:** Copilot review finding (Medium): only `generate_static()` called `check_dep_drift()`; `generate_env()` — the mode the RPM `%install` and `build-deb.sh` embed steps run via `make sbom` — skipped it, while both packaging steps' comments literally promise "re-validates … Requires: set … and fails on drift" (spec lines 72-73, build-deb.sh lines 93-94). The Makefile's rpm-tarball comment (272-275) likewise says the generator reads "the packaging spec itself".
- **Decisions & Rationale:** `check_dep_drift(*spec_requires())` as the first statement of `generate_env` (fail fast, before any ldd work); module docstring env-mode contract extended. Tarball safety verified first: `packaging` ships in the rpm source tarball (Makefile:279), so `SPEC` resolves inside rpmbuild's builddir and build-deb.sh's tree. docs/packaging.md's embed paragraph gained the drift sentence (the sbom-static bullet already documented the check; now the package-build enforcement is stated where it happens). CHANGELOG `[Unreleased]` Fixed bullet — packager-visible behavior change.
- **Gotchas & Lessons:** GNU make reports a failed recipe as make-exit-2 while printing "Error 1" for the command's own status — judge the script's exit code by the "Error N" line, not make's rc. The built module sits at the repo root (`pam_oidc_device.so`), not in `build/` (build/ holds the generated SBOM).
- **Verification:** Pre-fix in pamed-review: `make sbom` green with a drifted spec (`Requires: totally-fake-lib` appended; backup/restore dance; git diff clean after) — the promised enforcement was absent. Post-fix: clean spec → rc 0 (31 libs); drifted spec → DRIFT + FATAL lines and make "Error 1" (the script's exit 1, the documented drift code); restored spec → rc 0. `py_compile` clean; `make sbom-static` regression green (7 packages). No C changes.
- **Follow-ups / Open Items:** commit/push is the user's call; folds into the MR squash. The distro-build CI jobs run `make sbom` per distro on push — all six environments will exercise the check.

### 2026-12-15 — Static SBOM namespace made content-specific (Copilot Medium finding; SPDX 2.3 §6.5)

- **Task:** Copilot review finding (Medium): the static SBOM's documentNamespace was deterministic (`…-1.0.0-sbom`), so a regeneration with different content (a vendor-pin refresh without a version bump) reused the namespace and element IDs — two different documents, one URI. This overturned a documented deliberate trade-off: the old comment claimed generations "differ only in creationInfo.created" (true for no-op re-runs, false for pin refreshes); the same issue had been triaged LOW/deliberate in the 2026-12-09 review.
- **Decisions & Rationale:** Verified the premise against SPDX 2.3.1 §6.5.1 ("The URI shall be unique for the SPDX Document including the specific version… If the SPDX Document is updated, thereby creating a new version, a new URI for the updated document shall be used") and §6.5.2 (recommends "a version 5 UUID generated from a sha1 checksum known to be unique for this specific SPDX Document version"). Implemented as `content_uuid(doc)`: uuid5 over the canonical JSON of the document with `creationInfo.created` EXCLUDED — the reviewer's suggested changeset hashed the doc including the per-run timestamp, which would mint a new namespace on every no-op regeneration (churn, contradicting its own "identical documents keep the same namespace" intent). `generate_static` appends the uuid to the base namespace; env mode unchanged (random uuid4 — every env SBOM is a distinct document). `SBOM.spdx.json` regenerated (diff = namespace + created only). CHANGELOG `[Unreleased]` Fixed bullet. EL8 python3.6 compatibility preserved (uuid5 / dict comprehension / f-strings are all 3.6-safe).
- **Gotchas & Lessons:** Content-hash namespaces must exclude per-run volatile fields (the created timestamp) or regeneration stability dies. uuid5 is SHA-1 based, matching the spec's "sha1 checksum" construction verbatim.
- **Verification:** Pre-fix harness (importlib import + monkeypatched pins): a pins-refreshed document shared the original's namespace while the qrcodegen versionInfo differed (finding confirmed). Post-fix: content change → different namespaces; no-op re-run → same namespace with an empty non-creationInfo diff. `py_compile` clean; `SBOM.spdx.json` regenerated; the digest-pinned Trivy parses the regenerated file (spdx-json detected). No C changes — no C gates.
- **Follow-ups / Open Items:** commit/push is the user's call; folds into the `wglick/improvements8` MR squash.

### 2026-12-15 — Config-parse reject logs never echo config values (Copilot High finding; secret leak to syslog)

- **Task:** Copilot review finding (High) on `src/config.c`: the "Key '%s' found before any section header" reject log printed the WHOLE trimmed line — a `client_secret = <value>` line placed before the first section header (the classic forgotten-`[oauth]`-header mistake) wrote the secret into the auth log before the file was rejected. A bare separator-less line (a misplaced secret value) leaked identically.
- **Decisions & Rationale:** (1) Primary site: log only the key — extracted with the same `*eq = '\0'` + `trim_whitespace` idiom the normal parse path uses — plus the line number; a separator-less line has no key, so it gets a new line-number-only message ("Configuration entry found before any section header at line %d"). (2) Same-class sweep (the realloc-round precedent): the unknown-section diagnostic also printed bracketed content verbatim — `[client_secret = value]` (or `[=value]`) leaked the value side; it now truncates at any '=' in the would-be section name and trims, so real section names (which never contain '=') log byte-identically. First cut used `%.*s` truncation — leak-free but left the trailing space before '=' in the diagnostic (`[client_secret ]`), caught by the new test in-container and rewritten to the mutation+trim idiom to match the primary site exactly. New CMocka test `test_parse_config_file_reject_logs_carry_no_values` (94→95; review.md/sdlc.md/context.md counts bumped): three scenarios (secret kv before a header, bare value, bracketed kv) driven with a live `pam_start` handle through the weak `pam_syslog` ring capture; each asserts the reject line names key/line only AND that the probe value never appears. CHANGELOG `[Unreleased]` Fixed bullet (module behavior: secrets in auth logs — user-facing, unlike the tooling fixes).
- **Gotchas & Lessons:** (a) All existing `parse_config_file` tests pass `pamh = NULL` → `pam_oauth_log` never logs (`pam_oauth_will_log` requires non-NULL) — log-assertion tests must `pam_start` a real handle (the C5 pattern). (b) A failed parse zeroes `cfg` INCLUDING `loglevel` → re-run `init_config_defaults` between scenarios (a plain memset would silence later scenarios' logs). (c) `%.*s` truncation ≠ key extraction: it skips the trailing-whitespace trim — prefer the established mutation+trim idiom when a "key" is what you mean.
- **Verification:** Pre-fix repro in the recreated pamed-review container (user chose container-first, CI fallback): HEAD `config.c` + new test → 95 run / 94 passed / 1 failed, exactly at the `Key 'client_secret' …` assertion (the leak). Post-fix full gate set, all green: `make lint` (clang-format 18.1.x, clang-tidy, cppcheck, flawfinder, check-scrub), gcc + clang `-Werror` builds, CMocka **95/95 ×2**, `make test-sanitize CC=clang` **95/95** (ASan+UBSan+LSan); pinned clang-format 18.1.8 dry-run clean locally too. Tree `make clean`ed. e2e/distro ride on push CI (log-line-only delta on config-reject paths; e2e uses valid configs — the D-2 precedent).
- **Follow-ups / Open Items:** commit/push is the user's call; folds into the `wglick/improvements8` MR squash.

### 2026-12-15 — SBOM generator fails closed on ldd "=> not found" (Copilot Medium finding; the 2026-12-09 review's GLM-5, then informational)

- **Task:** Copilot review finding (Medium) on `scripts/generate-sbom.py`: `ldd` exits 0 even while reporting `=> not found` for individual dependencies; the `ldd_libraries()` parse loop dropped those lines silently, so `make sbom` could embed a partial SBOM in the RPM/DEB payloads as if every linked library were accounted for. (Same issue triaged informational as GLM-5 in the 2026-12-09 d4cfb5e review; promoted to a fix now per user direction.)
- **Decisions & Rationale:** Collect-then-die in `ldd_libraries()` (the `check_dep_drift` style, not the reviewer's die-on-first-line sketch): every `soname => not found` line is collected, then one `die()` names them all — better operator UX when several libs are missing. Exit 2 (environment/input error — the module cannot be fully resolved on this host); the fix keys off the parsed line, so it stays correct whether or not the local `ldd` variant also exits nonzero. Comment records the rationale (an SBOM that omits a linked library is worse than a failed generation; docs/packaging.md's "every linked library is resolved" promise is now literally true). Module docstring default-mode line extended with the fail-closed contract. CHANGELOG: fresh `[Unreleased]` → Fixed bullet — the SBOM ships inside the RPM/DEB payloads, so partial-SBOM risk is a supply-chain integrity note, unlike the trivy-gate fix (pure CI tooling, no entry). Verified gen-changelog.py skips `[Unreleased]` content: its section regex requires `version - date`, and bullets before the first matching section never accumulate (`current_ver` is None).
- **Gotchas & Lessons:** Verified via the established monkeypatch-harness pattern for this script (import the module, patch `gsbom.run` with canned `ldd` output) — no Linux host needed; the pamed-review container is absent again (memory.local.md's active-removal situation — do not recreate without asking the user). The rc-0-with-`not found` ldd behavior is the known glibc gotcha the finding asserts; the fix is rc-independent regardless.
- **Verification:** Pre-fix harness: partial ldd output (rc 0, one `=> not found`) → returned normally with 2 libs, missing lib silently dropped (finding confirmed). Post-fix: one missing → FATAL + exit 2 naming it; two missing → FATAL + exit 2 naming both; clean control → 2 libs, no failure. `py_compile` clean; `--static -o <temp>` regression green (7 packages, valid JSON, drift check passed; the checked-in `SBOM.spdx.json` untouched). No C changes; the env-SBOM path runs in distro-build CI on push.
- **Follow-ups / Open Items:** commit/push is the user's call; folds into the `wglick/improvements8` MR squash.

### 2026-12-15 — Trivy gate rejects malformed nested findings (Copilot High finding; A4 deferred fixture closed)

- **Task:** External review finding (Copilot, High) on `scripts/summarize-trivy-report.py`: malformed nested findings were treated as clean (`"Vulnerabilities": {}` → rc 0; a record with no `Severity` → silently skipped) or crashed with a traceback whose exit 1 the workflow reads as a CRITICAL gate trip (a non-object vulnerability record → AttributeError; `"Secrets": 5` → TypeError). All four reproduced pre-fix.
- **Decisions & Rationale:** Nested fail-closed validation mirroring the A4 non-dict-`Results` check: per result — `Target` must be a str, `Vulnerabilities`/`Secrets` (when present) must be lists, secret elements must be dicts; per record — must be a dict, `Severity` must be in the new `SEVERITIES` tuple (Trivy's five-level enum; an unknown severity string is schema drift → exit 2, not a silently skipped finding), and the four optional string fields must be str when present (protects the sort/table from mixed types). **Omitted arrays stay valid** (Trivy `omitempty` — the recorded 2026-11 decision; only shapes are validated, never key presence; the clean fixture with no per-result keys pins this). Four new fixtures (user-approved scope, one per failure mode): `nondict-results` (the deferred A4 follow-up), `vulns-not-list`, `vuln-not-object`, `vuln-no-severity` — all rc 2 — wired into `security-scan.yml`'s `script-selftest` with explicit user sign-off (CI-workflow edits are ask-first; that is exactly why A4 had deferred it). No CHANGELOG entry — internal CI tooling per the A4 triage convention.
- **Gotchas & Lessons:** `result.get("Vulnerabilities") or []` was the root of both failure classes: a falsy non-list (`{}`) fell through to "clean" while a truthy non-list (non-empty dict, string, or int `Secrets`) died mid-loop with AttributeError/TypeError → exit 1. Distinguishing "absent" (valid) from "wrong shape" (exit 2) requires `.get(key, [])` + `isinstance`, never `or []`.
- **Verification:** Local replica of the CI selftest step (exact `expect_rc` logic): **15/15** — 9 checked-in fixtures (5 existing unchanged: clean/high → 0, critical → 1, empty-results/malformed → 2; 4 new → 2), 2 positive controls (valid `Secrets` array → rc 0 with the warning line intact; LOW/MEDIUM-only → rc 0), and the 4 pre-fix repro shapes → 2 (was 0/0/1/1). `py_compile` clean; workflow YAML parses (ruby fallback — host python3 has no PyYAML). No C changes → build/suite/sanitize gates not re-triggered; the real `script-selftest` job runs on the PR (the paths filter already covers the script, fixtures, and workflow).
- **Follow-ups / Open Items:** commit/push is the user's call (sits on `wglick/improvements8`, to fold into the MR squash).

### 2026-12-15 — Threat-model §2 scrub guarantee scoped to the module's own buffers (external Info finding)

- **Task:** External finding (Info, documentation): threat-model.md §2's Lifecycle Cleanup bullet promised tokens/response buffers are "scrubbed immediately after use" — but libcurl, OpenSSL, the json-c parser, and (at verbose) pam_syslog all keep internal copies they free without wiping (the reporter's heap scan saw them on every login); the module cannot fix that.
- **Decisions & Rationale:** One scoping sentence appended to the Lifecycle Cleanup bullet: the guarantee covers the module's own buffers only, naming libcurl (its Authorization-header-list duplicate, unfixable via the public cURL API — the limitation already documented in context.md §4.1 and the code comments), OpenSSL (TLS plaintext record buffers), the json-c parser's internal scratch, and the libc syslog pipeline at `loglevel = verbose`, with the accurate consequence (secret material can persist in freed library memory for the lifetime of the host process). Verified no other doc carries the same promise (grep: only threat-model.md). The adjacent "Zero Disk Footprint" bullet's "never written to ... swap files" phrasing is similarly over-broad (no mlock; the kernel can page heap to swap) — reported to the user as an observation, deliberately not edited (outside the finding's scope, maintainer's precision call).
- **Verification:** Docs-only change — no C/packaging gates triggered (full CI runs on push). Section re-read post-edit; WCAG prose rules hold (no arrow symbols, backticked config key); no links/anchors/headings touched.
- **Follow-ups / Open Items:** fold into the MR squash (sits on 6d52919). Optional: scope the Zero Disk Footprint swap phrasing the same way if the maintainer agrees.

### 2026-12-15 — Realloc-move residue fixed (write_callback + both sibling growth sites); new S5 gate rule + chunked-growth test

- **Task:** External finding (Low, confirmed, pre-1.0.0): `write_callback()` (src/http.c) grew the response buffer with `realloc()`; a move freed the OLD block unwiped, so a 60 KB UserInfo response left a freed block holding the email/group PII at every log level (`free_http_response` wipes only the final buffer). Orchestrator-reproduced pre-fix with a single-TU harness (`#include "src/http.c"`, 4 KB chunks, a live guard block to prevent in-place top-chunk extension, runtime-assembled canary, `/proc/self/maps` [heap] scan): CANARY FOUND.
- **Decisions & Rationale:** Same-class sweep, not just the reported site: three `realloc` growth sites existed — `write_callback` (response bodies: device codes, access token, UserInfo claims), `build_form_postfields` (pam_module.c: form fields carrying client_secret/device_code/code_verifier), and the `getpwnam_r` ERANGE loop (identity.c: passwd-record scratch, now also scrubbed before its final free). All three grow through a new `secure_grow_buffer(old, old_len, new_len)` (defined in config.c beside `secure_memzero`, declared in the internal header `device_flow.h` — NOT the public header; http.c and config.c joined device_flow.h's consumer list): calloc new (tail zeroed, so grown buffers never expose indeterminate bytes), memcpy the FULL old allocation, `secure_memzero` the old block, `free` it; realloc-compatible failure semantics (NULL leaves `old` untouched — all three existing failure paths stay correct). New scrub-gate rule **S5**: blanket ban on the `realloc *(` call form in `src/*.c` (word-boundary match; prose mentions without the call form are fine) — negative-tested via a scratch tree fixture (trips with the named-file message), live tree passes. New CMocka test `test_http_request_chunked_response_growth` (93→94): the fake transport gained `g_fake_write_chunk_size` (chunked `fake_deliver_body`, shared by the scripted and single-body paths) — the default single-invocation delivery only ever grows from NULL (why the gap survived 93 tests + sanitizers); the test drives 60 KB in 4 KB chunks (14 moves) and asserts byte-exact assembly. Docs: CHANGELOG [1.0.0] Fixed bullet; context.md §4.1 growth invariant; review.md §3.A + device_flow.h consumer list; test counts 93→94.
- **Gotchas & Lessons:** (a) The scrub gate must be invoked with its bash shebang (`./scripts/…`), not `sh` — dash dies on `set -o pipefail` (exit 2 before any rule); first S5 negative test failed on that harness bug, not the rule. (b) A repro of freed-block residue needs a live guard allocation above the growing buffer, or glibc extends the top chunk in place and no move ever happens. (c) The S5 docblock/comment wording must avoid the literal `realloc(` call form (comments are scanned too); write "realloc" bare in prose.
- **Verification:** Pre-fix repro CANARY FOUND; post-fix repro CLEAN (same binary path, no canary in [heap]). Full gates green in pamed-review: format (after `-i` on the six touched files), clang-tidy, cppcheck, flawfinder, check-scrub (incl. S5 live), S5 negative test, gcc+clang `-Werror` builds, CMocka **94/94 ×2**, `make test-sanitize` 94/94, gen-changelog (new Fixed bullet flows to RPM %changelog), check-licenses; zero warnings. e2e/distro not re-run (C delta is the growth path + a wiped free — the suite + sanitize + repro cover it; CI runs them on push). Tree cleaned.
- **Follow-ups / Open Items:** fold into the MR squash (sits on 4f66550). Optional: a `copy_checked` over-length accepted-values hint (deferred from the A-1 round).

### 2026-12-15 — A-1 fix before tagging: clickable_url=auto Upgrade note + accepted-values log hints

- **Task:** External finding (Low, confirmed, "fix before tagging"): a v0.3.7 config with `clickable_url = auto` fails config load on 1.0.0 (every login → `PAM_SERVICE_ERR` — correct fail-closed design), but getting-started §3 promises an **Upgrade:** note in the CHANGELOG for breaking config-key changes and 1.0.0 had none (the consequence was buried mid-"Removed" entry); and the parse-failure log line named no accepted values ("Failed to parse key 'clickable_url' at line 41").
- **Decisions & Rationale:** (1) CHANGELOG: added the Upgrade bullet as the FIRST item of the [1.0.0] entry — a column-0 bullet (not prose) because gen-changelog.py collects only column-0 `- `/`* ` lines for the RPM %changelog (prose is silently dropped), and its first physical line is self-contained because only the first line of each bullet reaches %changelog: "- **Upgrade: change `clickable_url = auto` to `false` or `true` before installing.**" + continuation prose (fail-closed consequence, `false` = what `auto` always did, pointer to the Removed rationale). Verified: gen-changelog now emits it as the first 1.0.0 %changelog line. (2) src/config.c: all nine value-parsing switch kinds now log an accepted-values line at LOG_ERR before returning -1 (BOOL "true/1/yes or false/0/no"; INT_RANGE with the spec's min/max; LOGLEVEL "none, error, info, debug, verbose or 0-4" mirroring the module-args wording; PKCE_MODE "true, false, or auto"; QR_STYLE "utf8 or ascii"; QR_BLOCK_CHAR/GROUP_CLAIM_DELIMITER one-printable-character; QR_EC_LEVEL "L, M, Q, or H"; QR_URI "complete or plain"), following the established in-switch CFG_VAL_HTTPS_URL diagnostic precedent; the caller's generic "Failed to parse key '%s' at line %d" line is unchanged. STRING/copy_checked overflow deliberately left without a hint (length failure, not a value-vocabulary failure — separate small follow-up if ever wanted).
- **Gotchas & Lessons:** The gen-changelog bullet mechanics (column-0 bullets only; first line only per bullet into %changelog) mean CHANGELOG notes that must reach RPM admins have to be written as short, self-contained first lines of column-0 bullets placed before the first `###` subsection.
- **Verification:** Full ubuntu gate set green in pamed-review (format 18 after `-i` normalization, clang-tidy, cppcheck, flawfinder, check-scrub, gcc+clang `-Werror` builds, CMocka 93/93 ×2, `make test-sanitize` 93/93 ASan+UBSan+LSan, gen-changelog, check-licenses; zero warnings). Functional smoke of the exact A-1 scenario (pam_driver + /dev/log DGRAM capture + throwaway /etc/pam.d/a1smoke service with the module by absolute path): `clickable_url = auto` config → rc 3 (PAM_SERVICE_ERR) with BOTH syslog lines captured ("Key 'clickable_url' expects a boolean (true/1/yes or false/0/no)" + "Failed to parse key 'clickable_url' at line 9"). e2e/distro not re-run (log-line-only src delta on failure paths; CI runs them on push). Tree cleaned.
- **Follow-ups / Open Items:** fold into the MR squash (user is mid-rebase/squash for the MR; this sits on top of 1500ae8); optional: copy_checked over-length hint; optional CMocka test pinning the new accepted-values line via the pam_syslog capture + parse_config_file with a live pamh.

### 2026-12-15 — Post-1.0.0 deep-review fix round: the nine adjudicated fix-now items (A1-A4, B1, C1, C4, C5, C7)

- **Task:** User approved all nine fix-now findings from the v1.0.0 deep review (three reviewer passes + GLM adjudication; Nemotron returned empty a third time → its build/CI/packaging perspective ran in-session). None of the nine changes executed C logic; C8 (json-c depth-constant test) was deliberately left as document-as-trade-off, and C10 (0.3.0 illustrative examples) stayed deferred.
- **Decisions & Rationale:** (A4) `summarize-trivy-report.py`: non-dict `Results` entries now fail closed with exit 2 (was: uncaught AttributeError → exit 1, indistinguishable from a CRITICAL gate trip; orchestrator-reproduced pre-fix) — mirrors `audit-dependency-graph.py`'s same-release non-dict fix; docstring exit-code contract updated. (C5) New CMocka test `test_pam_sm_authenticate_warns_on_unrecognized_module_args` (92→93): three scenarios over the weak `pam_syslog` capture + ring — mis-typed key / invalid loglevel / bare token each named at LOG_ERR then PAM_SERVICE_ERR (warnings never block login), valid `loglevel=none` suppresses (pins the A2 semantics: the directive-line level governs the pass; the config file is not yet loaded), recognized-args control emits nothing; every scenario carries `config=/nonexistent` so the load fails deterministically on any host without touching /etc. (A3) context.md §9.1 `verification_url` row corrected to the fails-closed reality (never implemented; row now names the exact log line + operator guidance) — row-correction chosen over implementing the fallback at a stable release. (C1) README `verify_jwt_claims` bullet now carries the mandatory `issuer`+`audience` precondition. (A1) interval-clamp comment reworded to RFC 8628 §3.2/§3.5 accuracy (sub-5 s advertisement is unusual, not forbidden). (A2) warning-pass comment now states the effective level is only the directive override/INFO default (config-file `none` cannot suppress). (B1) scrub-gate S4 Known-limitations corrected: struct-field captures ARE extracted (field name alone) and fail closed on an unmatchable scrub form; RHS-cast captures are the (now documented) unmatched gap. (C4) `TOKEN_PHASE_DENIED` enum comment extended with Entra's `authorization_declined`. (C7) getting-started §8 "one syslog line" reworded to "one or more lines per attempt; the initiated line is the per-attempt baseline". Test-count references bumped 92→93 (review.md, sdlc.md, context.md §10.5); CHANGELOG:140's "corrected to 92" left as historical record; no CHANGELOG entry (all internal/doc-accuracy per the triage convention).
- **Gotchas & Lessons:** The new test needed no clang-format reflow (hand-written to the 18.1.3 style); the ring-buffer capture (`captured_syslog_contains`) beats exact call-count assertions for multi-line sequences — load_config's own failure lines legitimately join the ring, so contains/not-contains keeps the test decoupled from loader diagnostics. **Concurrent-user-commits wrinkle:** while the review ran, the user landed 9 refinement commits on top of 93872e3 (pam_module.c warning-message wording + position/`%.*s` branches, docs/packaging/threat-model/sdlc edits, audit-dependency-graph.py, Makefile `src/http.o: include/metadata.h` dep, security-scan.yml comment) — the review's Phase-0 baseline ran against the mutating tree, but the refix gate run (15:15+) covered the FINAL combined state for all ubuntu gates; e2e/distro on the final state ride on push/PR CI. My C5 test's asserted messages match the refined (committed) wording.
- **Verification:** Full affected-gate re-run in pamed-review, all green: clang-format (after `-i` normalization of the three touched C files — zero changes to the new test), clang-tidy, cppcheck, flawfinder, check-scrub (with the corrected S4 text), gcc + clang `-Werror` builds, CMocka **93/93 ×2**, `make test-sanitize` 93/93 (ASan+UBSan+LSan), py_compile, trivy selftest 5/5, **A4 repro matrix: nondict=2 badjson=2 empty=2 critical=1** (was nondict=1 pre-fix), check-licenses. e2e-sandbox/distro-build not re-run (src delta comment-only, test-only, neither script in the distro/e2e path — the D-2 precedent); CI runs them on push. Tree cleaned (no stale objects).
- **Follow-ups / Open Items:** commit/push is the user's call. Optional (not taken, workflow is ask-first): a sixth trivy fixture (`Results: [non-dict]`, expect rc 2) + the matching `expect_rc` line in security-scan.yml's script-selftest. C8 docblock sentence (depth test as a deliberate json-c-limit tripwire) remains the documented trade-off, unimplemented by choice.

### 2026-12-15 — 1.0.0 release cut: CHANGELOG rebase, version sync, pre-release mentions removed

- **Task:** User directed (two steps): rebase the CHANGELOG so all changes since 0.3.7 live under a `## [1.0.0] - 2026-12-15` section, and remove every "we are pre-release" mention from the README/docs. Per the release-bump skill this is a full version cut (five synced version sources + SBOM), not a CHANGELOG-only edit.
- **Decisions & Rationale:** (1) CHANGELOG: `[Unreleased]` + `[0.3.8]` merged into `## [1.0.0] - 2026-12-15`, keeping 0.3.8's internal section order (Added, Fixed, Removed, Changed); the three post-0.3.8 entries (interface-stability docs, use_pkce advisory demotion, unrecognized-args warnings) re-inserted chronologically at the end of their sections, plus a new Changed entry recording the pre-release-notice removal. 0.3.8 was never tagged (tags stop at v0.3.7), so folding it into 1.0.0 matches the tag history. (2) Version sync per skill: metadata.h `MODULE_VERSION`, Makefile `VERSION ?=`, spec `%global mod_version`, gen-changelog.py `default_ver`, context.md project-identity line — all 0.3.8 to 1.0.0; sdlc.md's verify-the-sync example updated to 1.0.0 as well. (3) SBOM regenerated (`make sbom-static`) — diff is version strings + created timestamp only, exactly as the skill requires. (4) Pre-release mentions: README Pre-Release Notice callout removed entirely; sdlc.md "Current status" now reads "released at 1.0.0 (2026-12-15 — the stable-interface release)"; sdlc.md "Outstanding" note re-anchored to the threat-model Reassessment Record (the formal third-party review remains an open item, honestly stated — no longer framed as a pre-release condition); threat-model Reassessment Record gained a dated 2026-12-15 row (append-only; the 2026-12-08 row keeps its historical text); context.md's A02 answer cites the getting-started deployment guidance instead of the removed notice.
- **Gotchas & Lessons:** (a) context.md §10's "pre-release verification/audit pass" phrasing is generic "before a release" usage, NOT a project-status claim — left alone. (b) gen-changelog.py's RPM output date comes from the run date, not the CHANGELOG section date — running it on release day aligns both. (c) `strings` on the built .so is the quickest confirmation that MODULE_VERSION feeds the wire-visible User-Agent.
- **Verification:** pamed-review, all green: `make lint` exit 0; gcc + clang `EXTRA_CFLAGS=-Werror` zero-warning builds (User-Agent `pam_oidc_device/1.0.0` confirmed in the binary); CMocka 92/92 ×2; `make test-sanitize CC=clang` 92/92. Version-sync grep (`0\.3\.8` across the four sources) empty; pre-release scan clean (only historical records of the removal remain: the dated threat-model rows and the sdlc note documenting the removal); gen-changelog.py emits `* Tue Dec 15 2026 ... - 1.0.0-1` from the rebased CHANGELOG. Tree `make clean`ed.
- **Follow-ups / Open Items:** commit/push and a `v1.0.0` git tag are the user's call (the release commit must include SBOM.spdx.json); CI runs the distro builds + e2e on push.

### 2026-12-15 — Unrecognized-PAM-argument warnings + interface-stability docs

- **Task:** After the interface-stability audit (module args / config schema / return codes), user directed: apply the three doc patches, then implement the warn-on-unrecognized-module-arguments code change and confirm with all Linux gates locally.
- **Decisions & Rationale:** Second-pass warning loop in `pam_sm_authenticate` (`src/pam_module.c`), taken after `active_loglevel` is resolved — a `loglevel=` argument may appear anywhere on the line, so warning inside the parse loop could emit before the operator's level choice is known. Each unrecognized argument and each invalid `loglevel=` value logs one `LOGLEVEL_ERROR`/`LOG_ERR` line naming the argument; the argument is still IGNORED (never fails the auth — an argument intended for another module in the stack must not break a working line), and for `loglevel=` the last valid value still wins. Stateless: pass 2 re-runs the same `strncmp`/`parse_loglevel` classification (pure classifier, so pass 2 is idempotent) rather than buffering per-index flags. Docs shipped as one unit with the code: getting-started §5 module-args reference table + §3 schema-stability note (renames/removals reserved for a major bump; **Upgrade:** notes), §7 override example cross-links §5, testing.md return-code table gained `PAM_SYSTEM_ERR`(4)/`PAM_BUF_ERR`(5) rows and both `PAM_AUTHINFO_UNAVAIL` emission sites. e2e `pam.d-e2e` passes only `loglevel=debug` → sandbox outcome unchanged by construction; CI runs e2e + distro builds on push.
- **Gotchas & Lessons:** (a) The gate container has no syslog listener — proving `pam_syslog` output functionally needs an ad-hoc `/dev/log` capture (a tiny python3 `AF_UNIX SOCK_DGRAM` socket bound at `/dev/log` before running the e2e `pam_driver`); captured every line cleanly. (b) A container-local PAM service file may reference the module by ABSOLUTE path (`auth requisite /work/pam_oidc_device.so …`) — functional smoke needs no `make install`. (c) `parse_loglevel` returns -1 immediately on a NULL out-pointer, so a validity recheck must pass a real dummy pointer.
- **Verification:** Full local gate mirror in pamed-review, all green: `make lint` (clang-format 18.1.3 — `-i` normalized only the new block, dry-run check then clean; clang-tidy, cppcheck, flawfinder, check-scrub) exit 0; `make CC=gcc EXTRA_CFLAGS=-Werror` and `make CC=clang EXTRA_CFLAGS=-Werror` both zero-warning; CMocka 92/92 under both compilers; `make test-sanitize CC=clang EXTRA_CFLAGS=-Werror` 92/92 (ASan+UBSan+LSan, zero findings). Functional smoke (pam_driver + /dev/log capture; ephemeral container-local `/etc/pam.d/pam-arg-smoke`, removed after): `confgi=…`, `loglevel=bogus`, and bare `debug` each warn by name at error priority, then the module proceeds (default-config fallback fails closed, exit 3 = PAM_SERVICE_ERR); the control run (recognized args only) emits no warnings. Tree `make clean`ed afterward (stale-`.o` discipline).
- **Follow-ups / Open Items:** commit/push is the user's call; CI runs the e2e-sandbox and six-distro distro-build jobs on push.

### 2026-12-10 — `use_pkce = true` load-time advisory demoted from INFO to DEBUG (user request; per-login syslog noise)

- **Task:** User asked why the "use_pkce = true: device-flow PKCE is provider-specific…" advisory appeared in syslog on every sshd login. Explained: it is the intentional load-time config advisory (`src/config.c`, load-time PKCE advisories block), gated at `LOGLEVEL_INFO` with default `loglevel = info`, and a PAM stack loads the config once per authentication — so "once per load" repeats per login. It signals no PKCE problem (failures log separate `LOG_ERR` lines). User then directed: log it only at loglevels above info.
- **Decisions & Rationale:** Gated the advisory at `LOGLEVEL_DEBUG` (gate: emit iff `cfg_level >= msg_level`; scale `none(0) < error(1) < info(2) < debug(3) < verbose(4)`) so it surfaces only at `loglevel = debug/verbose`; syslog priority moved `LOG_INFO` → `LOG_DEBUG`, matching the codebase-wide `LOGLEVEL_DEBUG`↔`LOG_DEBUG` pairing (every other debug-gated call site pairs them). Rationale comment added at the site. Sibling `discovery_endpoint`-without-`auto` INFO notice left untouched (user scoped the request to "this PKCE warning"); `auto`-mode discovery-decision logging and all PKCE failure errors unchanged. CHANGELOG: reopened the dev-cycle convention with a fresh `## [Unreleased]` → `### Changed` entry (0.3.8 is released; the 3bbe14c post-release fix had amended [0.3.8] instead).
- **No test/doc changes needed:** no unit test pins the advisory's level (suite runs with `pamh = NULL` → `pam_oauth_log` never logs); e2e sandbox runs `loglevel=debug` in both `pam.d-e2e` and `pam_oidc_device.e2e.conf`, so the advisory still emits there and nothing greps that line; `threat-model.md` and the shipped config's loglevel comments describe levels generically.
- **Verification:** Full CI mirror in pamed-review (gates via `/tmp/gates.log` markers per host recipe): gcc + clang zero-warning builds, CMocka **92/92 ×3** (incl. `make test-sanitize` ASan+UBSan+LSan), `clang-tidy src/*.c -- -Iinclude -D_GNU_SOURCE` exit 0 with 0 errors, container clang-format 18 `--dry-run -Werror` clean (authoritative version per memory.local.md; host 19.1.7 also clean).
- **Follow-ups / Open Items:** commit/push is the user's call; deploying to affected hosts (e.g. cc-login7) requires rebuild + package install there. Optional follow-up if desired: demote the sibling INFO `discovery_endpoint`-without-`auto` notice the same way.

### 2026-12-09 — Review-fix round: null-claim SIGSEGV guards + SBOM KeyError fix (both confirmed bugs from the d4cfb5e deep review)

- **Task:** User approved fixing the two confirmed bugs from the squashed-v0.3.8 deep review before merge: (1) the null-claim SIGSEGV in the new json-c serialization scrubs, (2) the `generate-sbom.py` `versionInfo` KeyError. Plus regression tests that crash pre-fix and pass post-fix.
- **Fix 1 (crash):** guarded the scrub on the JSON object pointer, not the repr — `if (it.val != NULL && value_repr != NULL)` in `src/identity.c` (UserInfo VERBOSE claim dump) and `if (j_claim != NULL) { secure_memzero(...); }` around the scrub in `src/jwt.c` (DEBUG iss/aud/exp/nbf dump). Log lines still print json-c's static `"null"` representation for null claims; the static `.rodata` literal is never handed to `secure_memzero()`. Comments at both sites document the json-c NULL-object/static-literal behavior.
- **Regression tests (both verified crashing pre-fix):** `test_jwt_claim_dump_null_claim` (`"aud":null` JWT through `verify_token_metadata` at LOGLEVEL_DEBUG; also pins that a null `aud` fails the audience check closed with `-1` — `aud_value_matches(NULL, …)` returns 0) and `test_verify_userinfo_identity_null_claim_verbose_dump` (`{"preferred_username":"alice","email":null}` through `verify_userinfo_identity` at LOGLEVEL_VERBOSE; identity check still succeeds). Pre-fix run in pamed-review: both fail with `Segmentation fault(11)` (CMocka forks per test, so the child crash surfaces as a test failure, not a dead runner — convenient for regression pinning). Post-fix: 92/92.
- **Fix 2 (KeyError):** `scripts/generate-sbom.py` — replaced the `entry.pop("versionInfo")` (KeyError: the entry dict never had that key) with only-set-when-known: `if ver != "NOASSERTION": entry["versionInfo"] = ver`, matching `name_only_package`'s omission pattern (SPDX 2.3 `versionInfo` is optional). Verified pre/post with a monkeypatch harness (`distro_package` patched to `("NOASSERTION","NOASSERTION")`): HEAD's script raises `KeyError: 'versionInfo'`; fixed script generates a 35-lib SBOM with all lib packages omitting `versionInfo`. Normal `make sbom` path still green (31 libs resolved).
- **Docs/counts:** test count 90→92 in `docs/developer/review.md`, `docs/developer/sdlc.md`, `.agents/context.md`; CHANGELOG `[0.3.8]` "corrected to 90" → 92; two new Fixed bullets in `[0.3.8]` (crash fix, SBOM KeyError). Historical memory/CHANGELOG entries untouched.
- **Verification:** Full gate set green in pamed-review: gcc + clang `-Werror` builds, 92/92 CMocka ×2, `make test-sanitize` 92/92 (ASan+UBSan+LSan), `make lint` (clang-format 18 + clang-tidy + cppcheck + flawfinder + check-scrub — the S4 scrub rule still passes with the guarded scrubs), `make check-licenses`. Host `make sandbox`: e2e 9/9 through a real PAM stack. Distro-build not re-run locally (CI runs it on push; the src delta is two log-level-gated guards).
- **Follow-ups / Open Items:** commit/push is the user's call (likely fold into the squashed d4cfb5e or a follow-up commit). The review's minor/informational items (trailing newlines on 4 files, "access/refresh tokens" phrasing, §8 journalctl -u recipes, CodeQL opportunity, trivy fixture gap, test strlen+1 nit) remain optional polish, unaddressed by design.

### 2026-12-09 — Deep review of the SQUASHED v0.3.8 (d4cfb5e): merge-blocking null-claim SIGSEGV confirmed by reproduction

- **Task:** /deep-review run on the rebased+squashed branch (single release commit d4cfb5e on v0.3.7; 54 files, +3444/−749, clean tree; squash verified tree-identical to pre-squash 8c6b444). Phase 0 CI parity re-run fresh on d4cfb5e: ALL green (compile-matrix gcc+clang 90/90 ×2, sanitize 90/90, lint ×5, qr-scan-audit + zbarimg, e2e 9/9, license, trivy-selftest 5/5, qrcodegen drift, six-distro mirror). Phase 1: GLM + DeepSeek returned; **Nemotron empty again** (2nd time — no fallback file) → covered in-session. Phase 2 adjudicated in-session (deviation noted: GLM was the crash's source so GLM-adjudicating-its-own is circular; the crash was reproduction-confirmed, stronger than adjudication).
- **HEADLINE — merge-blocking crash (GLM findings 1+2, CONFIRMED by orchestrator reproduction):** the MR's PII-scrub hardening added `secure_memzero()` after two `json_object_to_json_string_ext()` dumps. json-c represents a JSON `null` claim as a **NULL pointer** (`it.val == NULL` under `json_object_object_foreachC`; `json_object_object_get_ex` returns true with `*value == NULL`), and `json_object_to_json_string_ext(NULL, …)` returns the **static `"null"` literal** (verified json-c 0.17 in-container; GLM cross-checked 0.13–0.17). Scrubbing that static literal writes to `.rodata` → **SIGSEGV** inside the calling process (sshd/sudo/login). Reproduced: a `{"email":null}` UserInfo claim at `loglevel=verbose` and a `{"aud":null}` JWT at `verify_jwt_claims=true`+`loglevel=debug` both segfault (exit 139) in a minimal harness mimicking the module's volatile scrub. Crash sites: `src/identity.c:735-745` (UserInfo claim dump, VERBOSE) and `src/jwt.c:305-316` (JWT iss/aud/exp/nbf dump, DEBUG+). **Safe sites confirmed:** `identity.c:530` (group-claim dump) is guarded by `!j_group` at `identity.c:514`; `jwt.c:514` (aud-mismatch) is guarded by `j_aud != NULL` at `jwt.c:506`. Pre-MR code logged `"null"` harmlessly — only the added scrub crashes (regression from this MR). Not covered by tests (no null claim in the verbose test; no e2e verbose scenario) — which is why CI is green. **Fix:** guard the scrub on the object pointer, not the repr (`if (it.val != NULL && value_repr != NULL)` / `if (j_claim != NULL && claim_repr != NULL)`), so the log line still prints `"null"` but the static literal is never scrubbed; add two regression tests (null claim through `verify_userinfo_identity` at VERBOSE; `"aud":null` JWT through `verify_token_metadata` at DEBUG) that crash today and pass after.
- **GLM finding 3 (Medium, CONFIRMED by code reading):** `scripts/generate-sbom.py:365` — `entry.pop("versionInfo")` raises `KeyError` because the `entry` dict (built at :352-363) never contains that key; the environment SBOM (`make sbom`) crashes whenever a linked library resolves to `NOASSERTION` version (e.g. a hand-installed lib not owned by dpkg/rpm). Latent in CI (all six distro images resolve every library → green mirrors), but the RPM `%install` / `build-deb.sh` embed step runs `make sbom`, so packaging breaks on such a host. Fix: `entry.pop("versionInfo", None)` (or only set the key when a version exists).
- **Refuted (false positive):** DeepSeek finding 1 — claimed the `base64url_decode()` scrub length `padded_len + 1` has a "gap." The `out` buffer is `calloc(1, padded_len + 1)` (jwt.c:124); a `padded_len + 1` scrub covers the ENTIRE allocation, and the function has no success-path scrub of `out` at all (it returns `out` for the caller). The failure-path `secure_memzero(out, padded_len)` (:138) leaves a calloc-zero, never-written byte. No residue gap; GLM's "scrub lengths matching allocations" stands.
- **Other candidates triaged (all minor/informational, none merge-relevant):** DeepSeek 2 (aud length reads 0 at loglevel=none — only consumed inside the same gate, harmless); DeepSeek 3 (threat-model §10 "if the module ever stores refresh tokens" is a CORRECT conditional trigger; but review.md:39 / README.md:283 "access/refresh tokens" over-describe — the module handles access_token only, no refresh handling; optional doc polish); DeepSeek 4 (missing trailing newlines: sdlc.md, generate-sbom.py, summarize-trivy-report.py, access-control.md — same class as the C3 fix, cosmetic); DeepSeek 5 (SBOM `VERSION` override vs `head -1` pick — CI uses the default, informational); DeepSeek 6 (§8 recipes `journalctl -u sshd` miss sudo/su/login — minor doc); DeepSeek 7 (no CodeQL/SAST for C — hardening opportunity); DeepSeek 8 (trivy fixtures lack a secrets/`Results:[{}]` case — informational); GLM 4 (test_suite.c:2320 `strlen(access_token)` missing `+1` — test-only nit); GLM 5 (ldd `=> not found` dropped from env SBOM — informational); GLM 6 (markdown table cells unescaped for `|` — cosmetic, report-only).
- **Verification:** crash reproduced in-container (json-c 0.17) with a faithful volatile-scrub mimic; all four `to_json_string_ext` sites read and classified (2 crash / 2 guarded-safe); KeyError confirmed by reading generate-sbom.py:352-367; DeepSeek-1 refutation confirmed by reading jwt.c:95-147. Full CI-parity baseline green on d4cfb5e (Phase 0).
- **Follow-ups / Open Items:** user to decide whether to implement the two confirmed fixes (null-claim scrub guard + regression tests; generate-sbom.py KeyError) before merge; the minor/informational items are optional polish. Standing deferred items unchanged.

### 2026-12-09 — README table of contents added

- **Task:** After the README restructure round, user asked whether the README should carry a TOC. Verdict: yes — the deciding fact is that the README ships inside the RPM/DEB packages (`%doc README.md` in the spec; same list in `build-deb.sh`), where it is read as raw markdown with no rendered outline; 379 lines / 13 top-level sections is also past the jump-navigation threshold. User approved adding it.
- **Decisions & Rationale:** House pattern followed exactly (`## Table of Contents`, `* [` bullets, `---` after the list — as in `docs/getting-started.md` and `docs/jwt-validation.md`). Compact: one line per top-level section (13 entries; the Quickstart steps and the How-It-Works subsections are excluded), placed after the intro and before Use Cases — the position the guides use and the conceptual position of GitHub's own outline. The TOC is hand-maintained by design (the repo deliberately has no Node/markdown tooling), so it is a sync point for future heading changes and reorders; a stale TOC is worse than none.
- **Gotchas & Lessons:** (a) Mechanical anchor verification: GitHub anchor derivation (lowercase, drop punctuation, spaces → hyphens) over code-fence-stripped headings, checked against every internal link target — all 13 resolve. (b) A naive `zip(sections, toc)` completeness check reports false mismatches because the TOC correctly does not list itself — compare `sections[1:]` instead.
- **Verification:** all 13 internal link targets resolve against the generated anchors; the TOC lists every top-level section after itself, in document order; docs-only change — no code gates triggered (full CI runs on push). CHANGELOG: the [0.3.8] restructure bullet extended with the TOC mention.
- **Follow-ups / Open Items:** none.

### 2026-12-09 — README section restructure (review suggestions #1/#2/#4/#5 implemented)

- **Task:** User asked for a README structure review (ordering only, not content). Analysis delivered: the evaluate→deploy→navigate→verify→govern→close arc was sound; four suggestions offered. User directed: implement #1 (relocate the MFA caveat), #2 (fold RFC 8628 background into How It Works), #4 (move Logging & Auditing into the deploy block), #5 (migrate the diagram-annotation bullets to Key Features). Suggestion #3 (Key Features before How It Works) left as-is per the coin-flip assessment.
- **Decisions & Rationale:** New order: intro → Use Cases → **Device Flow Is Not MFA By Itself** (moved to directly follow the Use Cases whose MFA bullet it qualifies; its "See [Use Cases]" reference reworded to "See the [Use Cases] above") → **How It Works** (now two subsections: "The Device Authorization Grant (RFC 8628)" — the folded protocol background, verbatim — and "The Authentication Sequence" — intro line, Figure 1, sample prompt, closing no-passwords line) → **Key Features** → Quickstart → Beyond SSH → **Logging & Auditing** (moved after Beyond SSH, before the Documentation table, leaving the tail a pure governance sequence) → Documentation → Security → Third-Party → Accessibility → EOL → License. #5 migration mapped each diagram bullet to avoid redundancy: **fail-closed validation** → new Key Features bullet (after the JWT bullet); **Enter flushes the prompt** → appended to the existing Sign-In Confirmation bullet (the flush rationale); **clickable sign-in links** → new opt-in bullet (placed next to the QR bullet, both opt-in prompt enhancements); **monotonic-clock polling** → dropped entirely (already covered verbatim by the Standard RFC 8628 Flow bullet). The "Details the diagram does not show:" block is gone; How It Works is now purely the sequence.
- **Gotchas & Lessons:** (a) GitHub anchors derive from heading text, not position — reorderings are link-safe, renames are not; verified the four inbound-anchored headings kept their exact text before editing (#how-it-works from docs/device-flow.md; #beyond-ssh-other-pam-services from docs/device-flow.md + docs/threat-model.md + the README's own Documentation table; #end-of-life--support from docs/packaging.md; #third-party-components--licenses from THIRD_PARTY_NOTICES.md). (b) CHANGELOG precedent: the v0.3.6 "Documentation restructure (end-user focus)" entry (CHANGELOG:1046) established that README reorganizations get CHANGELOG entries — followed with a Changed bullet under [0.3.8].
- **Verification:** new heading map verified (Use Cases → MFA caveat → How It Works with two ### subsections → Key Features → Quickstart → Beyond SSH → Logging & Auditing → Documentation → Security → Third-Party → Accessibility → EOL → License & Community); zero "Details the diagram" leftovers; both internal anchors (#use-cases, #beyond-ssh-other-pam-services) resolve against preserved headings; all four inbound anchors preserved; docs-only change — no code gates triggered (full CI runs on push).
- **Follow-ups / Open Items:** none; suggestion #3 (Key Features before How It Works) deliberately not taken.

### 2026-12-09 — External-review recommendations #3/#4/#6 addressed (docs); #1/#2/#5 confirmed already covered

- **Task:** User forwarded six reviewer recommendations (EOL/EOS language with year/month; maintenance expectations; sole-auth-provider discouragement; libcurl-rebuild question; SBOM steps; local JWT signature verification). Audit verdicts first: **#1** substantially addressed — README End-of-Life & Support section cites the exact U of I resource (109544); the fixed year/month is deliberately omitted per the adjudicated no-date posture (README states the date will be announced when decided). **#2** addressed (README: best-effort, no paid support, maintainer-capacity). **#5** fully addressed (SBOM implemented + documented in three places). User directed: address **#3, #4, #6**.
- **Decisions & Rationale:** **(3) Sole-provider discouragement:** new subsection "Never the Sole Authentication Provider (Break-Glass Path)" in `docs/getting-started.md` §5 (between the Fail-Secure warning and the `pam_succeed_if` guard recommendation) — fail-closed cuts both ways (an IdP outage blocks every login through the stack); keep an independent break-glass path: scope the module to `/etc/pam.d/sshd` and leave the local console stack untouched (module defaults deny uid-0/system-UID accounts, so root at the console never depends on the device flow), or keep a dedicated administrative account outside the module-gated stack; §8 `Device/UserInfo endpoint errors` bursts = availability event, break-glass is the response. The README `required`/`requisite` warning block gained the same point as a second blockquote paragraph. **(4) No-rebuild statement:** new subsection "Runtime Library Security Updates (No Rebuild Required)" in `docs/packaging.md` after the dependency horizons — dynamic linking means a distro security update (e.g. a critical libcurl fix) is picked up at the next authentication with no rebuild or re-link; supported distros backport fixes without soname/ABI changes, and a soname change arrives only with a new distro release (covered by the build-and-test matrix). README "Dependencies to watch" gained the matching sentence with a horizons link. **(6) Local JWT verification:** the recommendation as written (enable local *signature* verification) conflicts with the adjudicated claims-only design, so it was addressed in the design-consistent form: a `[!TIP]` callout at the top of `docs/jwt-validation.md` recommending `verify_jwt_claims` (off by default) wherever token substitution is a realistic threat — enabling it (with `issuer` + `audience`, required together) turns on the local `exp`/`nbf`/`iss`/`aud` pre-flight **and** the JWT-`sub` vs UserInfo-`sub` consistency check, the module's one meaningful token-substitution defense — while explicitly stating it stays claims-only with signature enforcement at the provider's UserInfo endpoint; README Key Features gained the matching bullet linking the JWT validation guide. CHANGELOG `[0.3.8]` "Operator and lifecycle documentation" bullet extended with the three additions (unreleased section; the CODE_RISK past-tense mention in that bullet left untouched per the standing adjudication).
- **Gotchas & Lessons:** (a) Typo'd an anchor in the packaging.md edit (`#software-bill-of-materials-sbm` — missing the "o"); caught immediately by grep-verifying all new anchors after the edit — always grep-verify anchors/links right after doc edits. Correct: `#software-bill-of-materials-sbom` (README:263 already used it).
- **Verification:** docs-only changes — no code gates triggered (no src/tests changes; full CI including the six distro jobs runs on push). All changed regions read back; every new link/anchor grep-verified (`access-control.md` relative link, `#important-security-clarification`, `#software-bill-of-materials-sbom`, `#supported-distributions--end-of-life-dates`, `#upstream-dependency-horizons`); heading hierarchy (### under ##) and descriptive link text consistent with the docs' accessibility conventions; `[!TIP]` matches the existing `[!WARNING]` GitHub-alert usage.
- **Follow-ups / Open Items:** none new; standing deferred items unchanged (OOM-path test coverage, poll_for_access_token CC, verify_token_metadata cleanup refactor).

### 2026-12-09 — Deep-review fix round: five adjudicated chore/docs fixes (C1-C3, C5, C6)

- **Task:** User approved the five fix-now findings from the /deep-review adjudication; implemented all five in one chore/docs changeset.
- **Decisions & Rationale:** (1) **C1** README.md + docs/packaging.md: corrected the OpenSSL distribution claim — RHEL 9.7 (Nov 2025) rebased Rocky 9's OpenSSL to the 3.5 line (erratum RHBA-2025:20537), so current Rocky 9 minors ship 3.5; only Rocky 8 (1.1.1 line, upstream-EOL Sept 2023, vendor-patched until its own EOL) matches the old "Rocky 8/9 ship older lines (1.1.1/3.0.x)" wording. **Append-only correction of the 2026-12-09 EOL research round's premise** — that premise was stale for Rocky 9; the adjudicated posture (no fixed EOL date; OpenSSL 3.5 LTS 2030-04-08 as the watch item) stands unchanged, and Rocky 9 joining the 3.5 line strengthens the watch item. (2) **C2** docs/developer/review.md:19: added `jwt.c` to the device_flow.h consumer list (this MR added the include; the header's own comment was already updated, review.md was not). (3) **C3** .github/workflows/security-scan.yml: added the missing trailing newline (file is new in this MR — no history concern). (4) **C5** packaging/build-deb.sh: the EXIT trap now also removes ERRF — `trap 'rm -rf "$FAKESRC"; rm -f "${ERRF:-}"' EXIT` — because bash runs the EXIT trap on SIGINT/SIGTERM (adjudicator empirically confirmed), so an interrupted `make deb` previously leaked the diagnostics tmpfile; the `:-` default keeps the expansion defined under `set -u` for exits before ERRF is assigned; the three manual `rm -f "$ERRF"` sites stay (idempotent, minimal churn). (5) **C6** scripts/audit-dependency-graph.py: the licenses shape check now fails closed on a list holding non-dict entries too (previously `["MIT"]` filtered down to empty lic_objs → no failure recorded, contradicting the script's own fail-closed design promise; the gate is inert today — no manifest, API-token-gated).
- **Gotchas & Lessons:** none new this round — the earlier lessons (validate generated mirror scripts with stubbed dry-runs; mirrors must exclude ignored in-tree objects) were applied and the fix verification was uneventful.
- **Verification:** `bash -n` (build-deb.sh) + `python3 -m py_compile` (audit-dependency-graph.py) green; C6 behavioral: malformed payload (`licenses: ["MIT"]`) now fails closed (exit 1, "unparseable 'licenses' payload"), valid control passes (exit 0, MIT recognized via key); C5 trap behavioral: fires cleanly under `set -u` with ERRF unset, removes the file when set; C3 verified via `od -c` (`3 0 \n` at EOF); README/packaging.md reflows re-read for grammar and wrap; repo grep confirmed no other stale "older lines (1.1.1/3.0.x)" claims (the only remaining "Rocky 8/9" mentions are correct `make rpm` distro lists). End-to-end: debian-13 distro mirror re-run green with the modified build-deb.sh (`make deb` + package install + layout + embedded-SBOM verify inside the container). No C changes, so the heavy gate set is not re-triggered per the adjudication; the full CI (incl. all six distro jobs) runs on push.
- **Follow-ups / Open Items:** C7 (prompt docblock reflow) deferred as adjudicated; known deferred items unchanged (OOM-path test coverage, poll_for_access_token CC, verify_token_metadata cleanup refactor).

### 2026-12-09 — /deep-review (v2 command) first full run: CI parity + 3 reviewer passes + GLM adjudication; verdict merge-ready

- **Task:** First run of the updated `/deep-review` command (two-stage routing: cheap orchestrator + 3 reviewer subagents + one GLM adjudication pass). Scope: merge-base `281b6f1` (v0.3.7) → HEAD `740a8d9`, 4 commits (9ef3190 squash, cc8b131, efea238, 740a8d9), 54 files, +3273/−691, clean tree.
- **Phase 0 CI parity (new template rule — enumerate jobs from `.github/workflows/*.yml`, never from habit):** every locally-reproducible job mirrored GREEN in docker: compile-matrix (gcc+clang `-Werror`, 90/90 CMocka ×2), sanitize 90/90, lint.yml ×5 (confirmed `scripts/lint.sh` mirrors the CI clang-format command verbatim incl. the `tests/*.c` glob), qr-scan-audit (standalone harness build + zbarimg decode both styles), e2e-sandbox 9/9, license-compliance, trivy-selftest 5/5 fixtures, qrcodegen drift (pins current, upstream freshness via GitHub API), and distro-build ×6 (EL8/EL9/EL10 + Leap 16.0 RPM, Debian 13 + Ubuntu 26.04 DEB, each with package install + layout + embedded-SBOM verify). NOT reproducible (recorded, not failures): dependency-graph-audit (needs GitHub API token) and trivy-image-scan (schedule-only base-image scan; its PR-time leg is the selftest).
- **Gotchas & Lessons:** (a) The six-distro mirror first failed EL8/EL9 — NOT a code defect: the pamed-review container's gate runs left in-tree `src/*.o` (compiled against ubuntu:24.04 glibc 2.39, which has `__isoc23_strtol`) in the host tree; my mirror copied the working tree (excluding `build/` + `.git` but NOT the git-ignored `src/*.o`), so "make: Nothing to be done" linked stale objects against EL8/EL9's older glibc (2.28/2.34, no `__isoc23_strtol`). Fix: mirrors must `rm` the ignored objects + `make clean` after install (CI checks out fresh). EL10/Debian/Ubuntu/SUSE passed because their glibcs have the symbol. Host tree cleaned afterward. (b) A `write_inner` arg-order bug (`$2` vs `$4` for the install block) — always validate generated inner scripts with a stubbed dry-run before launching. (c) zbarimg in the gate container prints harmless dbus noise but decodes fine.
- **Phase 1:** GLM (3 doc findings) + DeepSeek (5 Low + 4 Info) returned; **Nemotron came back EMPTY** (no text, no fallback file) → performed that perspective in-session per the template (no retry). The in-session pass verified candidates and surfaced C9/C10 (CHANGELOG + threat-model references to `CODE_RISK_DISCUSSION.md`).
- **Phase 2 adjudication (@review-glm): 6 survive, 4 refuted. Verdict MERGE-READY: YES — no bugs/regressions survived; every surviving finding is doc-accuracy or packaging/script hardening, NONE touches C.** SURVIVE (fix-now, one ~15-line chore/docs commit): **C1** Rocky 9 OpenSSL claim stale — README.md:358-361 + docs/packaging.md:42 say "Rocky 8/9 ship older lines (1.1.1/3.0.x) whose upstream support has already ended", but RHEL 9.7 (Nov 2025) rebased OpenSSL to 3.5 (RHBA-2025:20537; Rocky 9.8 carries openssl-3.5.8) so only Rocky 8 (1.1.1k) matches; reword to split Rocky 8 from Rocky 9 current minors + append a memory correction (the no-date EOL posture and OpenSSL 3.5 LTS watch item stand — Rocky 9 joining 3.5 strengthens the watch item). **C2** review.md:19 omits jwt.c as a device_flow.h consumer (jwt.c:21 includes it; the header's own comment was updated, review.md wasn't). **C3** security-scan.yml missing trailing newline (file is new in this MR — one-byte fix, no history concern). **C5** build-deb.sh ERRF tmpfile leaks on interrupt — the EXIT trap (:124) only removes FAKESRC; ERRF (:130) is cleaned manually at 3 exits; bash empirically runs the EXIT trap on SIGINT/SIGTERM, so a cancelled `make deb` leaks it; fix `trap 'rm -rf "$FAKESRC"; rm -f "${ERRF:-}"' EXIT`. **C6** audit-dependency-graph.py fail-closed gap: a list of non-dicts (`["MIT"]`) yields empty lic_objs → no failure, contradicting the script's own fail-closed promise (inert today — no manifest, API-token-gated). C7 (prompt docblock awkward reflow) = defer/optional. REFUTE: **C4** (cc8b131 "test snprintf bounds" claim — FALSE: `git show cc8b131 --stat` lists tests/test_suite.c | 18, hunk at :2232 does exactly what the message says); **C8** (qr.c out_len==1 1-byte NUL — MOOT: `qr_append_line` reserves +2 bytes so `out[out_pos]='\0'` is always in-bounds, and at out_len==1 the first append fails before line 215); **C9/C10** (REFUTED as already-adjudicated — AND a premise correction: `CODE_RISK_DISCUSSION.md` never exists in the final history; created+removed within the squashed cycle, `git log -- <file>` empty, absent at merge-base AND HEAD; memory.md records the user's deliberate decision to KEEP the past-tense historical mentions in CHANGELOG [0.3.8] + the threat-model Reassessment Record).
- **Orchestrator self-correction:** my in-session C9/C10 candidates were WRONG — the adjudicator caught that I flagged "reference to removed file" without first checking memory.md for a prior adjudication of that exact file. Lesson: before flagging a removed-file reference, grep `.agents/memory.md` for a recorded decision on it.
- **Verification:** full CI-parity baseline green at exact HEAD (above); adjudication verified each surviving finding against the tree with file:line + quoted evidence; C5's trap-on-signal behavior empirically confirmed; no C code changes among the fixes, so the fix gates are light (bash -n, python syntax, yamllint, docs) — the heavy gate re-run is not triggered.
- **Follow-ups / Open Items:** user to decide on the five fix-now items (C1, C2, C3, C5, C6) — if approved, one chore/docs commit; C7 + the known deferred items (OOM test coverage, poll_for_access_token CC, verify_token_metadata cleanup refactor) stay deferred.

### 2026-12-09 — CI regression fix: qr-scan-audit link broken by QR-path scrub hardening

- **Task:** User reported the Independent QR Scan Verification (zbar) CI job failing to build after efea238: `undefined reference to 'secure_memzero'` from `qr_encode_uri` and `qr_render_verification_code`.
- **Root cause:** The QR-path scrub hardening added `secure_memzero()` calls to `src/qr.c`, creating a new module dependency (defined in `src/config.c`). The qr-scan-audit job builds a standalone harness (`tests/qr_scan/qr_render_check.c` + `src/qr.c` + the vendored encoder ONLY) that deliberately supplies qr.c's module functions locally (`pam_oauth_log` as an stderr sink) to stay free of PAM/curl/json-c linkage — the new symbol had no provider. Verified this is the ONLY standalone link of `src/qr.c` in the repo (all Makefile targets and the fuzz builds link the full module, config.c included), so the breakage surface is exactly one job.
- **Decisions & Rationale:** Fixed harness-side, not workflow-side: added a faithful local copy of `secure_memzero` beside the `pam_oauth_log` sink in `tests/qr_scan/qr_render_check.c`, per the harness's documented pattern ("supplies the module functions qr.c calls"). Rejected alternatives: linking `src/config.c` into the job (pulls ~900 lines of config parsing into a minimal independent harness and widens the future breakage surface to config.c's dependencies) and moving `secure_memzero` to its own TU (module restructuring late in the MR; heavyweight per the add-c-module skill). The workflow build line is unchanged (workflow edits are ask-first). The copy carries a keep-in-sync-with-`src/config.c` comment; signature drift is caught at compile time via the shared header both TUs compile against. No CHANGELOG entry (internal test-harness fix).
- **Gotchas & Lessons:** (a) Before adding a call to any module function from a file that is compiled standalone somewhere, grep the standalone build sets first (`grep -rn "src/qr.c" Makefile .github/workflows tests/`) — the qr-scan-audit harness is the repo's one standalone-compile exception and it broke exactly this way. (b) `zbarimg` in the gate container prints dbus "Connection Error" noise (no system bus) but decodes files fine — do not mistake the noise for failure. (c) `zbar-tools` now installs into the pamed-review container, so the full zbar decode leg can be replicated locally in the future.
- **Verification:** Reproduced the CI failure in pamed-review with the exact build command (identical undefined-reference errors), then: the exact CI command builds green with `-Wall -Wextra -Werror`; `clang-format --dry-run -Werror` clean on the harness; art output (UTF-8 art, ASCII art, stdout summary) byte-identical to a cc8b131 (pre-breakage) build using the CI's URI and scale 3 — the scrub is render-behavior-preserving; full CI leg replicated: `art2png.py` rasterization + `zbarimg --quiet --raw` decodes BOTH styles back to the exact URI.

### 2026-12-09 — Deep-review finding 1 fixed: QR-path credential buffers scrubbed; findings 2–3 documented

- **Task:** User accepted the deep-review synthesis: fix finding 1 (QR-path credential buffers never scrubbed) and make sure findings 2–3 are documented.
- **Decisions & Rationale:** (1) `qr_encode_uri` (src/qr.c): `temp` (encoder codeword scratch) scrubbed immediately after `qrcodegen_encodeText()` — one call site covers both exits; `qrdata` is caller-owned, scrubbed by the caller. `qr_render_verification_code`: restructured to the house goto-cleanup pattern; `qrdata` (packed grid encoding the complete verification URI, user code embedded) scrubbed on all three post-encode exits (including failure paths where the encoder may have written a partial grid). `present_signin_prompt` (src/message.c): `qr_buf` hoisted to function scope beside `prompt_buf` and both scrubbed at the single-exit cleanup label — the rendered art is machine-decodable back to the URI (the CI qr-scan-audit job proves it). `qr_render_matrix`'s per-row `line` buffer deliberately left unscrubbed with a comment documenting the threshold judgment (a single row is not independently decodable — unlike message.c's prompt-line scratch, where one line can hold the whole credential). S2_ANCHORS in `scripts/check-memory-scrubbing.sh` extended with `qr_buf qrdata temp` (mirrors the `prompt_buf` stack-buffer precedent; names verified collision-free in src/). (2) Finding 2 documented in code: the `if (pamh)` guard comment now states it is unreachable in practice (the PAM_TEXT_INFO delivery above already required a usable pamh), kept purely as defense-in-depth, removable as a zero-behavior-change simplification. (3) Finding 3 documented in `scripts/generate-sbom.py`: the static documentNamespace is deliberately deterministic (stable across regenerations; trade-off = two generations of the same version share a namespace, differing only in `created`); the comment says to append the created date if uniqueness is ever required. CHANGELOG: new Fixed bullet under [0.3.8] (QR-rendered verification URIs no longer linger in process memory).
- **Gotchas & Lessons:** (a) Almost commented out `S2_ANCHORS` with a stray `# ` prefix in an edit — caught and fixed immediately; always re-read a one-line config edit. (b) Edit anchors after `clang-format -i` runs must match the reflowed wrapping (the qr_render_verification_code call reflowed when the inner declaration was removed).
- **Verification:** host `bash -n` + `make check-scrub` green with the extended anchors; files pre-formatted with the container's clang-format 18 before the gate run. Full gate set green in pamed-review: gcc + clang `-Werror` builds, 90/90 CMocka under both compilers, `make test-sanitize` 90/90 (ASan/UBSan/LSan), `make lint` (clang-format 18 + clang-tidy + cppcheck + flawfinder + check-scrub with the extended S2 anchors), `make check-licenses`. e2e sandbox (`make sandbox`): all 9 scenarios pass. QR-path note: the e2e scenarios do NOT enable QR (run_e2e.sh has no qr references), but the QR changes have direct unit coverage on every exit path — test_qr_render_verification_code (22+ assertions incl. all failure paths through the new goto cleanup), test_qr_encode_uri (temp scrub, both exits), the both-styles/both-EC-levels full-art round-trip test, and test_present_signin_prompt_clickable_url_rendering (the hoisted qr_buf scrub runs on every present_signin_prompt path) — all under both compilers and the sanitizer run. No CHANGELOG conflicts; new Fixed bullet added under [0.3.8].
- **Follow-ups / Open Items:** none beyond the standing deferred items (OOM test coverage, poll_for_access_token CC, verify_token_metadata cleanup refactor).

### 2026-12-09 — Deep review round (subagent budget exhausted; three-pass in-conversation fallback); QR-path scrub gap found

- **Task:** User requested a comprehensive review with independent passes delegated to review-glm / review-nemotron / review-deepseek. All three subagent launches died immediately with "Coin budget exhausted"; user said "resume the deep-review". Fell back to the original instruction's alternate path: three clearly-labeled perspective passes performed in-conversation (deep security/C; protocol/tests; packaging/CI/docs), then synthesis.
- **Scope:** v0.3.7..HEAD (9ef3190 squashed v0.3.8 release + cc8b131 review fixes; 53 files, +3208/−720) plus the uncommitted present_signin_prompt refactor.
- **Findings (synthesized, deduplicated, verified against code):** (1) MEDIUM/High-confidence: **QR-path credential buffers never scrubbed** — `qrdata` (qr.c:225, packed module grid encoding the full verification URI incl. embedded user code), `temp` (qr.c:74, encoder codeword scratch), and `qr_buf` (message.c:386, rendered art that the CI qr-scan-audit job proves is machine-decodable back to the URI) — while `prompt_buf` holding the identical material as plain text is scrubbed on every exit path, and message.c even scrubs its OSC 8 scratch buffers. A §4.1-discipline consistency gap, not a lexical-gate violation (S1/S2 anchor lists do not include these). Fix: goto-cleanup scrubs in qr_render_verification_code/qr_encode_uri + hoist qr_buf to function scope and scrub it at present_signin_prompt's cleanup label. `qr_render_matrix`'s per-row `line` buffer is a scoping judgment (a single row is not independently decodable). (2) LOW/High: the `if (pamh)` Step 4c guard is unreachable as protection (unguarded pam_prompt immediately above) — adjudicated intentional, comment added this session; removal = zero-behavior-change simplification, deferred. (3) LOW/Medium: static-SBOM documentNamespace is deterministic across regenerations (only `created` changes) — SPDX namespace-uniqueness trade-off, deliberate; add the date to the namespace if it ever matters. (4) Informational, known-open from 2026-12-08: OOM-path test coverage; poll_for_access_token CC + verify_token_metadata cleanup refactors.
- **Verified sound:** the PII scrub hardening (all four gaps closed; pam_oauth_will_log mirrors the emission condition exactly; S4 gating + immediate scrubs), base64url scrub lengths (padded_len + 1 matches allocs), write_callback overflow guards, deny-precedence docs + regression tests, Entra authorization_declined mapping (tested), clickable_url auto removal (fail-closed config rejection), the uncommitted prompt refactor (gates + 9/9 e2e green), SBOM generation/embedding (six-distro mirrors, drift check, Trivy parse), packaging (tarball self-contained, umask-proof deb), CI (SHA pins, least privilege, artifact slugs, sbom-before-package ordering), docs (EOL section, dependency horizons, context §10.5, WCAG conventions).
- **Verification:** all findings verified against the code directly (grep/read evidence above); no speculative findings included. Full gate set + e2e sandbox already green this session on the exact reviewed tree (message.c refactor round).
- **Follow-ups / Open Items:** Finding 1 fix offered to the user (qr_buf/qrdata/temp scrubs + gates re-run); findings 2–3 deferred pending user call.

### 2026-12-09 — Lower-priority review findings: present_signin_prompt flattened (goto cleanup)

- **Task:** User-directed lower-priority findings: (1) flatten the deep if/else nesting in `present_signin_prompt()` (src/message.c) while preserving the prompt_buf scrub, (2) the `aud_repr` scrub vs `j_aud` lifetime in `verify_token_metadata()` (src/jwt.c), (3) workflow action SHA-pinning hygiene.
- **Decisions & Rationale:** (1) Refactored to the house `goto cleanup` pattern: render failure, prompt-delivery failure, and PAM_ABORT now exit early; the single-exit `secure_memzero(prompt_buf, sizeof(prompt_buf))` scrub is preserved; max if-depth drops from 5 to 3 (the Step 4c chain from 4–5 to 2); the old `retval = PAM_SUCCESS` assignments in else tails are gone (retval is initialized to PAM_SUCCESS and stays so on the fall-through path). The `if (pamh)` guard around the Step 4c flush was **kept** per the reviewer's adjudication (pam_prompt requires a non-NULL pamh, unlike the NULL-safe pam_oauth_log) and now carries the explanatory comment it previously lacked. Observation surfaced but deliberately not acted on: the guard is effectively unreachable as protection — the PAM_TEXT_INFO delivery immediately above calls `pam_prompt(pamh, ...)` unguarded, so reaching Step 4c already implies a usable pamh (production caller `pam_sm_authenticate` always receives a valid handle; all test call sites use `pam_start()`); removing it would be a zero-behavior-change simplification if the maintainer prefers. (2) `aud_repr`: verified the reviewer's confirmation — NULL-checked capture, strlen-based length, immediate `secure_memzero((void *)aud_repr, aud_received_len + 1)`; satisfies S4; no change. (3) Workflow pins verified (checkout@3d3c42e5 # v7.0.1, upload-artifact@cf430e030ddb # v7.0.2, workflow-level `permissions: contents: read`, IMAGE via `env:`) — good hygiene, no change.
- **Gotchas & Lessons:** (a) After de-nesting, clang-format 18 wants different continuation wrapping in the relocated blocks (three violations in the QR block at the shallower indentation) — run `clang-format -i` in the container (v18, matches CI) after any indentation-changing refactor. (b) The first gate run failed ONLY on clang-format; tidy/cppcheck/flawfinder/scrub/builds/tests/sanitize were already green — but the full set was re-run for a clean single-run record.
- **Verification:** Full gate set green in pamed-review after the format fix: gcc + clang `-Werror` builds, 90/90 CMocka under both compilers, `make test-sanitize` 90/90 (ASan/UBSan/LSan), `make lint` (clang-format 18 + clang-tidy + cppcheck + flawfinder + check-scrub), `make check-licenses`. e2e sandbox (`make sandbox`): all 9 scenarios pass with the refactored prompt flow (delivery, Enter flush, denial notices, fail-closed paths) through a real PAM stack against the HTTPS mock IdP. Distro-build not re-run locally (behavior-preserving src change; CI runs it on push). No CHANGELOG entry (internal, behavior-preserving refactor).
- **Follow-ups / Open Items:** Optional maintainer call: remove the `if (pamh)` guard at Step 4c entirely (provably unreachable as protection given the unguarded pam_prompt above it); deferred to keep the reviewer-adjudicated structure.

### 2026-12-09 — Review findings addressed: test snprintf bounds, S4 gate scope docs, SBOM timestamp consistency

- **Task:** User-directed review findings: (1) unchecked `snprintf` in `test_secure_zero_json_tree_depth_bound` (plus a `generate-sbom.py` subprocess-safety point the reviewer themselves concluded was safe), (2) the S4 scrub-gate check being purely lexical, (3) version alignment across the six sources + the SBOM `created` timestamp (2026-12-08) lagging the CHANGELOG `[0.3.8] - 2026-12-09` date.
- **Decisions & Rationale:** (1a) Test fix: every `snprintf` return is now bounds-checked before advancing the write offset (`assert_true(w > 0 && (size_t)w < sizeof(deep) - off)`), which also removed the `(void)off;` suppression. (1b) `generate-sbom.py` got NO change — verified the reviewer's safe conclusion: list-args `subprocess.run` (no shell), and `realpath()` on a dangling symlink returns the target while both package lookups fail cleanly to `("NOASSERTION", "NOASSERTION")`. (2) Documented rather than re-grepped: the script header's Known Limitations now covers S4 (single-line `identifier = json_object_to_json_string_ext(` captures only; multi-line assignments and struct-field/indirect captures like `ctx->repr = ...` out of scope), and the `.agents/context.md` §10.1 security-audit prompt now lists S4's lexical scope beside S3's so future C reviews check those forms manually. (3) All six version sources verified at 0.3.8 (`metadata.h`, Makefile, spec, `gen-changelog.py`, `SBOM.spdx.json` versionInfo, `context.md`); `SBOM.spdx.json` regenerated — timestamp-only diff (`created`: 2026-12-08T22:25:56Z to 2026-12-09T14:41:21Z), now matching the CHANGELOG release date; the release procedure (`docs/developer/sdlc.md` §5 step 5 + the release-bump skill step 8) now instructs re-running `make sbom-static` as the final content step whenever the release date moves after the SBOM was generated.
- **Gotchas & Lessons:** (a) Edit-tool anchors: ordered-list items in sdlc.md start at column 0 — the read output's line-number prefix suggested a leading space that is not in the file; verify with `sed -n | cat -et` when an anchor unexpectedly fails. (b) `make sbom-static` is host-safe on macOS (static mode reads only metadata.h, the provenance pins, and the spec — no ldd/dpkg).
- **Verification:** Full gate set green in `pamed-review`: gcc + clang `-Werror` builds, 90/90 CMocka under both compilers, `make test-sanitize` 90/90 (ASan/UBSan/LSan), `make lint` (clang-format 18 — the edited test is format-clean — + clang-tidy + cppcheck + flawfinder + check-scrub), `make check-licenses`; host: `bash -n` + `make check-scrub`; digest-pinned Trivy parses the regenerated SBOM (`spdx-json`). e2e-sandbox/distro-build not re-run — no `src/` or packaging changes (tests, scripts, docs, SBOM metadata only). No CHANGELOG entry: nothing user-observable (test robustness, gate documentation, SBOM generation metadata, procedure note).
- **Follow-ups / Open Items:** none — all three findings closed.

### 2026-12-09 — CHANGELOG rebased: post-0.3.8-cut changes folded into [0.3.8] - 2026-12-09

- **Task:** User directed a CHANGELOG.md rebase — all current changes listed under version 0.3.8 with today's date.
- **Decisions & Rationale:** `## [Unreleased]` → `## [0.3.8] - 2026-12-09` (re-dated from the 2026-12-08 cut date — 0.3.8 was never tagged, so the release simply completes today), leaving no empty `[Unreleased]` behind (repo convention; the v0.3.7 tag shows the same pattern). The three `[Unreleased]` bullets (SPDX SBOM + make targets; SBOM embedded in the RPM/DEB payloads; README End-of-Life & Support section) moved verbatim into 0.3.8's `### Added` subsection after the two existing bullets. **No version bump** — 0.3.8 is already the current version across all five synced sources; this is a pure CHANGELOG reorganization. The CODE_RISK_DISCUSSION.md removal (d87e460) deliberately got NO bullet: it is an internal docs/agent-context change, consistent with the repo's "notable, user-observable" CHANGELOG triage convention (the 2026-12-08 triage explicitly excluded the CODE_RISK artifact), and the doc was created and removed within the same release cycle (net effect on the release: nothing). The existing 0.3.8 "Operator and lifecycle documentation" bullet keeps its past-tense mention of CODE_RISK_DISCUSSION.md (a true historical statement; the file's deletion is covered by the append-only memory record, not the user-facing changelog).
- **Gotchas & Lessons:** edit-tool anchors must match indentation exactly — the moved-bullet anchor needed two leading spaces (bullet continuation style), not three; verify with `awk 'match($0, /^ */)'` when an anchor mysteriously fails.
- **Verification:** `gen-changelog.py` now emits a single `* Wed Dec 09 2026 … - 0.3.8-1` entry with all five Added bullets (158 total bullet lines across all versions); each moved bullet appears exactly once; zero "Unreleased" occurrences remain; 0.3.7 and earlier sections untouched; seam before `### Fixed` clean.
- **Follow-ups / Open Items:** The `v0.3.8` tag is still deliberately NOT created (standing user choice from the 2026-12-08 cut) — tagging + any GitHub Release remain separate future steps. If the maintainer ever wants the CODE_RISK removal recorded user-facing, it would belong under 0.3.8 `### Removed` (one line) — not done by default per the convention above.

### 2026-12-09 — CODE_RISK_DISCUSSION.md removed; question baseline refactored into agent context

- **Task:** User directed (1) removing `CODE_RISK_DISCUSSION.md` (the 631-line OWASP A01–A10:2025 Q&A doc, active 2026-12-07..09) and (2) refactoring "some of the questions" from the source page (https://answers.uillinois.edu/illinois/106153, UIUC Tech Services "Cybersecurity, Code Risk Discussion Questions", created 2020-09-24, updated 2026-10-02) into agent context or memory.
- **Decisions & Rationale:** Questions went to **`.agents/context.md` §10.5 "Code Risk Discussion Question Baseline"** (new subsection under §10 Specialized Review Workflows; §10 intro amended to note 10.5 is a baseline, not an audit pass) — the functional home, since the UIUC Cybersecurity team opens code-review requests (securitysupport@illinois.edu) with these questions. Content: verbatim applicable questions grouped by OWASP category, each with a compact answer-location pointer to the living documents (threat-model sections, docs guides, gates, packaging spec); the N/A framing preserved (native C PAM module, not a web app — no HTTP endpoints/DB/HTML; web-specific questions N/A with equivalents named; the two external input sources: root-owned config + IdP JSON, user supplies only Enter); provenance note (source page re-verified 2026-12-09; the Q&A doc removed because its answers duplicated living docs and went stale by design). The **answers were deliberately not preserved** — they duplicated `docs/threat-model.md`, the operator guides, the CI gates, and memory entries (snapshot staleness was the removal rationale); the still-open item (formal third-party security review) stays tracked by the threat-model Reassessment Record + README pre-release warning. `docs/developer/sdlc.md`'s live pointer repointed to the §10.5 anchor (anchor: `#105-code-risk-discussion-question-baseline`). Historical references left untouched per the repo's append-only convention: the CHANGELOG `[0.3.8]` "Operator and lifecycle documentation" entry, the threat-model Reassessment Record row (2026-12-08), and past memory entries — they record what happened, and the filename was incidental to those events.
- **Gotchas & Lessons:** When deleting a doc that other docs reference, split references into *live pointers* (must be repointed — only sdlc.md had one) and *historical records* (leave untouched per convention; CHANGELOG release entries, log rows, memory entries). The question-baseline refactor pattern (verbatim questions + answer-location pointers, no answers) keeps a review asset durable without recreating snapshot drift.
- **Verification:** Source page 106153 fetched and re-verified 2026-12-09 (question set matches the baseline; page metadata: created 2020-09-24, updated 2026-10-02). `git rm` done; repo grep confirms no *live* reference to CODE_RISK_DISCUSSION.md remains (only the three intentional historical mentions: CHANGELOG [0.3.8], threat-model Reassessment Record row, memory entries — plus the new §10.5 provenance note and the sdlc.md retirement note, both of which name the file in past tense). §10.5 anchor computed per GitHub's algorithm and linked from sdlc.md.
- **Follow-ups / Open Items:** The formal third-party security review remains the only open CODE_RISK-era item (organizational; tracked in threat-model Reassessment Record + README pre-release warning). If a future formal review wants the full historical Q&A, it is recoverable from git history (the doc lived in the tree through the commit before this removal).

### 2026-12-09 — README End-of-Life & Support section (UIUC Tech Services guidance doc 109544)

- **Task:** User asked for an End-of-Life README section drafted from https://answers.uillinois.edu/illinois/109544 (UIUC Technology Services "Cybersecurity, End-of-life README Language for Open-Source Tools"; created 2021-03-05, updated 2026-07-07). Presented the draft plus candidate concrete EOL dates derived from dependency EOLs; user decided: **no fixed end date (announce later), but list/reference the OpenSSL 3.5 LTS EOL as the dependency to watch.**
- **Decisions & Rationale:** Section inserted before "License & Community"; follows the guidance checklist (one-line product intro, maintenance team + best-effort commitment, End-of-Life vs End-of-Support definitions with End-of-Support never earlier than EOL, limiting dependencies, successor/migration path) and cites IT-07 + IT-08 — **IT13.2 deliberately omitted** (Web Application Security Standard; this is a PAM module, not a web app). Dependency-date research (verified 2026-12-09): OpenSSL is the only core runtime dependency with fixed horizons — 3.5 LTS until **2030-04-08** (openssl.org/policies/releasestrat.html; 3.0 and 1.1.1 already upstream-EOL: 2026-09-07 / 2023-09-11); cURL has no fixed EOL (single rolling branch, ~8-week releases, no LTS — daniel.haxx.se 2024-06-27 post); Linux-PAM and json-c publish no EOL schedules (distro-governed). Distro matrix dates stay in the packaging.md table (single source of truth); Rocky 8/9 ship already-upstream-EOL OpenSSL lines (1.1.1 / 3.0.x), vendor-backported until their distro EOLs — the section states this as the context for why 3.5 is the watch item. Candidates considered: 2027-10-31 (Leap 16.0 horizon, literal nearest-dependency reading), 2029-05-31 (Rocky 8, earliest fixed matrix date), 2030-04-08 (OpenSSL 3.5 LTS), 2030-06-30 (Debian 13 LTS), 2031-05-31 (Ubuntu 26.04), 2032-05-31 (Rocky 9) — user chose the no-date option with the OpenSSL watch item.
- **Gotchas & Lessons:** (a) The Leap 16.0 release-notes boilerplate "fully maintained until 31 Jul 2034" resurfaced in search results — the repo already adjudicated this conflict on 2026-12-08 (en.opensuse.org/Lifetime: successor-based, ~Oct 2027 horizon; see the CODE_RISK entry) — do not re-litigate without new evidence. (b) A literal application of the guidance's "no later than the nearest dependency EOL" rule yields absurd answers here (OpenSSL 3.0's EOL is already past; the distro matrix is retire-and-replace, not static) — the README handles this by committing to announce a date when decided, with OpenSSL 3.5 LTS as the tracked anchor and a re-declaration trigger ("when that date approaches, or when upstream announces a successor LTS"; OpenSSL's published cadence: LTS every odd April from 3.5, major 5.0 in Oct 2027).
- **Verification:** openssl.org release-strategy page fetched and quoted (3.5 LTS 2030-04-08; 3.0/1.1.1 unsupported; LTS cadence); the guidance page fetched twice (content consistent); packaging.md anchor algorithm verified (`#supported-distributions--end-of-life-dates`); section read back post-insert; WCAG prose rules honored (no ≠/→ symbols, descriptive link labels). go.illinois.edu IT-07/IT-08 links taken verbatim from the guidance page (updated 2026-07-07) — not independently re-fetched. Not committed at time of writing.
- **Follow-ups / Open Items:** Optional (user to direct): mirror the OpenSSL 3.5 LTS watch item into docs/packaging.md (single-source-of-truth culture); a CHANGELOG [Unreleased] bullet for the new section; commit when directed.

### 2026-12-09 — SBOM embedded in the RPM/DEB payloads + per-distro SBOM CI artifacts

- **Task:** The two follow-ups flagged in the 2026-12-08 SBOM entry, user-directed: (1) embed the SBOM inside the RPM/DEB payloads (packaging-spec change — ask-first satisfied by the request itself), (2) add CI coverage running `make sbom` in the distro-build matrix with artifact upload.
- **Decisions & Rationale:** (a) Payloads embed the **environment-specific** SBOM (not the static checked-in one): generated at package-build time from the built module (ldd + the building distro's package DB), so every package is self-describing about the exact runtime library versions it resolved. RPM: spec `%install` runs `make sbom` and installs the result as `%{_docdir}/%{name}/SBOM.spdx.json` + `%doc` (the `%{_docdir}` macro matters — SUSE puts it under `/usr/share/doc/packages`, discovered via the mirror). DEB: `build-deb.sh` stages the same file under `/usr/share/doc/pam-oidc-device/` *before* the `Installed-Size` du computation. (b) `scripts/generate-sbom.py` added to the `make rpm` tarball so the spec is self-contained (the generator reads only metadata.h + provenance pins + the spec — all already in the tarball). (c) `python3` added to `BuildRequires:` on both spec branches — `%install` now needs it (and `make rpm`'s gen-changelog step already did de facto). (d) CI: `slug` field added to the distro-build matrix (artifact-name lesson from security-scan.yml — labels contain `:`); new "Generate environment SBOM" (`make sbom`) + "Upload SBOM artifact" (`sbom-<slug>`, 30-day retention, same digest-pinned upload-artifact as security-scan.yml) steps placed **before** the package-build step, because `make rpm`/`make deb` start with `make clean` and would wipe `build/` (and the SBOM) before upload; all six verify blocks now assert the embedded copy (`rpm -ql` / `dpkg -L` + grep). (e) Docs: packaging.md SBOM section + CI-coverage note (with the SUSE docdir nuance), sdlc.md gate-matrix row, context.md §3.1 step 10 bullet, CHANGELOG `[Unreleased]` bullet.
- **Gotchas & Lessons:** (a) **First mirror round failed on EL8/9/10**: a `%install` token written in a BuildRequires *comment* made rpm 4.14/4.16 register it as a section ("error: line 62: second %install") — newer rpm (SUSE) tolerated it, so it only broke the EL entries; fixed by rewording the comment, promoted to Standing Invariants. (b) EL8's `python3` is 3.6.8 and `generate-sbom.py` used `subprocess.run(capture_output=True, text=True)` (3.7+) — switched to `stdout/stderr=PIPE` + `universal_newlines=True`; promoted to Standing Invariants. (c) Comment lines *inside* a Makefile recipe are passed to the shell as no-op comment lines (harmless but noisy in `make -n`) — keep explanations above the rule. (d) Local verification pattern that worked well: six parallel `docker run --rm` mirrors, each copying the repo from a **read-only** mount (avoids working-tree contention between concurrent package builds), reproducing the workflow's steps verbatim with explicit markers; all six CI images were cached locally, so the full matrix mirrored with no network flakiness.
- **Verification:** All six distro-build mirrors green locally on the final code: zero-warning `-Werror` build, CMocka suite, `make sbom`, package build, install, on-disk layout **and embedded-SBOM** checks (`SBOM.spdx.json` present in every RPM/DEB), plus tarball-contains-generate-sbom.py checks. EL8 ran under python 3.6.8 (compat fix proven); SUSE under 3.13, EL9 3.9, EL10 3.12, Debian 3.13, Ubuntu 3.14. The digest-pinned Trivy parses the regenerated SBOM (`trivy sbom`, spdx-json detected). Host gates: `make check-licenses` + `make check-scrub` OK (the new BuildRequires python3 does not affect the Requires audit); workflow YAML/slug/order checks pass in pamed-review (artifact names filesystem-safe, unique, in sync with security-scan.yml; generate/upload ordered before package build). Not yet exercised: the actual GitHub Actions run of the new steps (first live run on push to main).
- **Follow-ups / Open Items:** Both 2026-12-08 SBOM follow-ups closed. The embedded-SBOM CHANGELOG entry lives under `[Unreleased]` and flows into RPM `%changelog` on the next release via gen-changelog.py. No version bump was made (per repo convention, packaging/CI additions ride the next release).

### 2026-12-08 — SBOM added: static SPDX doc + `make sbom`/`make sbom-static` automation

- **Task:** User asked for (1) a static SBOM as documentation in the project, (2) documentation of how to generate it from the code, (3) automation into make.
- **Decisions & Rationale:** SPDX 2.3 JSON via a stdlib-only generator (`scripts/generate-sbom.py`) with **two modes**: `make sbom-static` regenerates the checked-in **evergreen** `SBOM.spdx.json` (module from `include/metadata.h`, vendored qrcodegen pins from `vendor-provenance.txt`, runtime deps from the packaging spec's `Requires:`, CMocka as build-only; deliberately NO host-version claims — runtime library versions are distro-supplied), and `make sbom` generates an **environment-specific** SBOM from the built module (`ldd` + dpkg/rpm package/version resolution) into git-ignored `build/`. The generator's dependency table is validated bidirectionally against the spec's `Requires:` — drift in either direction fails the build (negative-tested: injected `libexpat1` → exit 1). Wired into the release procedure: sdlc.md §5 new step 5 (regenerate after version sync, before commit/tag) + release-bump skill step 8. Docs: packaging.md "Software Bill of Materials" section, THIRD_PARTY_NOTICES pointer, README docs-table row, CHANGELOG `[Unreleased]/Added`.
- **Gotchas & Lessons:** (a) `ldd` reports `/lib/...` alias paths that are not in dpkg's database on merged-/usr systems — `realpath()` before `dpkg -S`. (b) Multiple sonames can resolve to one distro package (`libc.so.6` + the `ld-linux` dynamic linker both map to `libc6`) — dedup by *package name*, or the SPDX document gets duplicate SPDXIDs (caught in the first container run: 35 entries, `libc6` twice). (c) The `pamed-review` container is **aarch64** — library paths are `aarch64-linux-gnu`, not `x86_64-linux-gnu`; don't assume arch in manual probes. (d) Trivy doubles as the SBOM validator: `trivy sbom <file>` (exit 0) proves machine-consumability with the already-pinned tool.
- **Verification:** Static SBOM (7 packages) and env SBOM (33 unique packages, no duplicate SPDXIDs, no dangling relationship refs) generated; **both parsed + scanned by the digest-pinned Trivy** (`trivy sbom`, exit 0); drift check negative-tested (exit 1); `make check-licenses` OK after the notices edit; link checks green across all changed docs (96 links, 0 broken).
- **Follow-ups / Open Items:** Optional (ask-first, packaging changes): embed the SBOM in the RPM/DEB payloads; optional CI: run `make sbom` in the distro-build matrix and upload artifacts.

### 2026-12-08 — CI fix: upload-artifact name used colon-bearing matrix labels; PR trigger ran the full six-image scan

- **Task:** User reported live CI failure in security-scan.yml: `Error: The artifact name is not valid: trivy-report-EL9: Rocky Linux 9. Contains the following character: Colon` — "broken across at least all RHEL testing".
- **Root causes & fixes:** (1) I built the artifact name from `matrix.distro.label` — 4 of the 6 labels contain `:` (EL8/EL9/EL10/SUSE), which upload-artifact rejects (filesystem-agnostic name rules; also forbids `/\\"<>|*?` and CR/LF). Fixed by adding a dedicated `slug` field per matrix entry (el8/el9/el10/suse-leap-16/debian-13/ubuntu-26-04); artifact name is now `trivy-report-${{ matrix.distro.slug }}`. (2) The workflow-level `pull_request:` trigger runs EVERY job in the workflow, so the full six-image scan ran on the user's MR — contradicting the workflow's own header comment ("the full six-image scan does NOT run per push/PR"). Fixed with `if: github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'` on `trivy-image-scan`; the cheap `script-selftest` job still runs on PRs.
- **Gotchas & Lessons:** (a) Never derive artifact names from display labels — GitHub enforces a filesystem-safe charset (NTFS compatibility); use a dedicated slug matrix field. (b) A workflow-level `pull_request:` trigger runs all jobs; expensive jobs need `github.event_name` gating. (c) The failure only surfaced in live CI because the scan job is not locally runnable — for workflow edits, audit every place a matrix variable is interpolated.
- **Verification:** YAML valid; all six resulting artifact names match `[A-Za-z0-9._-]+`, contain no forbidden characters, and are unique; selftest job ungated (runs on PRs).
- **Follow-ups / Open Items:** Not pushed — the user is mid-rebase/squash of this branch for the MR, so this commit folds into the squash; the suggested squash message needs no change (the artifact upload was not itemized in it).

### 2026-12-08 — Release 0.3.8 cut: CHANGELOG rebased + five-source version sync (no tag)

- **Task:** User directed a CHANGELOG.md rebase — all current `[Unreleased]` changes listed under version 0.3.8 with today's date. After the version-sync ask-first flag, the user chose "version sync + commit, no tag".
- **Decisions & Rationale:** `## [Unreleased]` → `## [0.3.8] - 2026-12-08` with no empty `[Unreleased]` left behind (the v0.3.7 tag shows that is this repo's convention; `gen-changelog.py` only parses versioned `## [X.Y.Z] - date` headers, so an empty section would be inert anyway). Version synced across all five sources: `include/metadata.h` `MODULE_VERSION`, `Makefile` `VERSION ?=`, `packaging/pam_oidc_device.spec` `%global mod_version`, `packaging/gen-changelog.py` `default_ver`, `.agents/context.md` project-identity line. No test asserts the version; the only remaining `0.3.7` is a stale git-ignored `src/http.o` (make-clean territory). Illustrative `0.3.0` examples in docs/packaging.md left alone.
- **Verification:** `gen-changelog.py` now emits `* Tue Dec 08 2026 … - 0.3.8-1` with the full entry set; container re-verification of the compiled change (metadata.h feeds the User-Agent): `-Werror` builds + CMocka 90/90 under both gcc and clang.
- **Follow-ups / Open Items:** The `v0.3.8` tag is deliberately NOT created (user choice) — tagging + any GitHub Release remain a separate future step. The module now reports `pam_oidc_device/0.3.8` in its User-Agent on the wire.

### 2026-12-08 — Triple-reviewer deep review of v0.3.7..HEAD; all 14 synthesized findings fixed

- **Task:** User requested a comprehensive review with independent passes delegated to the review-glm / review-nemotron / review-deepseek subagents (scope corrected mid-round to `v0.3.7..HEAD` — 25 commits, not just the session's 8), then synthesis of deduplicated prioritized findings, then all 14 confirmed findings fixed.
- **Synthesis & adjudication:** All three passes reviewed the same range. GLM delivered the deepest pass; DeepSeek contributed real findings but also two confident false positives; Nemotron's report was mostly false positives/self-refutations (and needed a write-to-file workaround after two empty responses). **Refuted with evidence:** DeepSeek's "security-scan.yml is invalid YAML" (PyYAML parses it — re-validated in container; their merge-blocker claim was wrong), DeepSeek's "S4 gate misses const-qualified json_object_to_json_string_ext captures" (direct test: the unanchored grep -oE extraction pulls `aud_repr` from `const char *aud_repr = …` fine), DeepSeek's severity claims for the §8 log-phrase table (mismatch lines ARE LOG_ERR; "Authentication aborted by user" isn't quoted in the doc), Nemotron's "TOC anchors should be single-hyphen" (GitHub drops `&`, each space becomes a hyphen → double hyphen correct, matching repo-wide convention), Nemotron's "scrubbing uninitialized stack buffers" (`!str` returns before the cleanup label). All three agreed the C work (scrubs, Entra mapping, auto-mode removal, refactors) is correct.
- **The 14 fixes:** (1) HIGH: `summarize-trivy-report.py` read nonexistent Trivy field `FixedBy` → `FixedVersion` (verified against Trivy's pkg/types/vulnerability.go; my original fixtures repeated the wrong name — schema-accurate fixtures now checked in). (2) `MODULE_VERSION` (not `PAM_OIDC_VERSION`) in sdlc.md + release-bump SKILL.md + today's memory entry. (3) script fail-closed: non-dict JSON → 2, empty/missing `Results` → 2 (a clean scan legitimately omits empty Vulnerabilities arrays — Trivy uses omitempty — so gating on missing per-result keys would false-alarm; only report-level emptiness fails closed); secret findings surfaced as ::warning, never gated. (4) `actions/upload-artifact@cf430e0… # v7.0.2` (SHA-pinned, `if: always()`) uploads trivy-report.json; comment reworded (first-party actions only). (5) context.md refreshed: §1 layout, §3.2 completion criteria (+script-selftest; monthly scan noted as non-PR gate), §8 long-guide list, §9 docs list. (6) PR-time self-test: `script-selftest` job + `pull_request: paths:` trigger + 5 fixtures in scripts/fixtures/ asserting exit codes 0/0/1/2/2 (all verified locally). (7) Trivy digest-pinned (`sha256:6c905f47…` = 0.77.0 from Docker Hub API). (8) concrete `grep '0\.3\.8'` examples in sdlc.md + SKILL.md (placeholder grep matched nothing literally). (9) CHANGELOG `→` removed (WCAG prose rule). (10) §8 config-integrity alert row now cites the real phrases (`Configuration file %s must be a regular file`, `Insecure permissions on configuration file`). (11) dependabot.yml trailing newline. (12) AUTHORS "Pinned:" line clarified (only .h advanced; .c pin unchanged from 2024-09-01). (13) THIRD_PARTY_NOTICES.md README anchor fixed (`#third-party-components--licenses`). (14) C consistency: jwt.c 3× `secure_memzero(buf, padded_len + 1)` (alloc is padded_len+1), test_suite.c 6× `strlen(postfields) + 1`, workflow matrix interpolation via `env:` instead of inline `${{ }}`.
- **Gotchas & Lessons:** (a) Reviewer false positives need evidence-based refutation, not dismissal — two of three reviewers made confident claims refutable in one command (PyYAML parse; grep -oE extraction test). (b) My Trivy bug shipped because my synthetic fixtures repeated my own wrong field name — fixtures must be schema-accurate (now pinned in scripts/fixtures/ + self-tested at PR time). (c) A `# comment` after the last argument of a multi-line shell command comments out the line continuation — put version comments on their own line. (d) Trivy omitempty semantics: clean scans omit `Vulnerabilities` entirely, so "no result has the key" is the NORMAL clean case, not shape drift — fail closed only on report-level emptiness.
- **Verification:** fixtures 0/0/1/2/2 exit codes + FixedVersion rendering verified; self-test bash function verified locally; YAML valid (both jobs, 3 triggers); link checker: sdlc 50/50, THIRD_PARTY_NOTICES 4/4, getting-started 24/24, README 33/33; gates re-run in pamed-review ALL GREEN: lint 0, gcc + clang CMocka 90/90 ×2, test-sanitize 90/90, check-scrub 0, check-licenses 0.
- **Follow-ups / Open Items:** reviewer-suggested deferrals: speculative "serialization-not-built-below-VERBOSE" test; check-memory-scrubbing.sh known-limitations ordering note; secure_zero_json_tree docblock premise wording; Nemotron's comment-clarity nits.

### 2026-12-08 — CODE_RISK_DISCUSSION.md: fresh comprehensive re-review, re-sourced questions, Q/A reformat

- **Task:** User directed a fresh comprehensive review of the discussion questions with answers updated to current reality, reformatted for question/answer clarity, and questions re-sourced from https://answers.uillinois.edu/illinois/106153.
- **Decisions & Rationale:** Fetched the source page (doc 106153, updated 2026-10-02) and diffed against the repo copy: the old doc had merged/omitted some source questions — the A05 block was missing "Does the application enforce reasonable length limits on all user input?" (now folded into the answered block with the repo's real bounds analogues: form-field caps, MAX_HTTP_RESPONSE_SIZE, config ranges, no free-text user input), and the A10 DevOps-training questions (log review, alert setup, collaborator alignment) were merged into one (now three, per source). Reformat: every source question is a fully-bold line with its answer beneath as a blockquote (69 questions; block-quoted in the formatting follow-up after user feedback — the transform script discriminated questions from answers by requiring the whole line bold, since 7 answers also start with bold text), category structure mirrors the source exactly (incl. the SSRF network/application split, XSS and deserialization subsections, the A06 insecure-design note, the A10 intro note); the old findings table + resolution note were replaced by a "Review History & Resolutions" section (2026-12-07 round, 2026-12-08 round, remaining open item = formal security review). Answers updated for everything that changed since the v0.3.7 draft: public repo (2026-11-24), source-only distribution (A02/A08 corrected — CI package builds validate the packaging path only), Dependabot configured, EOL table, Trivy CVE scan (A08 "partially — strengthened"), branch protection merge-enforcement (A01/A08/A10), quantum assessment (threat-model §10), reassessment record, IR plan, alert recipes, SDLC doc, 90 tests / 9 e2e scenarios, `pam_oidc_device(<service>:auth):` log prefix + LOG_AUTHPRIV, verbose PII caveat. Technical claims re-verified before writing: http.c option set (FOLLOWLOCATION 0L, PROTOCOLS/REDIR_PROTOCOLS https, SSLVERIFYPEER/HOST + PROXY_SSL_* incl. TLSv1_2, response cap), config.c (O_NOFOLLOW|O_CLOEXEC, 0600/0640, is_valid_https_url, max_poll_seconds 10–3600 default 120), build.yml job ids (compile-matrix, sanitize-test, qr-scan-audit, e2e-sandbox).
- **Gotchas & Lessons:** When re-sourcing a document, diff question-by-question against the live source — the old copy had silently dropped one A05 question during the original merging. Keep the "not applicable, with reason" pattern for web-app questions; it was the most-confirmed part of the original framing.
- **Verification:** link checker: 5/5 relative links resolve (sdlc.md anchors, packaging EOL anchor); heading structure grep-verified against the source page's categories; CHANGELOG wording corrected (it referenced the now-replaced findings table).
- **Follow-ups / Open Items:** none beyond the standing formal-security-review item.

### 2026-12-08 — Roadmap audit: kept (refreshed), not deleted

- **Task:** User proposed deleting `docs/developer/roadmap.md` ("out of date; never intended it"), or auditing it against docs/memory/CHANGELOG if it should remain.
- **Decisions & Rationale:** Audited first — **kept and refreshed**. Origin is deliberate, not an accident: extracted from `docs/testing.md` §6 during the v0.3.x doc restructure (CHANGELOG "Documentation restructure" entry; memory 2026-11-12 extraction note). It is load-bearing: referenced from `review.md` (Related), `testing.md` (related docs), `docs/developer/sdlc.md` §1, `.agents/context.md` (file map + reference library), and `.agents/skills/run-e2e/SKILL.md`. Item-by-item verification: 4 of 6 items fully open (config-check CLI, sshd e2e, authselect profile, provider matrix — each confirmed absent from Makefile/scripts/packaging/CI); 2 partially stale and refreshed in place: item 5 (slow_down backoff now covered by e2e scenario 4; PAM_ABORT/group-denials/pkce-auto/429-5xx remain) and item 6 (local libFuzzer harness `tests/fuzz/fuzz_config.c` + seeds shipped in v0.3.2, `make fuzz`; oss-fuzz/CI integration remains). Added an "audited 2026-12-08" header + per-item status markers so the next reader sees verified state.
- **Gotchas & Lessons:** When a user proposes deleting a file they don't remember creating, check `git log --follow` + the CHANGELOG for its origin before acting — this one had a documented, intentional creation path, and the audit (item-by-item against the repo) gave the user evidence for the keep decision. Deleting would have also required fixing 6 inbound references and erasing the only human-facing backlog.
- **Verification:** roadmap links re-checked (0 broken); every "Open" claim backed by a grep/ls this session (no config-check target, no authselect in packaging/, no sshd in e2e, tests/fuzz/ contents, e2e scenario list 1–9).
- **Follow-ups / Open Items:** none — if the user still wants the file gone after reading the audit, delete it and fix the six inbound references (review.md, testing.md, sdlc.md, context.md ×2, run-e2e skill).

### 2026-12-08 — SDLC pointer doc created (`docs/developer/sdlc.md`); release procedure externalized from agent memory

- **Task:** User directed the deferred CODE_RISK inline-A06 item: create `docs/developer/sdlc.md` as a concise (1–2 page) pointer document — one-line summaries per stage with links to the authoritative sources — externalizing the release procedure (previously only in the release-bump skill / maintainer memory), with a verification gate matrix and cross-links from CONTRIBUTING.md and README.md.
- **Decisions & Rationale:** Seven stages as numbered H2s (Roles & Intake; Development Standards; Code Review; Verification Gate Matrix; Release Process; Distribution & Support; Security Lifecycle) + TOC (repo WCAG rule: guides with 4+ H2s need one). **Release procedure externalized as 7 concrete steps, each verified against repo tooling:** the five synced version sources (`include/metadata.h` `MODULE_VERSION` canonical — also feeds the User-Agent; `Makefile` `VERSION ?=`; spec `%global mod_version`; `gen-changelog.py` `default_ver`; `context.md` identity line), CHANGELOG `[Unreleased]`→dated-section rule (never rewrite historical entries), annotated-tag `vX.Y.Z` convention (confirmed via `git tag -l`: v0.3.3…v0.3.7), and the discovery that **RPM `%changelog` generation is automatic** — `make rpm` appends `gen-changelog.py CHANGELOG.md include/metadata.h` output to the spec copy (Makefile:276), so no manual spec editing is correct. **Gate matrix: 12 rows** (gate → local command → what it catches → where it runs), incl. the enforcement note: branch protection makes PR-running checks binding; scheduled-only jobs (vendor-audit, security-scan) must stay off the required-checks list. Drift-control rule stated in the doc footer: procedures are edited in exactly one place; sdlc.md carries links + one-line summaries only. Cross-links: CONTRIBUTING.md opener + README Documentation-table row.
- **Verification:** link/anchor checker (temp script, GitHub anchor algorithm): **50 relative links in sdlc.md, 0 broken**; CONTRIBUTING 1/1, README 33/33; every referenced make target (lint/test/test-sanitize/sandbox/check-licenses/check-scrub/rpm/deb) and script (lint.sh, check_qrcodegen_upstream.sh, audit-dependency-graph.py, summarize-trivy-report.py, .githooks/pre-commit, tests/fuzz/) exists; **0 long verbatim lines** shared with any source doc (pointer-first confirmed); 0 ≠/→ symbols (context §8 prose rule). CODE_RISK resolution note records the item's closure.
- **Gotchas & Lessons:** editor anchors are byte-exact — two CONTRIBUTING edit attempts failed because the opener is "contributing to **the** `pam_oidc_device` **project**!" (I had dropped words); hexdump the line before retrying.
- **Follow-ups / Open Items:** SDLC item closed. Remaining: formal third-party security review (CODE_RISK #5) — organizational.

### 2026-12-08 — Organizational item closed: GitHub branch protection configured (user-reported)

- **Task:** User reported the remaining org-level piece of CODE_RISK finding #8 (branch protection / required reviews & status checks) is now configured in GitHub settings. Done outside this session (no `gh` admin access from this host) — the user's report is authoritative; I could not verify the exact ruleset.
- **Decisions & Rationale:** Updated `CODE_RISK_DISCUSSION.md` finding #8 status to **Closed 2026-12-08** (repo side was already verified minimal: all five workflows `permissions: contents: read`) and the overall-assessment note. Remaining open items after this: formal third-party security review (finding #5) and the optional SDLC consolidation (inline A06 item).
- **Gotchas & Lessons:** If "require review from code owners" was enabled in the ruleset, a `CODEOWNERS` file is needed (the repo has none) — GitHub treats the rule as unsatisfied without it; worth confirming. Also: required status checks must be checks that actually run on PRs — the scheduled-only `security-scan` job must stay off the required list or merges block forever.
- **Verification:** Docs-only change; no gates affected.
- **Follow-ups / Open Items:** (1) formal security review still pending; (2) optional SDLC doc; (3) possible `CODEOWNERS` file if code-owner review was enabled.

### 2026-12-08 — Record corrections: repo is PUBLIC (since ~2026-11-24); distribution is source-only (no packaged software)

- **Task:** User corrected two misconceptions that had propagated through recent work (and through my CODE_RISK-round advice): (1) the repository is no longer private — it was released publicly around 2026-11-24; (2) the project does **not** build or distribute packaged software — it provides scripts and instructions for end users to build it themselves, and is deliberately distancing itself from maintaining packages or repositories.
- **Where corrected (living docs):** `README.md` quickstart ("install a prebuilt RPM/DEB" → source-only wording: builds RPM/DEB *from source* via the packaging guide); `THIRD_PARTY_NOTICES.md` dependency-graph fallback note (the REST 404 reason is feature-gating, not repo privacy — 404s even for public repos); `.agents/context.md` depgraph note (dropped "private repo" from the 404-reason list, noted public-since date); `CODE_RISK_DISCUSSION.md` resolution note (both corrections recorded) + finding #1 status (dropped the private-repo plan caveat — public repo means Dependabot alerts carry no plan cost if a manifest ever appears); `SECURITY.md` IR section (contain step targets operators who built from source, not package mirrors; the artifact note now says CI RPM/DEB builds validate the packaging path and are not distributed — nothing is published as binaries).
- **Left untouched deliberately (historical record):** past `CHANGELOG.md` entries and past `memory.md` entries stating "this repo is private" (e.g. the 2026-12-07 depgraph entry, the 2025-11 investigation entries) — append-only convention; this entry supersedes them. The `CODE_RISK_DISCUSSION.md` Q&A answers (A02 "distributed as source and as RPM/DEB packages") stay as written per that doc's resolution note, which now carries both corrections.
- **Implications:** (a) the dependency graph *may* serve data now that the repo is public, if GitHub's per-account feature gate allows — the audit script already tolerates both payload shapes and no-ops on 404, so no gate change needed; (b) public visibility raises the stakes/value of the still-pending formal security review (the pre-release warning is now publicly visible); (c) the three organizational items (branch protection, formal review, SDLC consolidation) are unaffected, except that branch-protection plan caveats no longer apply.
- **Follow-ups / Open Items:** none beyond the standing organizational items.

### 2026-12-08 — CODE_RISK_DISCUSSION.md action items closed: supply-chain automation + five doc fixes

- **Task:** User asked to review the Q&A action items in `CODE_RISK_DISCUSSION.md` (8 summary-table findings from the OWASP A01–A10:2025 discussion) and suggest responses; approved all three batches (docs-only fixes, `dependabot.yml`, Trivy CVE job).
- **Decisions & Rationale:** (1) **Dependabot** — `.github/dependabot.yml`, `github-actions` ecosystem only (pure-C repo has no manifest for Dependabot to scan; the value is keeping the SHA-pinned workflow actions current); documented why runtime deps / vendored qrcodegen are deliberately NOT automated. (2) **CVE scan** — new `security-scan.yml`: monthly (15th 07:00 UTC, offset from vendor-audit's 1st) Trivy scan of the six `distro-build.yml` base images, trivy pinned `0.77.0`, run via official container (no third-party actions, no secrets). Gate policy: `--ignore-unfixed` + **CRITICAL gates, HIGH report-only** — distro images always carry some HIGHs and a permanently red job trains maintainers to ignore it; unfixed CVEs are the operator's host-update channel, not a repo gate. Logic lives in `scripts/summarize-trivy-report.py` (repo convention: testable scripts, GH annotations + step summary, no-op locally). (3) **EOL table** in `docs/packaging.md`, cross-linked from getting-started §1. (4) **Quantum rationale** → threat-model §10 with an explicit revisit trigger (any future at-rest token storage). (5) **Reassessment Record** section in threat-model (the "frozen ≠ abandoned" principle applied to the threat model itself). (6) **IR checklist** in SECURITY.md (contain/assess/remediate/communicate/review; notes artifacts are currently unsigned). (7) **Alert recipes** → getting-started §8. (8) JWT trust model: confirmed unchanged; branch protection: repo side already minimal (all five workflows `permissions: contents: read` — verified), org level is a maintainer task. Summary table in CODE_RISK_DISCUSSION.md updated with per-finding status + resolution note.
- **Gotchas & Lessons:** (a) Before writing log-grep recipes, verify the emit path end-to-end: `pam_syslog()` (checked against Linux-PAM source) prepends `mod_name(service:choice):` and hardcodes `LOG_AUTHPRIV` — so the documented `grep pam_oidc_device` recipe is valid; every §8 grep phrase was then checked against real format strings in `src/` (e.g. "Claim mapping mismatch", "Group authorization failed: …"). (b) EOL data needs canonical sources — search results conflicted on openSUSE Leap 16.0 (a release-notes PDF snippet claimed 2034; the official wiki says "maintained until at least October 2027", successor-based lifecycle); used en.opensuse.org/Lifetime + ubuntu.com/about/release-cycle + debian.org/releases. (c) Host python3 lacks PyYAML — validate workflow YAML in the `pamed-review` container.
- **Verification:** both YAML files parse; `summarize-trivy-report.py` tested on 4 synthetic reports (clean→0, HIGH-only→0, CRITICAL→1, malformed→2) plus the `GITHUB_ACTIONS`/`GITHUB_STEP_SUMMARY` annotation path; `py_compile` clean; `make check-licenses` + `make check-scrub` OK on host. No C/parsed-artifact changes → no build/suite re-run needed. New workflow's first live run will be the scheduled one (workflows trigger on main only).
- **Follow-ups / Open Items:** organizational only: (1) GitHub org branch-protection check (maintainer UI task); (2) formal third-party security review still pending (README warning accurate); (3) optional: consolidate release process into a single SDLC description (inline A06 item, deferred as low-value).

### 2026-12-08 — V-1 closed: qrcodegen re-vendored to current upstream (comment-only `.h` pin refresh)

- **Task:** User-directed: address review item V-1 (the deferred re-vendor decision — vendor-audit had been exiting 2 on main because upstream `c/qrcodegen.h` advanced past the pin).
- **Decisions & Rationale:** Verified the upstream advance before re-vendoring: only `qrcodegen.h` moved — `9a217d443937f60cc56c1458c39a211d7f2d3af5` (2026-11-03, "Fixed a word in documentation comments across all language ports") — a single-word comment fix ("two-dimension" → "two-dimensional"); `qrcodegen.c` unchanged at `8329a71`. Applied just that word to the local `qrcodegen.h` (include-guard deviation and project formatting preserved byte-for-byte), then updated `vendor-provenance.txt` (h pin, `pinned_at=2026-12-08`, new h SHA-256 `22551adf…`), `AUTHORS`, `THIRD_PARTY_NOTICES.md`, and a CHANGELOG `[Unreleased]/Changed` entry. `local-deviations.patch` left untouched — its hunks don't overlap the changed comment line, and the gate confirmed it still applies cleanly to the new pin.
- **Gotchas & Lessons:** None new — the AUTHORS re-vendoring procedure worked as documented; the one-word upstream diff made the minimal "apply the same change locally" route (rather than re-fetching and re-formatting) the safe choice.
- **Verification:** `scripts/check_qrcodegen_upstream.sh` exit 0 (all 4 steps; freshness now current). In `pamed-review`: gcc + clang builds + CMocka 90/90 ×2, `make lint` exit 0, `make test-sanitize CC=clang` 90/90 under ASan+UBSan+LSan.
- **Follow-ups / Open Items:** V-1 closed. Remaining deferred items unchanged: refactors (poll_for_access_token CC, verify_token_metadata goto-cleanup), coverage gaps (OOM paths top), `[cite: 7]` cleanup, S-4, S-6, P-2/P-3, build-deb.sh umask hardening (ask-first).

### 2026-12-08 — High-confidence one-liners from the review: S-1/S-2/S-3/S-5 scrubs, P-1 authorization_declined, 4 doc corrections

- **Task:** User-directed follow-up from the comprehensive-review round: fix S-1/S-2/S-3/S-5 scrub gaps, the P-1 Entra `authorization_declined` mapping, and the four doc corrections (incl. the stale "auto" sentence the earlier removal round missed).
- **Decisions & Rationale:** (S-1) `val_copy` (group-claim heap copy) scrubbed on both paths — NULL-guarded on the alloc-failure path (`secure_memzero(NULL, n)` would crash). (S-2) `extracted_claim` has ONE post-fill return — single scrub there suffices (the subagent's "five return paths" was wrong: the other returns precede the memcpy). (S-3) `strip_osc8_hyperlinks`: scrub `uri` immediately after its validation so every later exit (this iteration or a later one) is covered without goto; `is_safe_rendered_prompt`: converted post-fill returns to `goto cleanup` scrubbing `stripped` + `line` (repo teardown convention). (S-5) slist scrub now `strlen + 1`. (P-1) `authorization_declined` mapped to TOKEN_PHASE_DENIED — **first attempt (separate else-if) was rejected by clang-tidy `bugprone-branch-clone`** (identical branch bodies); merged into one `access_denied || authorization_declined` condition with the RFC-vs-Entra spelling documented. Test `test_poll_loop_maps_provider_error_phases` extended 3→4 cases (count stays 90). Doc fixes: stale "auto" clause deleted from the header prompt docblock, `{expiry}` example now "45s"/"15m"/"1h 5m" (what `format_expiry_seconds` renders), review.md 89→90, README "four required provider endpoints" → "four required provider settings (client_id plus the three endpoints)" (verified against config.c:826-827).
- **Gotchas & Lessons:** (a) `bugprone-branch-clone` fires on same-body `else if` chains — when mapping synonyms to one outcome, merge the conditions into one branch and document the spellings in the comment. (b) When scrubbing an optional pointer's buffer on an alloc-failure path, guard the NULL case. (c) The "scrub immediately after last use inside the loop" pattern avoids goto restructuring when the buffer is re-filled per iteration.
- **Verification:** Full suite green in `pamed-review` (gates15, after one tidy-fix iteration): clang-format, gcc + clang `-Werror` builds + CMocka (90 tests ×2), clang-tidy, cppcheck, flawfinder, `make test-sanitize` (90 under ASan+UBSan+LSan). Host: check-scrub, check-licenses OK. e2e-sandbox/distro-build remain for CI on push.
- **Follow-ups / Open Items:** Remaining review items deferred: V-1 qrcodegen re-vendor decision; refactors (poll_for_access_token CC, verify_token_metadata goto-cleanup); coverage gaps (OOM paths top); `[cite: 7]` artifact cleanup; S-4 QR capacity constants; S-6 empty-authority URL check; P-2/P-3.

### 2026-12-07 — Comprehensive review + full local-Docker CI mirror (all 13 jobs); depgraph allowlist bug fixed; vendor-audit UX rebuilt

- **Task:** User asked for a comprehensive project review plus local-Docker execution of every CI action (all five workflows), then (mid-round) asked to make the CI_VENDOR failure self-explanatory.
- **CI mirror results (all green):** build.yml compile-matrix gcc/clang with EXTRA_CFLAGS=-Werror + sanitize-test (-Werror) + qr-scan-audit (zbarimg decoded both art styles, exact URI) + e2e-sandbox (9/9 scenarios in fresh ubuntu:24.04) in pamed-review/fresh containers; lint.yml all five jobs (flawfinder 2.0.19 = CI pin); distro-build.yml all six distros (rocky8/9/10 + leap16 RPM incl. rpmbuild %check re-run; debian13 + ubuntu2604 DEB); license-audit check-licenses + depgraph audit script (API step runner-bound; no gh on host). **Gotcha: docker exec on this host runs umask 0000** — dpkg-deb rejects the mode-777 DEBIAN/ control dir ("bad permissions 777"); with umask 022 (runner parity) both DEB jobs pass fully. NOT a CI failure — but it exposed a real robustness gap: packaging/build-deb.sh depends on the caller's umask (proposed fix pending user approval; packaging is ask-first).
- **Real findings:** (1) **Fixed — scripts/audit-dependency-graph.py allowlist compared display NAMES ("MIT License") against KEY-form entries ("MIT")**, so the gate would false-fail every permissively-licensed package the moment the dependency graph activates; now audits on license KEY with name fallback + fails closed on unparseable shapes (tested: GPL fails, MIT+BSD passes, malformed fails cleanly, empty/REST no-op). (2) **vendor-audit is genuinely exit-2 upstream**: qrcodegen.h advanced past the pin 2026-11-03 (comment-only upstream commit) — monthly job red on main; re-vendor decision pending user. (3) check_qrcodegen_upstream.sh needed git but didn't check for it (misdiagnosed missing git as "patch no longer applies") — **fixed** (FATAL git check, exit 3, negative-tested). (4) Workflows trigger on main only — feature branches get zero CI; this branch's 14 commits were validated only by the local mirror.
- **Vendor-audit UX rebuild (user request):** exit 1 (tamper) vs exit 2 (upstream advanced) are indistinguishable red X's in the Actions UI. The script now emits GitHub `::error title=...::` annotations + `$GITHUB_STEP_SUMMARY` sections (both auto-available to run steps — no workflow change needed; no-ops locally): exit 2 leads with a "MAINTENANCE REQUIRED — NOT a security or build failure" banner + 3-step maintainer checklist (review commits / re-vendor per AUTHORS / keeping the pin keeps failing monthly by design); exit 1 annotation explicitly says "tampering/drift case — not the upstream-advanced case". All three paths tested (live exit-2, tampered-digest exit-1, missing-git exit-3).
- **Subagent audit findings (triaged, NOT yet fixed):** Security: S-1 group-claim heap copy freed unscrubbed (identity.c:585/622), S-2 extracted_claim stack PII unscrubbed (identity.c:182), S-3 prompt-validation stack copies unscrubbed (message.c:51/114/118) — all one-line secure_memzero fixes; S-4 QR capacity constants omit quiet zone/newlines (fail-closed, large symbols degrade to text); S-5 slist scrub misses NUL; S-6 is_valid_https_url accepts empty authority (curl catches); S-7 libcurl-internal Bearer copy (unavoidable, document). Protocol: P-1 Entra authorization_declined unmapped (wrong user notice, still fails closed); P-2 no legacy verification_url fallback; P-3 expires_in defaulted not validated. Quality: stale "auto" sentence survives in include/pam_oidc_device.h:624-627 (missed by the S-1 removal round!), {expiry} example "15 minutes" vs actual "15m", review.md says 89 tests (now 90), README "four required provider endpoints" (3 endpoints + client_id), poll_for_access_token CC≈40, verify_token_metadata 11 duplicated teardown exits vs goto-cleanup convention, dead MAX_POLL_INTERVAL in public header, 40 "[cite: 7]" artifacts in test comments, coverage gaps (OOM paths, transport-error loop branches, request_device_authorization failures, token_type refusal, sub-substitution integration). WCAG clean.
- **Gotchas & Lessons:** (a) `git archive HEAD` excludes uncommitted edits — when testing a script fix in a container, `docker cp` the edited file over the archived tree (bit me on the vendor-fix negative test). (b) Long background Docker tracks must save their logs OUTSIDE the container before `docker rm` — first DEB failure lost its detail log; re-ran with in-track log capture. (c) The distro RPM track runs the CMocka suite twice per distro (my BUILD_TEST + rpmbuild %check) — the "CMOCKA_PASSED: 2" count is expected. (d) Docker-on-macOS `docker exec` umask 0000 is a standing local-environment quirk for any packaging test — recorded in memory.local.md too.
- **Verification:** All 13 CI jobs mirrored green (details above; DEB under umask 022). Vendor-audit script: sh -n clean + all three failure paths + live exit-2 tested. depgraph script: 5-case test matrix. Subagent findings are reported-only, unfixed (pending user triage).
- **Follow-ups / Open Items:** (1) qrcodegen re-vendor decision (upstream advanced, comment-only); (2) build-deb.sh umask hardening (ask-first); (3) vendor-audit.yml "pure shell/curl/python3" comment now says shell/git/curl/python3 (ask-first, comment-only); (4) triage subagent findings — recommended: S-1/S-2/S-3/S-5 scrubs, P-1 mapping, the four doc corrections; defer: refactors, coverage work, [cite: 7] cleanup.

### 2026-12-07 — VERBOSE PII warning added at every doc site that recommends the level (behavior unchanged)

- **Task:** Reopened finding (Info): docs/threat-model.md describes what VERBOSE dumps, but neither the getting-started logging table nor the shipped config warned operators not to leave it on in production or forward it to central logging.
- **Decisions & Rationale:** Documentation-only fix; the PII boundary itself is already correct and tested (UserInfo claim values VERBOSE-only, iss/aud/exp/nbf at DEBUG as tenant/client identifiers — the gap was purely the missing operator warning). Fixed **six** sites, not two: the getting-started `verbose` table row now flags personal data + a `> [!WARNING]` callout after the table (temporary troubleshooting only, return to `info`, exclude from central log collection, prefer `debug` when it suffices — it does not log UserInfo claim values); the shipped conf `verbose (4)` comment; README's tracing sentence; jwt-validation's troubleshooting step 1; access-control's D-2 delimiter-verification recipe (my own prior round directed operators at VERBOSE with no caveat); testing.md's checklist entry. All warnings align with the threat model's wording and link to getting-started §7.
- **Gotchas & Lessons:** When adding a "verify with logs" recipe to operator docs (like the D-2 round), audit it against the PII policy — recommending a logging level is recommending a data-flow change; the D-2 recipe itself created a new instance of this finding.
- **Verification:** No code or parsed artifact changed (CMocka suite does not parse the shipped conf; e2e uses its own fixture). Host: check-scrub, check-licenses OK; warning presence verified in all six files. Container suite not re-run — zero compiled/parsed files touched (previous commit's full green suite covers the code).
- **Follow-ups / Open Items:** None.

### 2026-12-07 — D-2 documented: delimiter mismatch silently disables a deny-only group policy (behavior unchanged by design)

- **Task:** Reopened finding (Low, D-2 rc 0): docs/access-control.md said a group_claim_delimiter mismatch means "group lists never match" without stating the consequence — deny-only policies then let everyone in (fail-open) while allow lists fail closed (D-5). Behavior unchanged since 0.3.7.
- **Decisions & Rationale:** **Documentation-only fix; no behavior change is possible**: a claim string containing none of the configured delimiter is indistinguishable from a legitimate single-group claim (which also has no delimiter), so failing closed on "no delimiter found" would deny every valid single-group claim under deny-only. The F2 fail-closed guarantee deliberately covers *unusable* claims, not usable claims that match nothing. Updated: docs/access-control.md (warning block at the Delimited JSON String section with both consequences + the loglevel=verbose verification recipe + prefer-allow-lists guidance; new Evaluation Rule 6 drawing the rule-5 boundary), shipped config comment (CAUTION), header Doxygen (comment-only public-header touch, flagged), an in-code anchor at the identity.c split site, and a CHANGELOG [Unreleased] Changed entry.
- **Gotchas & Lessons:** When documenting fail-open/fail-closed asymmetries, pair every "fails closed" claim with the exact precondition that makes it hold — the docs previously let readers assume the F2 guarantee covered the mismatch case.
- **Verification:** Full suite green in the `pamed-review` container (clang-format, gcc+clang zero-warning builds + CMocka 90 tests, exact CI clang-tidy/cppcheck/flawfinder, make test-sanitize); code delta is comment-only. Host: check-scrub, check-licenses OK.
- **Follow-ups / Open Items:** None.

### 2026-12-07 — S-3 FIXED: json-c claim serializations gated + scrubbed (4 sites); new S4 scrub-gate rule

- **Task:** Reopened review finding (Low, "still open, wider"): `json_object_to_json_string_ext()` copies claim values into json-c heap buffers on every login regardless of log level; the "owned by the parsed tree and zeroed with it" comments are wrong; v0.3.7 added a third such site; residue probe still finds email + group names after cleanup. Reviewer fix: serialize only when the level will print, then secure_memzero the buffer.
- **Decisions & Rationale:** **Empirically established json-c semantics first** (container test): `json_object_to_json_string_ext` returns a per-object CACHED buffer (identical pointer across calls, re-serialized on demand when its content is zeroed) that `json_object_put` releases with a plain free — NOT a tree string leaf, so `secure_zero_json_tree` never covers it; zeroing it is safe (json-c rebuilds on demand). Fixed **four** sites, not the reviewer's three — jwt.c's audience-mismatch path serializes `aud` just to take its length (4th site): (1) identity.c group-claim content (VERBOSE gate), (2) identity.c UserInfo per-claim dump (whole block gated — it emits only VERBOSE lines; per-value scrub), (3) jwt.c iss/aud/exp/nbf dump (DEBUG gate, scrub), (4) jwt.c aud length (ERROR gate, scrub). Gating uses new **`pam_oauth_will_log(const pam_handle_t *, cfg, msg)`** in http.c — pam_oauth_log's emission condition extracted verbatim (single source of truth, gates cannot drift); declared in src/device_flow.h (internal; header's consumer list now includes jwt.c). Wrong ownership comments rewritten to the real semantics. **New S4 rule in scripts/check-memory-scrubbing.sh**: every capture of a json_object_to_json_string_ext result in src/*.c requires a same-file secure scrub — negative-tested via Python-built fixture (unscrubbed capture flagged, scrubbed passes).
- **Gotchas & Lessons:** (a) ERE for matching a literal `(void *)` cast: parens must ALL be escaped AND the optional unit grouped — `(\(void \*\))?`; two wrong attempts (`(void \*)?` = optional "void *" without parens; `\(void \*\)\??` = optional literal `?`). (b) cppcheck `constParameterPointer` correctly flags a helper whose pamh is only NULL-checked — qualify it `const pam_handle_t *` (pam_oauth_log's own pamh must stay non-const: pam_syslog requires it). (c) Heredoc-mangling hit the fixture test again — the Python-subprocess route from memory.local.md is the reliable pattern.
- **Verification:** Full suite green in the `pamed-review` container: clang-format (18.1.x), gcc + clang zero-warning builds + CMocka suites (90 tests), exact CI clang-tidy/cppcheck/flawfinder, `make test-sanitize` (90 under ASan+UBSan+LSan). Host: check-scrub (now with S4) + check-licenses OK; S4 negative-tested. e2e-sandbox/distro-build/license-audit remain for CI on push.
- **Follow-ups / Open Items:** The S4 gate checks the scrub, not the will_log gating (not mechanically checkable); code review remains the backstop for "serialize only when emitting".

### 2026-12-07 — S-2 CONFIRMED-RESOLVED (by the auto-mode removal): no unwiped config stack copy remains

- **Task:** Reviewer finding (Low, code-confirmed): `present_signin_prompt()`'s `config_t rendered_cfg = *cfg;` copied the whole config — including `client_secret` — onto the stack unwiped; `make check-scrub` cannot catch struct copies. User asked to confirm it died with the auto-mode removal (81ca859).
- **Decisions & Rationale:** Confirmed resolved with no new change needed: the auto removal deleted `rendered_cfg` entirely — `present_signin_prompt()` now passes the caller's `const config_t *cfg` pointer straight to `render_prompt_message()`, and its only stack buffer (`prompt_buf`) is scrubbed on the single exit path. Audited all of `src/` for the same class (struct-deref copies of `config_t`/`device_auth_t`/`http_response_t`): none remain; the only production `device_auth_t` is `pam_sm_authenticate()`'s `dev`, pointer-passed and scrubbed at cleanup.
- **Gotchas & Lessons:** **STANDING SCRUB-GATE BLIND SPOT:** `make check-scrub` is lexical (named-buffer anchors + free/memset/scrub pairing) and cannot detect a struct *assignment* (`struct_t x = *y;`) silently creating a new secret-bearing stack copy. Any change that copies a secret-bearing struct must scrub the copy on all exit paths — grep `= \*` over secret-bearing struct types during review. This finding existed only because the auto feature needed a mutable config copy; removing the feature removed the copy — prefer not copying secret-bearing structs at all.
- **Verification:** Code-audit only (grep + read-back); no behavior change, gates unaffected (previous commit's full green suite covers the current tree).
- **Follow-ups / Open Items:** None.

### 2026-12-07 — S-1 CONFIRMED + FIXED: `clickable_url = auto` removed (could never activate)

- **Task:** Reviewer finding (Low, confirmed): `terminal_supports_osc8()` reads TERM_PROGRAM/VTE_VERSION via pam_getenv() during login, but no real login path exposes them there — OpenSSH delivers SendEnv variables as session-channel env requests AFTER auth (into the shell env, never pam_putenv into the auth handle), and the PAM environment does not inherit the process env; the docs' AcceptEnv/SendEnv recipe was factually wrong, and the unit test only passed because it pam_putenv()'d directly. Reviewer offered: remove auto, or keep + document.
- **Decisions & Rationale:** **Both factual pillars verified before acting**: (1) empirical container test — a process-env var is invisible to pam_getenv() after pam_start() (PAM env starts empty), killing sudo/su/local paths too; (2) the OpenSSH session-channel timing is structural. **User chose full removal** (ask-first satisfied: config schema + public header). Removed: `terminal_supports_osc8()` + allow-list, `parse_osc8_mode()` + `CFG_VAL_OSC8_MODE` (clickable_url now CFG_VAL_BOOL), the rendered_cfg copy in `present_signin_prompt()`, the AcceptEnv/SendEnv recipe from getting-started §4 (replaced with an honest note on WHY detection is impossible), auto mentions across README/conf/accessibility/context/review-guide + header Doxygen. `auto` now fails config load (fail-closed, clear error). Tests: parser test asserts auto is rejected; the pam_putenv()-based detection test replaced by `test_present_signin_prompt_clickable_url_rendering` (off/plain, true/OSC 8, false/plain). CHANGELOG: new `### Removed` entry under [Unreleased]; the earlier [Unreleased] allow-list entry (ghostty/vscode/Hyper) RETRACTED (added-then-removed with the feature). `use_pkce = auto` untouched — it works (HTTPS discovery probe, no env dependency).
- **Gotchas & Lessons:** (a) Mid-edit I deleted `CFG_VAL_PKCE_MODE` from the enum along with the OSC8 kind — tri-state enums shared across keys invite this; caught immediately and restored. (b) Doc-comment edits in getting-started left dangling half-lines when the oldString only partially covered the block — always re-read the block after edit. (c) A test that drives a code path via direct API calls (pam_putenv) can pin behavior that no production caller can reach — validate reachability, not just correctness.
- **Verification:** Full suite green in the `pamed-review` container: clang-format (18.1.x), gcc + clang zero-warning builds + CMocka suites, exact CI clang-tidy/cppcheck/flawfinder, `make test-sanitize` — **90 tests x3**. Host: check-scrub, check-licenses OK. e2e-sandbox/distro-build/license-audit remain for CI on push.
- **Follow-ups / Open Items:** None new.

### 2026-12-07 — CHANGELOG: new [Unreleased] section for the branch's user-facing changes

- **Task:** User: some of the session's recent commits should trigger CHANGELOG entries.
- **Decisions & Rationale:** Triaged all eight `wglick/improvements8` commits against "notable, user-observable": three qualify — the vulnerability-disclosure channel change (a1b0fdb: securitysupport@illinois.edu + program terms), the OSC 8 `auto` allow-list extension (aca4c18: ghostty/vscode/Hyper), and the new below-minimum interval-clamp DEBUG log (a8ad5fa). Not included, with rationale: behavior-preserving refactors/renames/tests/doc-comments (cce3b8b, 2248318, 131576a, internal parts of aca4c18/a8ad5fa), the cosmetic diagnostic-terminology alignment (3a4f7eb), and the internal CODE_RISK_DISCUSSION.md review artifact (df407fc). Entries live under a new `## [Unreleased]` section — a deviation from the observed "entries written at release time under the release version" convention, made at the user's request; a version bump (0.3.8) is ask-first (five synced sources), so [Unreleased] avoids claiming a version. At the next release the section is retitled to the new version per the release-bump procedure.
- **Verification:** Docs-only change; no code gates affected. CHANGELOG read-back verified rendering and entry style matches the 0.3.7 section (bold title + file refs + detailed prose).
- **Follow-ups / Open Items:** At the next release bump, retitle `[Unreleased]` to the new version and date it (release-bump skill covers the five-source sync).

### 2026-12-07 — pkce.c: base64url_encode_nopad output cursor `o` renamed `out_pos`

- **Task:** User relayed a reviewer's naming comment on pkce.c: the output-cursor local `o` "gives me the creeps, but it makes sense as a sister to i".
- **Decisions & Rationale:** Renamed `o` → `out_pos` (6 occurrences in `base64url_encode_nopad()` only) — not a new coinage but the codebase's established output-write-cursor name (`strip_osc8_hyperlinks()` / `render_prompt_message()` in message.c), so the change also improves cross-file consistency. Input cursor stays `i` (idiomatic loop index; the reviewer conceded the pairing made sense). Takeaway: when renaming for clarity, prefer the name the codebase already uses for the same pattern.
- **Verification:** Full suite green in the `pamed-review` container: clang-format (18.1.x), gcc + clang zero-warning builds + CMocka suites, exact CI clang-tidy/cppcheck/flawfinder, `make test-sanitize` — 90 tests x3. Host: check-scrub OK.
- **Follow-ups / Open Items:** None.

### 2026-12-07 — secure_zero_json_tree recursion bound proven + pinned; low interval-clamp DEBUG log added

- **Task:** User relayed reviewer questions on pam_module.c: (1) what actually limits `secure_zero_json_tree()`'s recursion depth (reviewer wary of small production-server stacks); (2) `request_device_authorization()` logs the interval > MAX clamp but not the interval < MIN clamp — should it?
- **Decisions & Rationale:** (1) The bound is json-c's tokener: **verified empirically in the container** (Ubuntu 24.04 json-c 0.17) that nesting <= 31 levels parses and >= 32 is rejected (`JSON_TOKENER_MAX_DEPTH` = 32); every tree the module scrubs originates from `json_tokener_parse()` (dev/token/userinfo responses, jwt.c payload), so the recursion cannot exceed ~31 frames (~1 KiB stack). Doc comment now states the concrete bound + source; new `test_secure_zero_json_tree_depth_bound` pins both halves (64-deep document rejected at parse; 16-deep tree scrubbed through to a verified-zeroed string leaf). (2) Added a DEBUG log for the upward clamp with a comment explaining the deliberate level asymmetry: the downward clamp is INFO/WARNING because it polls *faster* than the provider asked (documented deviation); the upward clamp polls *slower* (safe, RFC 8628-compliant direction; a provider advertising < 5 s is itself non-compliant), so DEBUG observability suffices. Second scenario added to the parse test (interval 1 → MIN_POLL_INTERVAL).
- **Gotchas & Lessons:** Two self-inflicted test bugs caught by the gates: (a) asserted `expires_in == 300` for a provider value that the module correctly clamps to `max_poll_seconds` (default 120) — the second clamp is always active in fixture values; keep fixture expires_in below the cap unless testing that clamp. (b) The second scenario initially leaked its dev_json/postfields (reused the original single-scenario teardown ending) — LSan caught what both plain compiler runs' 90/90 missed; every added scenario in a reuse-variables test needs its own scrub-and-release teardown.
- **Verification:** Full suite green in the `pamed-review` container: clang-format (18.1.x), gcc + clang builds and CMocka suites **zero warnings**, exact CI clang-tidy/cppcheck/flawfinder, `make test-sanitize CC=clang` — **90 tests x3** (89 before; +1 depth-bound test). Host: check-scrub, check-licenses OK. e2e-sandbox/distro-build/license-audit remain for CI on push.
- **Follow-ups / Open Items:** None new.

### 2026-12-07 — jwt _s renames, OSC 8 allow-list extension (3 of 6), present_signin_prompt goto→else

- **Task:** User relayed reviewer comments: (1) rename jwt.c's `now`/`leeway`/`exp_val` with `_s` seconds suffixes (like `remain_ms`/`timeout_ms`); (2) add Ghostty, VS Code, Warp, Contour, Hyper, QTerminal to `terminal_supports_osc8()` per github.com/Alhadis/OSC8-Adoption; (3) replace `present_signin_prompt()`'s gotos with else's (pam_sm_authenticate's are unavoidable).
- **Decisions & Rationale:** (1) Renamed now/leeway/exp_val/nbf_val → now_s/leeway_s/exp_val_s/nbf_val_s (nbf_val included, same category). (2) **Added only ghostty/vscode/Hyper** — verified against the cited adoption list AND each terminal's real TERM_PROGRAM value (exact strcmp, case matters): Ghostty sets `ghostty` (lowercase, per its own Exec.zig), VS Code `vscode` (xterm.js >= 5.0 / VS Code >= 1.72), Hyper `Hyper`. **Declined QTerminal** (OSC 8 only since 2.5.0 released 2026-11 — most installs predate it — and QTermWidget sets no TERM_PROGRAM, so the check would be dead code), **declined Warp/Contour** (absent from the reviewer's own cited adoption list; safe-direction design keeps unverified terminals plain; one-line adds later). Lockstep doc updates: message.c allow-list comment, README, shipped conf, config.c comment, context.md, accessibility.md, getting-started.md x2, and the include/pam_oidc_device.h Doxygen comment — **comment-only public-header touch, flagged to the user (no API/schema change)**; CHANGELOG history untouched. (3) Restructured present_signin_prompt into an else-chain with the single scrub-then-return; behavior identical (off-default, abort, degraded-conversation paths preserved).
- **Gotchas & Lessons:** Blanket regex renames leak: the rename hit the Doxygen `@param ... leeway` (config field prose) and the user-facing log format strings ("leeway: %ds" → "leeway_s: %ds") — both reverted; variable names must not leak into log output or doc prose about other things. Deep-indented header comment blocks defeat the edit tool's exact matching — use the Python-patch route with count-asserted anchors (per memory.local.md) and re-align continuation lines afterward.
- **Verification:** Full suite green in the `pamed-review` container: clang-format (18.1.x), gcc + clang builds and CMocka suites **zero warnings** (89 tests x3 incl. the new ghostty/vscode/Hyper positive-identification blocks), exact CI clang-tidy/cppcheck/flawfinder, `make test-sanitize`; host `make check-scrub` OK. e2e-sandbox/distro-build/license-audit remain for CI on push.
- **Follow-ups / Open Items:** Warp/Contour can join the allow-list when they appear on OSC8-Adoption or equivalent evidence; QTerminal is undetectable via TERM_PROGRAM (would need a different signal).

### 2026-12-07 — http.c const completion, group-list review: declined a fail-open suggestion; order-invariance documented + regression-tested

- **Task:** User relayed an independent C developer's comments: (1) more const-able locals in http.c; (2) `group_value_allowed()` should "instead return !group_value_denied(...)" and the paired call sites be simplified; (3) in the group-claim scans (identity.c ~L540-565 + the string/token path), element order might change whether `matched_allow` gets set because a deny match breaks the loop.
- **Decisions & Rationale:** (1) Completed the http.c pass: `const int n`, `char *const escaped`, `http_response_t *const mem`, `char *const ptr`, `const size_t len`, `struct json_object *const doc`, `CURL *const curl`, `struct curl_slist *const tmp` x3 — the `T *const` form now adopted where assigned-once, following the in-file precedent `struct curl_slist *const next`; out-param targets (`arr`, `dev_ep`) stay mutable. (2) **Declined the semantic half — it would fail open**: `group_value_denied`/`group_value_allowed` consult *independent* lists (`deny_groups` vs `allow_groups`); `!denied` ≠ allowed. With an allow-only policy (empty deny list) the change would set `matched_allow` on the first element regardless of the allow list and admit any claim. Took only the body simplification: direct `return list_contains(cfg->allow_groups, ...)` (mirrors `group_value_denied`); pair call sites are inherent (different lists, different outcomes). (3) **Reviewer's observation verified sound but immaterial — documented + tested, no behavior change**: deny takes total precedence, so `matched_allow` is consulted only when `matched_deny` is false, which is exactly the case where no break happened and the scan saw every element; the early break is a pure short-circuit once refusal is decided. Added an invariant comment above the flags and regression tests for BOTH element orders in BOTH claim shapes (array `["contractors","sysadmins"]` vs reversed — existing tests covered one order per shape only — plus delimited `"grp-b;grp-a"` vs `"grp-a;grp-b"`, and a multi-element allow-only position test).
- **Gotchas & Lessons:** Reviewer suggestions touching authorization logic must be checked against the list *semantics* before applying — "simplify to the negation" was a plausible-looking fail-open. When verifying order-invariance claims, enumerate the cases where the variable (not the decision) diverges and confirm the decision never consults it there.
- **Verification:** Full suite green in the `pamed-review` container: clang-format (18.1.x), gcc + clang builds and CMocka suites **zero warnings**, exact CI clang-tidy/cppcheck/flawfinder, `make test-sanitize CC=clang` — **89 tests pass under all three** (gcc/clang/ASan+UBSan+LSan). Host: `make check-scrub`, `make check-licenses` OK. e2e-sandbox/distro-build/license-audit remain for CI on push.
- **Follow-ups / Open Items:** None new; the `secure_memzero`→`scrub` rename from the previous round remains the only open team decision.

### 2026-12-07 — config.c reviewer follow-ups: sizeof(*cfg), diagnostic terminology; declined rename & strcmp refactor

- **Task:** User relayed a second independent-reviewer pass, scoped to `src/config.c`: (1) rename `secure_memzero()` to `scrub()`; (2) refactor the `strcasecmp(...)==0`/`strcmp(...)==0` chains?; (3) use GNU `typeof()` so `sizeof(config_t)` need not repeat the type; (4) inconsistent terminology in `load_config()` diagnostics.
- **Decisions & Rationale:** (1) **Declined, pending explicit approval** — `secure_memzero` is declared in the public header (ask-first boundary) and named in 40+ places including the lexical `memory-scrub` gate (`scripts/check-memory-scrubbing.sh` matches `secure_memzero|explicit_bzero` literally), AGENTS.md, CONTRIBUTING.md, Makefile, lint workflow, threat model, review guide, audit skills, CMocka/fuzz suites; also argued the precise name (what it does: DCE-proof zeroing) beats the looser prose term. (2) **Declined** — `strcmp(a,b)==0` is idiomatic C (no equality function exists through C23) and is used consistently across all 8 files; a wrapper adds indirection and cross-file inconsistency for zero gain. (3) **Implemented the standard-C equivalent, declined typeof** — `typeof` is a GNU extension in C99/C11 (standardized only in C23) and src/ stays dialect-free; all 8 `sizeof(config_t)` occurrences (7 scrub + 1 init memset) became `sizeof(*cfg)`, which meets the reviewer's no-repeated-type goal, is shorter than `sizeof(typeof(*cfg))`, and matches the existing expression-form style (`sizeof(raw)`, `sizeof(cfg)` in pam_module.c). (4) **Fixed** — `load_config()` diagnostics standardized on "configuration file" (was a mix of "configuration file"/"Config file"/bare `%s`/"Config group owner"); parse-level "Overlong line in config file" aligned for whole-file consistency. Verified no docs/e2e scripts grep on the changed log strings (only src + historical memory entries matched).
- **Gotchas & Lessons:** Checked for log-string consumers before rewording diagnostics — none in docs/e2e, but this check belongs in the routine before any log-message edit.
- **Verification:** Full suite green in the `pamed-review` container: clang-format (18.1.x), gcc and clang builds + CMocka suites **zero warnings**, exact CI clang-tidy/cppcheck/flawfinder, `make test-sanitize CC=clang`; host `make check-scrub`/`check-licenses` unaffected (config.c only). e2e-sandbox/distro-build/license-audit remain for CI on push.
- **Follow-ups / Open Items:** The `secure_memzero`→`scrub` rename stays open for an explicit team decision (public-API change; would need the scrub gate, docs, and skills updated in lockstep).

### 2026-12-07 — Independent-reviewer style findings: const locals, bool, redundant `if (pamh)` guards (behavior-preserving refactor)

- **Task:** User relayed an independent reviewer's findings on the C sources: (1) many locals could be `const`, (2) `if (pamh)` wrappers around `pam_oauth_log()` are redundant (the function self-checks `!pamh` at entry, `src/http.c`), (3) C99 `bool` should be used for obviously-boolean variables (AGENTS.md already targets C99/C11).
- **Decisions & Rationale:** (1) Const-qualified every assigned-once local across all 8 `src/*.c` files (scalars + pointer-to-const for read-only pointees such as `const char *sec`/`*key` in config.c); deliberately did NOT introduce `T *const` (const-pointer) qualifiers. (2) Removed all 36 redundant `if (pamh)` wrappers (21 config.c incl. the `spec->reserved_note != NULL && pamh` compound, 5 http.c incl. the `CHECK_SETOPT` macro, 4 pam_module.c, 2 each identity/message/qr.c); KEPT exactly one at `message.c` present_signin_prompt Step 4c — it guards `pam_prompt()`, which genuinely requires a live pamh. identity.c's regerror+err_buf block became unconditional (regerror is the documented post-failed-regcomp idiom, pamh-independent). (3) Converted ~20 obviously-boolean locals to `bool`/`true`/`false` (+ `static bool qr_module_is_dark`), `#include <stdbool.h>` added per file; explicitly NOT converted: config_t fields and tri-state sentinels (`use_pkce`/`clickable_url` = 0/1/2), int success/fail return conventions, and any signature in include/ or src/device_flow.h (public/internal API, test-coupled). int→bool initializers use explicit `!= 0` where needed for `-Wconversion` cleanliness.
- **Gotchas & Lessons:** Const-qualifying out-parameters is the recurring trap — first run failed clang-tidy because `const token_phase_t poll_phase` is written through by `poll_for_access_token()` (`*phase = …`); reverted. Three earlier over-eager consts (`pw_buf_len` in the ERANGE growth loop, `aud_received_len`, `poll_phase`) were caught by re-reading/gates — always check a local is never written *through a pointer to it* before const-qualifying. Exit-code-only gate checks can hide warnings: `make` succeeds with warnings (no -Werror in the Makefile); the zero-warning criterion needs an explicit `grep "warning:"` (CI adds -Werror) — the re-run gate script includes GATE_*_NOWARN checks.
- **Verification:** All Linux-runnable gates green in the recreated `pamed-review` container (see `.agents/memory.local.md`): clang-format (CI-matching 18.1.x), gcc + clang builds and CMocka suites with **zero warnings**, the exact CI `clang-tidy src/*.c -- -Iinclude -D_GNU_SOURCE`, cppcheck and flawfinder CI invocations, `make test-sanitize CC=clang` (ASan+UBSan+LSan build and run). Host-side: `make check-scrub`, `make check-licenses` OK. Still requires CI on push: `e2e-sandbox`, `distro-build` (rpm/deb), `license-audit` workflows.
- **Follow-ups / Open Items:** Reviewer's `++i` remark needed no action. Consider whether the team wants `T *const` pointer-const style too (declined here); consider a future pass converting internal predicate *functions* to `bool` returns (kept `int` here to avoid header/test churn).

### 2026-12-07 — SECURITY.md vulnerability reporting aligned with the UIUC Cybersecurity Vulnerability Disclosure program

- **Task:** User: update the "Reporting a Vulnerability" documentation to make use of what is documented at <https://go.illinois.edu/vulnerability> (at minimum in `SECURITY.md`).
- **Decisions & Rationale:** Rewrote `SECURITY.md` "Reporting a Vulnerability" around the University of Illinois Cybersecurity Vulnerability Disclosure program: reporting address changed `help@ncsa.illinois.edu` → `securitysupport@illinois.edu`; added the program's report-contents list (description + impact, reproducible steps/PoC + screenshots/videos, logs, optional recommended solution — merged with the project-specific environment/dependency-versions item), the four-week review window (replacing "best-effort as maintainer resources permit"), a Safe Harbor & rules-of-engagement subsection (work with the team / respect privacy / act in good faith; no service disruption, no exfiltration, no unauthorized public disclosure), the `security@illinois.edu` program-questions address, and the no-compensation note. Program page linked via descriptive label (WCAG 2.4.4). Also synced the A09 answer in `CODE_RISK_DISCUSSION.md` (created earlier the same day) to the new channel. Kept `MODULE_MAINTAINER` (`include/metadata.h`) and the packaging maintainer fields on `help@ncsa.illinois.edu` — those are the general project contact, not the disclosure channel, and public-header/packaging changes require asking first.
- **Gotchas & Lessons:** The first edit attempt failed on an exact-match miss: the file says "report your findings **via** email" (the earlier read had shown "by email") — re-read the target lines immediately before editing after any failed match.
- **Verification:** Docs-only change (SECURITY.md + CODE_RISK_DISCUSSION.md); no code, config, or packaging touched — Linux build/test gates unaffected. Grep-verified no live doc references to the old reporting address remain (only `metadata.h`/packaging maintainer fields and the append-only historical entries in `CHANGELOG.md`/`memory.md`, all intentionally untouched).
- **Follow-ups / Open Items:** If the team wants the packaging maintainer contact moved to `securitysupport@illinois.edu` too, that is a version-synced change (metadata.h + spec + gen-changelog.py + build-deb.sh) requiring explicit approval; consider a CHANGELOG bullet for the disclosure-channel change at the next release.

### 2026-11-30 (follow-up 6) — Audit findings 1–3 fixed (review-guide resync, e2e fixture wording, VTE 5800 boundary test)
- **Task:** Author approved "Address findings 1-3" from the follow-up-5 audit.
- **Done:** (1) `docs/developer/review.md` resynced: "79-case" → "89-case"; `message.c` file-map entry now covers `clickable_url` (off by default, opt-in, `auto` via `terminal_supports_osc8()`) and the OSC 8 hyperlink strip in `is_safe_rendered_prompt()`; execution-flow step 4 and §3C Sanitization Functions updated to mention the clickable-URL decoration. (2) `tests/e2e/pam_oidc_device.e2e.conf` custom init_message now ends "Waiting for approval." (the v0.3.7 status-line wording) instead of the deprecated "completes automatically" clause. (3) `test_present_signin_prompt_clickable_url_auto` extended with both-sides boundary pins: `VTE_VERSION=5800` decorates, `5799` stays plain (existing 6800/5400 cases retained).
- **Design choice:** the boundary sub-cases extend the *existing* test rather than adding a new `cmocka_unit_test`, so the suite stays at 89 cases and the v0.3.7 CHANGELOG's "89-case CMocka suite" statement remains accurate without post-release changelog drift.
- **Verification:** container `make lint` + `make test CC=gcc` + `make test CC=clang` + `make test-sanitize CC=clang` → GATES_RC=0, 89/89 ×3; host `make sandbox` e2e → 9/9 scenarios (fresh run exercising the edited fixture). Working-tree diff: `.agents/memory.md`, `docs/developer/review.md`, `tests/e2e/pam_oidc_device.e2e.conf`, `tests/test_suite.c` — uncommitted, for the author to commit (suggested subject: `Resync dev review guide, retire deprecated e2e prompt clause, pin VTE 5800 boundary`).
- **Follow-ups / Open Items:** Finding 4 (int-only `interval`/`expires_in` acceptance — document or accept doubles) and finding 5 (`pam_sm_authenticate` size) remain Informational/open; tag `v0.3.7` per the author's call (pre-squash state was already verified release-ready).

### 2026-11-30 (follow-up 5) — Comprehensive pre-release audit of the squashed `Release v0.3.7` commit (3cf00ed)
- **Task:** "Perform a comprehensive review of this project" — ran all §10 audit passes (security, protocol, build/packaging, code-quality, sanitizer, e2e) against the branch now at `v0.3.6` + one squashed release commit.
- **Verification:** ALL GREEN — `make lint` LINT_RC=0 (clang-format/clang-tidy/cppcheck/flawfinder/check-scrub); CMocka 89/89 ×3 (gcc, clang, test-sanitize-clang SAN_RC=0); e2e sandbox 9/9 scenarios (fresh image build, arm64/Ubuntu 24.04); version 0.3.7 synced across all 5 locations; all 43 parser-table keys present in the shipped conf; CI workflows all `permissions: contents: read` + SHA-pinned checkout-only. No Critical/High/Medium/Low security or protocol findings (TLS both legs, scrub-before-release on every json_object_put/free, O_NOFOLLOW+0600/0640, strict Base64URL alphabet + pad≤2, RFC 8628 §3.2/§3.5 exact, RFC 7636 48B→64-char verifier, NumericDate int+double + non-finite rejection).
- **Findings (all Low/Informational, UNFIXED — presented to author):** (1) `docs/developer/review.md` stale: says "79-case CMocka suite" (now 89) and its file map predates `clickable_url`/`terminal_supports_osc8()`/OSC 8 (the 0.3.5 release resynced it; 0.3.7 broke the sync again — resync it before tagging). (2) `tests/e2e/pam_oidc_device.e2e.conf` custom init_message still ends "this session completes automatically once you sign in." — the exact clause 0.3.7 deprecated (harness asserts nothing against it; cosmetic). (3) No test pins the VTE_VERSION=5800 boundary (tests use 5400/6800). (4) Provider-response `interval`/`expires_in` accepted only as json_type_int — a spec-illegal JSON double silently falls back to defaults (safe, undocumented behavior). (5) `pam_sm_authenticate()` ~276 lines, largest function (sequential orchestration + cleanup; candidate for a future extraction).
- **Follow-ups / Open Items:** If the author approves: resync review.md, update the e2e fixture status line to "Waiting for approval.", add the VTE 5800 boundary test.

### 2026-11-30 (follow-up 4) — `clickable_url` default reverted to `false`; CHANGELOG consolidated into a single `[0.3.7]` dated 2026-12-01
- **Task:** Author: `auto` does not work over SSH without AcceptEnv/SendEnv tuning on both ends, so it should not be the default → default `false`. Also: recent commits missing from the CHANGELOG; restructure so all post-0.3.6 work sits under `[0.3.7]` with tomorrow's date (2026-12-01), merging `[Unreleased]` + `[0.3.7]`, and clean up items added since 0.3.6 that were later removed.
- **Decisions & Rationale:** (1) `src/config.c` `init_config_defaults()` now sets `clickable_url = 0`; the tri-state parser (`auto|true|false`) and the `auto` resolution path (`present_signin_prompt()`/`terminal_supports_osc8()`, DEBUG log line) stay available — the feature is simply opt-in now. Shipped conf, header Doxygen, README, getting-started (incl. both notes written while auto was the default), accessibility, and `.agents/context.md` all re-worded to "off by default / opt-in". The auto-resolution test now asserts the new off default renders plain even on an iTerm-identified session, then opts into `cfg.clickable_url = 2` for the auto scenarios; both default assertions (fixture mirror + minimal-valid) now expect 0. (2) The CHANGELOG had NO `[Unreleased]` section — post-0.3.6 entries already sat under `[0.3.7] - 2026-11-25` (written at release time, per project convention), but the three prompt commits (54f55a0, 4e3fd85, 237e5bc) were missing. Restructured to a single `## [0.3.7] - 2026-12-01` covering all post-0.3.6 work: added an "Added" entry for the clickable-URL feature and a "Changed" entry for the confirmation-prompt rewording, each describing only the FINAL state (opt-in `false` default; "Open the sign-in link above in a browser, then press [Enter].") — deliberately no mention of the intermediate `true`→`auto` defaults or intermediate prompt wordings; that is the "clean up added-then-removed" ask. The 0.3.6→0.3.7 version bump (metadata.h, spec, gen-changelog.py) already existed in-tree; no bump needed this round.
- **Gotchas & Lessons:** (a) `docs/accessibility.md` list continuations are indented with **2 spaces** — confirm exact indentation with `python3 -c` `repr()` before anchoring (the editor tool's "text not found" is usually an indent/whitespace mismatch, not content). (b) `include/pam_oidc_device.h` doxygen continuation prefixes (~46 spaces) can't be counted reliably by eye — use prefix-capturing `re.subn` in a script file written via the editor tool (this host mangles heredocs; write the .py to a file, then run it). (c) In Python `re` replacement strings, `\12` is parsed as group 12 — use `\g<1>` when a group reference is immediately followed by a digit.
- **Verification:** PASSED — pamed-review container: `make lint` clean; zero-warning gcc+clang; CMocka 89/89 ×3 (gcc, clang, test-sanitize-clang).
- **Follow-ups / Open Items:** 0.3.7 is uncommitted (branch `wglick/improvements7` sits on the now-stale commit 54f55a0 whose message says "defaulting to true"); commit the pending tree with a message reflecting the final opt-in state.

### 2026-11-30 (follow-up 3) — `[prompt] clickable_url` became tri-state `auto|true|false`, default `auto` (env allow-list detection)
- **Superseded (default only):** the `auto` default was later reverted to `false` — see the follow-up 4 entry above; the tri-state parser and auto-resolution path are unchanged.
- **Task:** After the default-OFF flip, author asked whether OSC 8 support could be auto-detected.
- **Decisions & Rationale:** True runtime probing (DA1/tty) is architecturally impossible for a PAM module: no raw terminal channel (prompts travel PAM conversation → sshd → SSH → client → terminal) and DA1 identifies the emulation family, not OSC 8 (xterm-identifying includes Terminal.app AND iTerm2; xterm itself lacks OSC 8). What IS available: the PAM environment. Added `CFG_VAL_OSC8_MODE` + `parse_osc8_mode()` (mirrors `parse_pkce_mode`: "auto"→2, bool forms→1/0); default 2. `present_signin_prompt()` copies the cfg and, when the copy is 2, resolves it via new static `terminal_supports_osc8(pam_handle_t *)`: allow-list on `TERM_PROGRAM` {iTerm.app, WezTerm, kitty, Alacritty, foot, WindowsTerminal} OR `VTE_VERSION` >= 5800 (VTE 0.58 first with OSC 8; value encoding = minor*100+micro, e.g. 0.68.1→"6801"). Safe direction ONLY: unknown → plain; a spoofed env value in the user's own session can at most reproduce explicit `true` (target is always the provider's validated https URL; rendered-prompt safety check applies regardless). Over plain SSH the vars reach the module only if sshd `AcceptEnv` forwards them, so auto ≈ off — the correct fail-plain outcome.
- **Gotchas & Lessons:** (a) libpam on Ubuntu 24.04: `pam_unsetenv` is NOT declared in `<security/*.h>` — use `pam_putenv(pamh, "VAR")` (bare name) to remove; test semantics hold either way (removed or empty → unknown terminal). (b) `pam_getenv` takes a non-const `pam_handle_t *` — keep the helper param non-const. (c) `parse_config_file` enforces required keys (client_id, the three endpoints, claim_regex) even for partial fixtures — config-parse tests need the full minimal prefix. (d) "iTerm2 link didn't render" is usually NOT an allow-list miss — it's env-var forwarding: stock sshd `AcceptEnv`/client `SendEnv` don't carry `TERM_PROGRAM`/`VTE_VERSION`, so over SSH `auto` resolves to plain. Added a DEBUG log of the resolution in `present_signin_prompt()` and a both-ends recipe (`AcceptEnv TERM_PROGRAM VTE_VERSION` + `SendEnv TERM_PROGRAM`) to docs/getting-started.md §4.
- **Verification:** PASSED — pamed-review container: `make lint` clean; zero-warning gcc+clang; CMocka 89/89 ×3 (gcc, clang, test-sanitize-clang). New tests: parser modes (auto/AUTO→2, true/1→1, false→0, invalid→-1 leaving member untouched); `present_signin_prompt` auto-resolution via real `pam_start`+`pam_putenv` with a PAM_TEXT_INFO-capturing conversation: iTerm.app→links, Apple_Terminal→plain (no ESC bytes), VTE_VERSION 6800→links / 5400→plain, neither→plain, explicit true beats negative terminal, explicit false beats positive one.
- **Follow-ups / Open Items:** Extending the allow-list (e.g. Kontour, newer Konsole) is a one-line change in `terminal_supports_osc8()` + the header/config doc lists.

### 2026-11-30 (follow-up 2) — `clickable_url` default flipped to OFF (opt-in) after real-world Terminal.app report
- **Superseded:** the hard default-OFF was later replaced by the `auto` default (follow-up 3, above).
- **Task:** Author saw the OSC 8 prompt rendered as literal `\033]8;;...\007` text in macOS Terminal.app.
- **Decisions & Rationale:** (1) The `\033`/`\007` view is an octal byte-dump (od -c style) from whatever tool displayed the prompt, but the underlying problem is real: macOS Terminal.app does NOT implement OSC 8, and a PAM module cannot reliably probe the presenting terminal's capabilities (prompt may travel over SSH; remote env like TERM_PROGRAM not propagated). (2) Fail-closed: `clickable_url` now defaults to **0** (`src/config.c`); feature is opt-in via `[prompt] clickable_url = true`, documented as such everywhere (shipped conf + header Doxygen + getting-started + accessibility + README + test comment + message.c header). Supported-terminal list in docs: iTerm2 ≥ 3.4.33, GNOME Terminal, kitty, WezTerm, foot, Alacritty ≥ 0.11, Windows Terminal.
- **Gotchas & Lessons:** `docs/accessibility.md` list continuations are indented with **2 spaces** (not 3) and line 36 contained a pre-existing DOUBLE space after "styling," — invisible in the read view, so editor `old_text` anchors kept failing "text not found". Diagnose with `sed -n 'N,Mp' file | hexdump -C` before assuming a tool round-trip bug. macOS `od` has no `-z`; use `hexdump -C`.
- **Verification:** PASSED — ubuntu:24.04 CI-mirror container (`pamed-review`): `make lint` clean, zero-warning gcc+clang builds, CMocka 87/87 both compilers, `make test-sanitize CC=clang` 87/87. The plain default-template render (zeroed config, `clickable_url = 0`) was already pinned byte-exact by the pre-existing default test, so default-off needed no new test; the OSC 8 tests still exercise the on-path via explicit `clickable_url = 1`.

### 2026-11-30 (follow-up) — Confirmation prompt reworded again: "Open the sign-in link above in a browser, then press [Enter]."
- **Task:** Author feedback on the 2026-11-30 wording: "press [Enter] to begin..." still implies Enter *starts* the sign-in, but from the user's view sign-in is already under way (they just opened the link).
- **Decisions & Rationale:** Drop the purpose clause entirely — the prompt now only orders the two actions: `"Open the sign-in link above in a browser, then press [Enter]. "` (period + trailing space). No "to begin"/"to continue" verb to misread. Also de-quoted docs that had quoted the exact old prompt (`docs/getting-started.md`, `docs/testing.md` ×3) in favor of stable paraphrases ("the confirmation prompt" / ""Enter" confirmation pause") so future rewordings don't stale them. `src/message.c` Step 4c comment updated to state the no-purpose-clause rationale.
- **Verification:** PASSED — ubuntu:24.04 CI-mirror container (`pamed-review`): `make lint` clean; zero-warning gcc+clang builds; CMocka 87/87 both compilers; `make test-sanitize CC=clang` 87/87. (No test asserts the `PAM_PROMPT_ECHO_ON` text; the e2e driver answers any prompt.)
- **Follow-ups / Open Items:** Grep targets for future rewording: "then press [Enter]", "clickable_url", "\]8;;".

### 2026-11-30 — Reworded Enter confirmation prompt; built-in default now renders OSC 8 clickable URLs (`[prompt] clickable_url`)
- **Task:** User feedback: pressing "Enter" read as if it would automatically open the approval window — (1) reword the confirmation prompt so users know they must open the link themselves; (2) assess OSC 8 terminal hyperlinks (`\e]8;;<url>\a<url>\e]8;;\a`) for clickable URLs without breaking WCAG 2.1 AA.
- **Decisions & Rationale:** (1) `src/message.c` Step 4c `PAM_PROMPT_ECHO_ON` text is now `"After opening the sign-in link above in a browser, press [Enter] to begin... "` (trailing space kept). (2) OSC 8 is accessibility-safe BY CONSTRUCTION here: the link's visible label IS the URL, so the URL is always plain, selectable text; no prompt information depends on link styling; the interaction stays keyboard-driven. New `[prompt] clickable_url` (bool, **default true**; set false for legacy terminals) affects ONLY the built-in default template — custom `init_message` renders as given (the safety check still accepts a well-formed sequence in one, undocumented). `render_prompt_message()`'s default branch wraps each URL in `\x1b]8;;%s\a%s\x1b]8;;\a` (URI == label == provider https URL; both URLs in the direct form, the plain URL in the plain form). `is_safe_rendered_prompt()` first runs new static `strip_osc8_hyperlinks()`: tolerates ONLY structurally exact openers (`ESC ] 8 ; ; <uri> BEL`, uri must pass `is_valid_https_url()` — rejects empty/non-https/control-byte URIs) and the exact close (`ESC ] 8 ; ; BEL`); nested, unclosed, or any other control byte fails closed; stripped remainder (labels included) still faces the plain per-line `is_safe_terminal_string` check.
- **Gotchas & Lessons:** (a) `bugprone-not-null-terminated-result` (clang-tidy): the close sequence is 6 bytes (`"\x1b]8;;\a"` = ESC ] 8 ; ; BEL) and the opener prefix 5 — I first passed length+1 to `strncmp`, which reads past the literal's NUL; use the exact literal length. (b) The `editor` tool intermittently failed on a multi-line `old_text` in `docs/getting-started.md` that visually matched (round-trip mismatch) — a smaller single-sentence anchor worked; consistent with the backslash/quote-heavy anchor gotcha. (c) Grep targets for future rewording: "press [Enter] after opening the sign-in link", "clickable_url", "\]8;;" (old "Press [Enter] to begin" survives only in CHANGELOG history).
- **Verification:** PASSED — ubuntu:24.04 CI-mirror container (`pamed-review`): `make lint` clean (format/tidy/cppcheck/flawfinder/scrub), zero-warning gcc AND clang builds, CMocka 87/87 under both compilers, `make test-sanitize CC=clang` 87/87. New test pins: exact-byte default-template renders for direct + plain forms with `clickable_url = 1`; well-formed https link in a custom template renders; `http://` link URI, unclosed sequence, and an ESC inside the link label each fail; config parse round-trips `clickable_url` (default 1; `false` → 0). Docs updated: `config/pam_oidc_device.conf`, `include/pam_oidc_device.h` (field + render docs), `docs/getting-started.md` ([prompt] sample + accessibility note + clock note), `docs/accessibility.md` (supplemental decoration + opt-out), `docs/testing.md` (3 quotes), `README.md` (sample + new bullet), `.agents/context.md` §4.3 invariant. `make sandbox` NOT re-run locally: the e2e conf uses a custom `init_message`, so the OSC 8 default path is not exercised by it — CI's sandbox confirms e2e behavior as before.
- **Follow-ups / Open Items:** DEFAULT-ON was later reversed — see the 2026-11-30 (follow-up 2) entry (`clickable_url` now defaults off after a Terminal.app field report). CHANGELOG has no Unreleased section; a 0.3.8 entry is written at release time.

### 2026-11-28 — Comprehensive review per docs/developer/review.md + comment-simplification pass (comments only)
- **Task:** User asked for a comprehensive review focused on `docs/developer/review.md`, plus simplifying C-source comments to "what is happening" (drop historical context / memories of changes over time).
- **Review outcome (no defects found):** all §3 domains A–E verified against source — scrub-before-free/put discipline on every exit path, size_t overflow guards in `build_form_postfields`/`write_callback`/`getpwnam_r` doubling loop (all bounded, e.g. ≤1 MiB), `load_config` fd-based stat (no TOCTOU) with O_NOFOLLOW/O_CLOEXEC/S_ISREG/uid-0/0600-0640, terminal-injection validators (incl. line-by-line `is_safe_rendered_prompt` and `pam_oauth_log` C-escaping), PKCE 48-byte CSPRNG/S256, strict base64url (total-pad > 2 rejected) + finite exp/nbf + fail-closed iss/aud, explicit `CURLOPT_PROXY`/`NOPROXY` (env bypass blocked) + proxy TLS pinning, monotonic deadline + zero/negative-timeout refusal. Two non-issues noted: `is_valid_https_url` accepts empty authority (`https:///x`) — curl resolution fails, no security impact; `secure_zero_json_tree` scrubs json-c string leaves only.
- **Comment edits (comments-only, `git diff`-verified no code touched):** `src/pam_module.c` (form-field capacity "exactly at capacity today"; "Extracted from the polling loop" x2; "matching the original combined condition"; stale "ID-token payload trees" → "token payload trees"), `src/config.c` ("historical default \"^(.*)$\"", "keeps the historical split behavior"), `src/message.c` (file-header "Extracted from src/pam_module.c"), `src/device_flow.h` (USER_NOTICE macro: removed the distro-CI `R_X86_64_PC32` failure anecdote, kept the one-line macros-not-const-globals rationale), `include/pam_oidc_device.h` (`JSON_ARRAY_IDX`: removed "An earlier shim that narrowed the index to `int` … was wrong"). Current-behavior "why" (security rationale, RFC refs, PII redaction policy, PIC rationale) deliberately KEPT — only history/changelog-style memory was removed.
- **Verification:** full gate set green in the recreated `pamed-review` container (ubuntu:24.04, /work, clang-format 18.1.3 = CI): `make lint` OK, gcc & clang zero-warning builds, 87/87 CMocka under both compilers, CI clang-tidy gate rc 0, `make test-sanitize CC=clang` 87/87. e2e-sandbox / rpm / deb / license-audit not re-run — comment-only diff with zero behavioral change; CI covers them.
- **Follow-ups / Open Items:** none. The pre-existing local CHANGELOG.md working-tree edit is NOT part of this change.

### 2026-11-25 — Vendor-neutral wording in the README (Entra no longer the default example)
- **Task:** User noted the README (and perhaps other docs) reference Entra ID as the default example; wants to stay more vendor-neutral.
- **Decisions & Rationale:** Grep audit of all `entra|azure|okta|auth0|keycloak|cilogon|google` mentions found the skew concentrated in exactly two README lines: (1) intro provider list led with "Microsoft Entra ID, Okta, Keycloak, Auth0" → reordered to "Keycloak, Okta, Auth0, CILogon, or Microsoft Entra ID" (no vendor leads; CILogon added for research-env parity with `examples/`); (2) the only vendor-specific Use Case bullet "Local accounts need to be tied to Entra ID identities." → "…tied to identities in your organization's identity provider." **Deliberately NOT touched** (record so a future session doesn't "fix" these): `examples/` (entra_id.conf is one of three shipped archetypes; PKCE matrix cites vendor behavior factually), `docs/jwt-validation.md` §3 (per-provider issuer/audience URL reference), `docs/getting-started.md` / `docs/threat-model.md` / `docs/testing.md` (enumerate the *shipped* templates/test resources), code comments (`include/pam_oidc_device.h`, `src/jwt.c`, `tests/test_suite.c`, `config/*.conf` — document actual provider behaviors: no device-flow `id_token`, v2.0 discovery lacks `device_authorization_endpoint`), and CHANGELOG history / this log.
- **Verification:** docs-only; CHANGELOG [0.3.7] Documentation gains a bullet noting the scope boundary.
- **Follow-ups / Open Items:** none.

### 2026-11-25 — Removed `docs/security.md` as redundant; consolidated into the threat model
- **Task:** User observed that `docs/security.md` ("Security & Credential Handling") is not linked from `SECURITY.md` and suspected it duplicated the threat model; asked whether it could be folded into `SECURITY.md` / the threat model.
- **Decisions & Rationale:** Audited all five H2 sections against `docs/threat-model.md`: "Volatile Memory Scrubbing" (⊂ threat-model §2), "Terminal Injection Defense" (⊂ §1), "User Code Format" (⊂ §1 — nearly verbatim: "sanitizer enforces terminal safety only — not code *format*"), "Zero Disk Footprint" (⊂ §2, but only implicitly — the explicit "never written to disk or to swap" line lived only in security.md/README), and "Client Authentication" (the only unique item: `client_secret_post` only, `client_secret_basic` unsupported — also documented in `include/pam_oidc_device.h` `client_secret` doc and `src/pam_module.c` comments). Chose consolidation into `docs/threat-model.md` rather than `SECURITY.md` (which is the disclosure-policy page + doc index; its index already pointed at the threat model, and the security.md opener itself just pointed back). Folded: "Zero Disk Footprint" → new §2 bullet; "Client Authentication" → new §6 "Client-Authentication Transport" bullet (transport-security topic; includes the `client_secret_jwt`/`private_key_jwt` non-support note from the CHANGELOG [0.3.0] entry). Deleted the file. Link cleanup: README docs-table row and README "Security & Credential Handling" section (dropped the security.md link; the summary now stands alone and links only to the threat model), `.agents/context.md` §8 long-guide list. Historical `CHANGELOG.md` [0.3.6] restructuring bullets and this memory log were intentionally left untouched (historical record). `SECURITY.md` needed no change.
- **Verification:** grep sweep confirms no live links to `docs/security.md` remain (only historical CHANGELOG [0.3.6] and memory-log mentions); docs-only change, no build gates.
- **Follow-ups / Open Items:** none; committed on `wglick/improvements7` with the rest of the 0.3.7 doc work.

### 2026-11-23 — Device-flow "two devices" wording softened to "two sessions" (docs-only)
- **Task:** User observed that the docs phrase device-flow authorization as "on any other device" / "splits sign-in across two devices", but users commonly approve in a browser on the *same* host (HPC login node, desktop workstation); RFC 8628 does not mandate physical device separation.
- **Decisions & Rationale:** Docs-only wording fix — no code, no threat-model security change. The security boundary is the *session* (terminal session vs. authenticated browser session), not hardware: device-code secrecy, per-session credential isolation, and the approval page's phishing resistance all hold with a same-host browser. The threat model's "physically **or** logically separated" assumption already permitted it; only the user docs overstated the physical split.
- **Docs:** `docs/device-flow.md` ("two sessions … same device or on different ones"; step 3 "on *another* device — or in a browser on the same machine"; PAM-mapping "in a browser — usually on a second device"); `README.md` (lead-in, §1 "two sessions", Figure-1 caption, mermaid actor → `User (browser session)`, feature line "approval in the browser"); `docs/threat-model.md` (§1 component row "a web browser (on the same host or a separate one)"; §3 assumption generalized "SSH session" → "login session (e.g., an SSH session)" + same-host "logically separated" clarification); `docs/getting-started.md` (two NOTE imperatives → "in your browser"); `docs/testing.md` (manual-flow steps → "in a browser"); `config/pam_oidc_device.conf` (`[qr] uri` comments → "the device with the browser"). `CHANGELOG.md` [0.3.7] new `### Documentation` bullet.
- **Verification:** None needed (docs/comments only). Deliberately *kept* "second device" in `docs/testing.md` sandbox notes (the mock IdP involves no browser at all) and in the `tests/e2e` sandbox prompt string (the sandbox browser is outside the container by construction).
- **Follow-ups / Open Items:** fold into the release-prep commit on `wglick/improvements7` with the rest of the 0.3.7 work.

### 2026-11-23 — Comma-bearing `audience` matched as a literal; mismatch length now raw-value length (`src/jwt.c`)
- **Task:** CILogon OA4MP sign-in was rejected at `verify_jwt_claims = true`: the OA4MP audience `cilogon:oa4mp,2012:/client_id/<md5>` is a single literal string whose embedded comma is part of the versioned namespace, but `verify_token_metadata()` Step 6 ran it through `strtok_r(aud_cfg_copy, ",")` so it fragmented into two non-matching candidates. Secondary: the PII-safe mismatch line reported the JSON *representation* length (66 for that aud: quotes + escaped `\/`), disagreeing with the DEBUG dump that prints the 62-character unescaped value.
- **Decisions & Rationale:** Option A (exact-match-first, comma-split fallback). The entire configured `audience` value is whitespace-trimmed and matched first via new `static int aud_value_matches(struct json_object *j_aud, const char *candidate)` (string exact-equality or any array member exact-equality — RFC 7519 §4.1); only when the whole value misses does the `strtok_r` comma list run, so multi-audience lists behave exactly as before. Known accepted edge: a token whose `aud` string literally equals the whole untrimmed-list text (e.g. `"aud-1, aud-2"`) is now also accepted — fail-safe direction, documented in the docblock. Mismatch length: string claims log `strlen(json_object_get_string())` (raw, equals the dump text); array claims keep the compact JSON length via `json_object_to_json_string_ext(…, JSON_C_TO_STRING_NOSLASHESCAPE)`.
- **Code:** `src/jwt.c` — new helper above `verify_token_metadata()`; Step 6 two-phase match; mismatch-length branch split on `json_type_string`. Docblock `@note` added for the audience match order.
- **Tests:** 3 new CMocka in `tests/test_suite.c` (registered after `test_jwt_audience_array`): `test_jwt_audience_comma_bearing_value` (OA4MP literal accepted; different client's OA4MP identifier rejected), `test_jwt_audience_comma_list` (`"aud-1, aud-2"` list still matches fragment `aud-2`; outside-list rejected), `test_jwt_audience_mismatch_length` (log capture at `loglevel = error`: asserts `received value length: 62` and NOT `66`).
- **Docs:** `docs/jwt-validation.md` (Option-Parameters row + new NOTE block on comma-bearing values + Troubleshooting length semantics); `include/pam_oidc_device.h` `audience` field doc; `CHANGELOG.md` [0.3.7] new `### Fixed` bullet.
- **Verification:** Container gates green (`pamed-review` @ `/work`): gcc & clang zero-warning builds, **87/87** CMocka under both compilers (84 + 3 new), ASan+UBSan+LSan 87/87, `make lint` OK, CI clang-tidy gate 0 warnings.
- **Follow-ups / Open Items:** commit on `wglick/improvements7`, fold into release-prep `2427007` / tag `v0.3.7` with the rest of the 0.3.7 work.

### 2026-11-23 — JWT `iss`/`aud`/`exp`/`nbf` dump lowered from VERBOSE to DEBUG
- **Task:** User: "I am fine with both loglevel debug and verbose both displaying the actual jwt audience and issuer values. It does not need to be limited to either debug or verbose. This data is less sensitive or PII than user claim data." — superseded the VERBOSE-only gate from the immediately preceding entry.
- **Decisions & Rationale:** `verify_token_metadata()`'s claim dump in `src/jwt.c` now gates on `LOGLEVEL_DEBUG` (prints at debug AND verbose; still silent at none/error/info). Rationale: `iss`/`aud`/`exp`/`nbf` are tenant/client/numeric identifiers, not PII, so they may value-log one level below the PII-bearing UserInfo/group-claim dumps, which stay VERBOSE-only. Mismatch lines below DEBUG remain length-only (unchanged). Follow-up same session: the two VERBOSE dumps in src/identity.c (group claim, UserInfo claims) were switched from serializer flag 0 to JSON_C_TO_STRING_NOSLASHESCAPE (src/jwt.c already used it), so URL/URN-style values are copy-paste safe; both dump tests now carry slash-bearing values pinning the unescaped output; CHANGELOG [0.3.7] identity bullet notes the unescaped-slash serialization.
- **Code:** `src/jwt.c` dump gate `LOGLEVEL_VERBOSE` → `LOGLEVEL_DEBUG` (+ inline comment), docblock `@note` reworded. Test renamed `test_jwt_verbose_claim_dump` → `test_jwt_claim_dump_debug_and_above` (registration + forward-decl comment updated): DEBUG asserts all four `JWT claim '…'` lines; VERBOSE re-asserts them; INFO (below the floor) and NONE assert no `JWT claim '` line.
- **Docs:** `docs/jwt-validation.md` Troubleshooting now says `loglevel = debug` (or `verbose`); `docs/getting-started.md` §7 level table moves the JWT-claim mention from the `verbose` row to the `debug` row; `docs/threat-model.md` PII-safe bullet now says "logged by value from `DEBUG` upward (one level below the UserInfo dumps); below `DEBUG` … length only"; `CHANGELOG.md` [0.3.7] bullet reworded to "Debug-and-above logging…".
- **Verification:** full gate set re-passed in the pamed-review container (gcc/clang zero-warning, 84/84 CMocka both compilers, ASan/UBSan/LSan 84/84, clang-tidy + make lint green), including the NOSLASHESCAPE extension and the new slash-pinning assertions. Gotcha: a C string literal with a single backslash before a slash (\/ in source) is NOT a literal backslash-slash - unrecognized C escapes drop the backslash, so a negative escaped-value needle silently becomes the plain form; such asserts need two source backslashes (\\/).
- **Follow-ups / Open Items:** commit on `wglick/improvements7`, fold into release-prep `2427007` / tag `v0.3.7` with the rest of the 0.3.7 working-tree changes.

### 2026-11-23 — LOGLEVEL_VERBOSE dump of JWT `iss`/`aud`/`exp`/`nbf` claims in `verify_token_metadata()`
- **Task:** User: "if logging level is set to verbose, can it display the audience, issuer, etc. claims when verify_jwt_claims is set to true? Otherwise how are you supposed to figure out what these should be set to." — the mismatch lines (post-F7 redaction) log only the received value LENGTH, giving operators no way to discover correct `issuer`/`audience` values.
- **Decisions & Rationale:** `iss`/`aud`/`exp`/`nbf` are tenant/client/numeric identifiers, not PII, so logging their values at VERBOSE is consistent with the redaction policy ("values only at VERBOSE" — same tier as the UserInfo/group-claim dumps). Implemented in `src/jwt.c` `verify_token_metadata()`: right after payload-JSON parse (before step 3), a scoped loop over `{"iss","aud","exp","nbf"}` emits `JWT claim '<name>': <compact JSON>` via `json_object_to_json_string_ext(obj, 0)` (NULL-guarded) at `LOGLEVEL_VERBOSE`; missing claims are simply skipped. Placed before exp/nbf/iss/aud evaluation so the dump also covers expired/not-yet-valid/missing-`exp` rejection paths. Below VERBOSE, mismatch lines remain length-only (unchanged). Docblock `@note` added. Docs updated: `docs/jwt-validation.md` Troubleshooting now says `loglevel = verbose` and the two `received: '...'` bullets (stale — they predate F7's length-only redaction) now point at the `JWT claim 'iss'`/`'aud'` lines; `docs/getting-started.md` §7 verbose row; `docs/threat-model.md` PII-safe logging bullet.
- **Tests:** new `test_jwt_verbose_claim_dump` (registered after `test_jwt_mismatch_claims`): VERBOSE + passing check asserts all four `JWT claim '…'` lines via `captured_syslog_contains` (hash/claim-order-independent); DEBUG + passing check asserts NO `JWT claim '` line reached the log. Reuses the existing valid-JWT base64 payload from `test_jwt_valid_metadata`.
- **Verification:** Container gates green (ubuntu:24.04 / `pamed-review`): gcc & clang zero-warning builds, **84/84** CMocka under both compilers (83 + 1 new), `make lint` OK (clang-format/clang-tidy/cppcheck/flawfinder/memory-scrub), CI clang-tidy gate clean, ASan+UBSan+LSan 84/84.
- **Gotchas & Lessons:** json-c's `json_object_to_json_string_ext(obj, 0)` escapes `/` as `\/` by default — the dumped `iss` URL came out as `"https:\/\/sts.windows.net\/tenant\/"`, unusable for copy-paste into the config. Fix: pass `JSON_C_TO_STRING_NOSLASHESCAPE`. (The identity.c group/UserInfo dumps use flag `0` and only matter there when group names contain `/`; noted, not changed.) The test initially failed on exactly this mangling. Also: `test_pam_noop_conv` is defined late in the suite (near the log-drop test), so any earlier test using it needs the forward declaration added near the syslog-capture helpers.
- **Follow-ups / Open Items:** same as the group-claim entry — commit on `wglick/improvements7`, fold into release-prep `2427007` / tag `v0.3.7` with the rest of the 0.3.7 working-tree changes.

### 2026-11-23 — `group_claim_delimiter` config option for string-typed group claims
- **Task:** User's IdP returns `member_of` as a **semicolon-joined plain string** of URNs; suspected the source couldn't split it for `allow_groups`/`deny_groups` comparison and asked whether an optional delimiter option was needed.
- **Diagnosis:** `verify_group_membership()` (src/identity.c) treated a string claim with no comma as a SINGLE group name (`strtok_r` split was hard-wired to `","`) — the whole `;`-joined string never matched.
- **Decisions & Rationale:** new `[access]` key **`group_claim_delimiter`** — a *single printable ASCII char* (0x21-0x7E), default `,` (byte-compatible). Single char, not a free-form string, because `strtok_r`'s delimiter is a character *set* (a `"; "` value would also split on plain spaces inside group names); mirrors the existing `block_char` pattern (`parse_qr_block_char`-shaped `parse_group_claim_delimiter`, new `CFG_VAL_GROUP_CLAIM_DELIMITER` kind, `CK_GROUP_CLAIM_DELIMITER` seen-bit, `char group_claim_delimiter[2]` in config_t). `strtok_r(val_copy, delim, …)` now takes the configured char; runtime fallback to `","` when the member is empty (config_t values not built via `load_config()` in tests) so strtok_r never sees an empty set. Arrays unaffected. Trim behavior of existing per-entry whitespace handling preserved. Docs: access-control.md §2 table row + new "#### 4. Delimited JSON String (Custom Separator)" example; sample conf commented line; header doxygen + identity.c docblock updated.
- **Tests:** `test_verify_group_membership_delimiter` (semicolon allow match, deny precedence, no-match deny, whitespace-after-delimiter trim, unset-delimiter fallback = unmatchable whole string, array claim ignores delimiter) + `test_parse_group_claim_delimiter` (valid `;` parses; `ab`, empty, duplicate → parse fails); both registered in the cmocka list. `init_config_defaults()` in the suite now sets the `,` default; default-preservation + full-section parse assertions extended.
- **Verification:** Container gates green (ubuntu:24.04, repo mounted at `/work`): gcc & clang zero-warning builds, **83/83** CMocka under both compilers (81 + 2 new), `make lint` OK (clang-format/clang-tidy/cppcheck/flawfinder/scrub), ASan+UBSan+LSan 83/83 clean.
- **Gotchas (verification infra):** (a) The Makefile has **no header dependencies** — after an `include/` change, stale `.o` files with the old `config_t` layout caused 3 spurious failures (`test_prompt_rendering`, `test_qr_render_*`: struct offsets shifted by the inserted member); always `make clean` after touching headers. (b) `clang-format -i` was needed on `src/config.c` (enum comment column) and `include/pam_oidc_device.h` (whole struct comment-column realignment — large but mechanical diff).
- **Follow-ups / Open Items:** fold into the pending commit stack on `wglick/improvements7` (commit + rebase/amend into `2427007` before `v0.3.7` tag, packages after).

### 2026-11-23 — Extension: LOGLEVEL_VERBOSE dumps EVERY UserInfo claim (name + value)
- **Task:** User follow-up to the group-claim log: "perhaps all found claims should be logged when at verbose logging level."
- **Decisions & Rationale:** `verify_userinfo_identity()`'s existing VERBOSE claim-NAME listing now dumps each claim as `UserInfo claim '<name>': <compact JSON value>` via `json_object_to_json_string_ext(it.val, 0)` (NULL-guarded → `(unserializable)`); non-printable claim names still withheld (value still logged); truncation note now "32 of %zu claims shown"; `names_left` → `claims_left`. This supersedes the "names only at VERBOSE" wording in: `src/identity.c` comment block, `src/pam_module.c` step-8 comment, `docs/threat-model.md` PII bullet, `docs/getting-started.md` §7 verbose row, `docs/access-control.md` §2 Troubleshooting, and the CHANGELOG `[0.3.7]` bullet (rewritten to cover both the full dump and the group-claim line at the decision point). Routine levels (info/debug) unchanged.
- **Gotchas & Lessons:** `pam_oauth_log()` (src/http.c:53) C-escapes the ENTIRE formatted line before `pam_syslog` (non-printable bytes → `\n`/`\r`/`\t`/`\xHH`), so untrusted claim names AND values are safe to log without extra escaping; the name-withholding check is PII-by-design, kept. `json_object_iter` exposes `.val` directly. No existing test pinned the old "UserInfo claim present:" lines (grep-verified before rename).
- **Tests:** new `test_verify_userinfo_identity_verbose_claim_dump` (first test of `verify_userinfo_identity()`, declared in src/device_flow.h which the suite already includes): VERBOSE asserts each of 3 claim lines present by substring (hash-order-independent), no truncation line; DEBUG asserts NO `UserInfo claim '`/`UserInfo claim (` lines + PII-safe receipt present. Capture infra: weak `pam_syslog` now also fills a 32-entry `g_captured_syslog_ring` (+`captured_syslog_contains()`/`reset_captured_syslog_ring()`) because the dump is at the START of the sequence, not the end (prev/last buffers can't see it).
- **Verification:** container gates green (ubuntu:24.04, mirrors CI): gcc/clang zero-warning builds, **81/81** CMocka under both compilers (80 + new test; the test's first regex `^[a-z]+$` had zero capture groups → `claim_capture_group=1` failed at `re_nsub` → PAM_AUTH_ERR; fixed to `^([a-z]+)$`), `make lint` OK, clang-format/clang-tidy clean, ASan/UBSan/LSan 81/81.
- **Follow-ups / Open Items:** same as the 2026-11-23 group-claim entry (commit on `wglick/improvements7`, then rebase/amend into release-prep `2427007` or keep separate before tagging `v0.3.7`).

### 2026-11-23 — LOGLEVEL_VERBOSE group-claim content log in `verify_group_membership()`
- **Task:** User: when verbose logging is on, log the content of the `group_claim_field` claim — especially when `allow_groups`/`deny_groups` don't match — if not a security concern.
- **Decisions & Rationale:** Security is a non-issue: the established redaction policy (F7, 2026-11-17) is "below VERBOSE log claim names + lengths; values only at VERBOSE", and `verify_claim()` already logs the raw identity claim value at VERBOSE. `pam_oauth_log()` additionally C-escapes every untrusted byte and truncates to 8192, so provider-supplied claim content cannot forge/garble syslog. Implementation: one `pam_oauth_log(..., LOGLEVEL_VERBOSE, LOG_DEBUG, "Group claim '%s' content: %s", target_field, json_object_to_json_string(j_group))` in `src/identity.c` right after the missing/null-claim check (so it fires before allow/deny evaluation and covers every later fail path; NULL-guarded since json-c's serializer can fail allocation). Doxygen updated. Docs: new `### Troubleshooting` subsection in `docs/access-control.md` §2; `verbose` row in `docs/getting-started.md` §7 mentions raw claim values. CHANGELOG `[0.3.7]` gained a second `### Changed` bullet.
- **Gotchas & Lessons:** (a) The weak `pam_syslog` capture in `tests/test_suite.c` kept only the LAST line — the new log is always followed by the outcome line, so a `g_captured_syslog_prev_line[8192*4+1]` buffer (memcpy-shifted on every call) was added to assert the content line; the pre-existing tests are unaffected (they assert only `g_captured_syslog_line`/counts). (b) `json_object_to_json_string()` emits compact JSON: array `["users","developers"]` (no spaces), string claims JSON-quoted (`"users, sysadmins"`). (c) `pam_oauth_log` is NULL-`pamh`-safe, so the existing group tests that pass `pamh = NULL` needed no change.
- **Verification:** Container gates (ubuntu:24.04) all green on final state: gcc & clang builds zero-warning; 80/80 CMocka under both compilers (incl. new `test_verify_group_membership_verbose_claim_log` — 3 scenarios: verbose mismatch, verbose match, debug no-claim-value); `make lint` OK (clang-format/clang-tidy/cppcheck/flawfinder/memory-scrub); CI clang-tidy gate clean; ASan+UBSan+LSan 80/80.
- **Follow-ups / Open Items:** Gotcha worth remembering: json-c's `json_object_to_json_string()` is *pretty* (spaces around array brackets); the log uses `json_object_to_json_string_ext(j_group, 0)` for the compact form that docs/CHANGELOG show. Sits on top of committed release-prep `2427007` (0.3.7); nothing committed yet for this feature.

### 2026-11-23 — Prepared 0.3.7 release: `[0.3.7]` changelog section + version bump across five synced sources
- **Task:** User: create a new version 0.3.7 in the CHANGELOG and include the "auto-completes on sign-in" prompt-clause removal as part of it; scope confirmed via question as a FULL bump (not CHANGELOG-only).
- **Decisions & Rationale:** Added `## [0.3.7] - 2026-11-23` with a single `### Changed` bullet (the prompt-clause drop; it is the only change since the `v0.3.6` tag — `git log v0.3.6..HEAD` is empty, all changes are uncommitted working-tree edits). Version literal bumped across exactly the five synced sources: `include/metadata.h` (`MODULE_VERSION "0.3.7"`), `Makefile` (`VERSION ?= 0.3.7`), `packaging/pam_oidc_device.spec` (`%global mod_version 0.3.7`), `packaging/gen-changelog.py` (`default_ver` fallback `'0.3.7'`), `.agents/context.md` (project identity `v0.3.7`). CHANGELOG history entries (0.3.4 "auto-completes" quote, all `## [0.3.x]` sections) deliberately untouched — past releases are never rewritten.
- **Gotchas & Lessons:** (a) Keep-a-Changelog format here has NO trailing compare-link section at the bottom of `CHANGELOG.md` — new sections just go above the latest dated section after the intro. (b) 0.3.7 is NOT yet a commit: the prompt change + version bump are all uncommitted; tag `v0.3.7` only after the release commit (0.3.6 precedent: tag on release day).
- **Verification:** Grep confirms `0.3.7` at all five synced locations plus the CHANGELOG heading; repo-wide grep shows no `0.3.6` references left outside CHANGELOG history and `.agents/memory.md`. `python3 packaging/gen-changelog.py` emits `* Mon Nov 23 2026 … - 0.3.7-1` (1 bullet) ahead of `0.3.6-1` (4 bullets) — matches the 0.3.6 verification precedent. No gate re-run: version literals only; the prompt-change code was already fully gated (verify3.log, 2026-11-23).
- **Follow-ups / Open Items:** Commit the working-tree changes (prompt rewording + version bump + docs + memory) and tag `v0.3.7` on release day. `make rpm`/`make deb` will pick up the new literal at release.

### 2026-11-23 — Dropped the "auto-completes on sign-in" clause from the built-in prompt

- **Task:** Author found the default prompt's trailing clause ("Waiting for approval (expires in 2m; auto-completes on sign-in).") confusing — it meant "the terminal login completes on its own once the browser sign-in is done". After discussion the decision was to drop it entirely (ambiguity: terminal vs. browser sign-in; and many IdPs require an explicit "Allow" click after sign-in, so "on sign-in" was also mildly inaccurate). New status line: `Waiting for approval.` (no known window / `show_expiry = false`) or `Waiting for approval (expires in 2m).` (show_expiry + known window).
- **Decisions & Rationale:** `render_prompt_message()`: `status_clause` is now `""` or `" (expires in %s)"` — no embedded period; buffer shrunk `[64]` → `[32]`; both built-in template forms end in `"Waiting for approval%s.\n"` (period moved INTO the template — it previously lived inside the clause). `CHANGELOG.md` 0.3.4 entry keeps the old wording (never rewrite past releases; no Unreleased section exists — entries are written at release time). Custom templates, the `{expiry}` token, and `show_expiry` semantics are unchanged. Wording updated in: `src/message.c`, 7 exact-string asserts in `tests/test_suite.c`, `include/pam_oidc_device.h` (show_expiry field doc), `config/pam_oidc_device.conf`, `docs/getting-started.md`, `README.md` (rendered-prompt samples).
- **Gotchas & Lessons:** (a) Emptying the clause silently dropped the status line's trailing period — the first container run failed `test_prompt_rendering` on all no-clause variants; the fix is the period in the template literal, not the clause. (b) The `editor` tool could not match multi-line `old_text` containing literal `\n` escapes in `src/message.c` template lines; a Python `str.replace` using `chr(92)` was reliable. Grep targets for future prompt-wording changes are now: "Sign in via browser", "Manual entry:", "Waiting for approval", "expires in" (the "auto-completes on sign-in" target is obsolete — it survives only in CHANGELOG 0.3.4 history and in this log).
- **Verification:** PASSED — full CI-mirrored gate set in an `ubuntu:24.04` Docker container: `make lint` (clang-format / clang-tidy / cppcheck / flawfinder / memory-scrub all OK), zero-warning gcc and clang builds, CMocka suite 79/79 under both compilers, standalone `clang-tidy src/*.c -- -Iinclude -D_GNU_SOURCE`, and `make test-sanitize CC=clang` (ASan/UBSan/LSan, 79/79). Docker e2e sandbox not re-run — the rendered-prompt change is pinned by the unit asserts above; CI's `make sandbox` will confirm end-to-end.
- **Follow-ups / Open Items:** None. If the author ever rewords (rather than drops) the clause, only `src/message.c`, the 7 test asserts, the header field doc, and the four docs/config samples need to move together.

### 2026-11-19 — Threat Model review + de-duplication pass
- **Task:** User asked for an accuracy/readability/best-practice review of docs/threat-model.md, noting it seemed verbose.
- **Decisions & Rationale:** (1) Verified every concrete claim against source: all 19 cited function names exist; user-code 64-byte + charset limit matches `is_safe_user_code()` (config.c:187); 256 KiB cap, redirects disabled, 429/5xx backoff, jwks_url/introspection_endpoint accepted-but-unused with load-time notices, use_pkce three-state + auto-probe heuristic, config O_NOFOLLOW/S_ISREG/uid-0/0600-0640 checks all confirmed accurate. (2) Conclusion: length is justified for a PAM security-architecture doc, but redundancy hurt readability — the same 3 facts (PKCE-doesn't-stop-phishing; "prompt reaches attacker not approver"; PAM_RHOST identifiability) were each stated 2-3 times. (3) Applied: three essay Threat-Matrix rows (phishing, interception, rate-limit) shrunk to summary + §-cross-ref; "Key finding" NOTE callout added after intro naming device-code phishing as top residual risk; the Trust-relationships table under Figure 1 replaced with a one-line pointer (figure edge labels already carry the protection details); PAM_RHOST wording corrected in §8/§9 to "exposed to the PAM service, set by the SSH service" (module does not read it — only mentioned in message.c comment); §6 "stopwatch" aside trimmed.
- **Gotchas & Lessons:** the editor tool's `old_text`/`new_text` must contain real newlines — a multi-line old_text written with literal backslash-n sequences fails "text not found" without a helpful diff. The read_files tool returned stale "outdated" content for threat-model.md line ranges in this session; fall back to `sed -n` for reading edited files.
- **Verification:** `python3 /tmp/mdcheck.py` clean (only false-positive in-code-fence heading hits); matrix still references §7/§8/§9 which remain the full-analysis homes; no content deleted, only deduplicated.
- **Follow-ups / Open Items:** none.

### 2026-11-19 — SECURITY.md: vulnerability reporting moved to top with callout
- **Task:** User: the report-a-vulnerability information in SECURITY.md was buried at the bottom; make it catch immediate attention.
- **Decisions & Rationale:** Moved "Reporting a Vulnerability" to the first H2 (ahead of "Security Documentation"), reordered the ToC to match, and added a GitHub-native `> [!IMPORTANT]` alert callout at the very top of the section: "Do not open a public issue or discuss it publicly. Report it privately by email to help@ncsa.illinois.edu." Kept the email also in the `**Contact Email:**` list item (one in the callout for glanceability, one in the structured list for copy/paste). All reporting content (what to include, best-effort review note) moved verbatim — nothing deleted. Added a docs bullet to the pending `[0.3.6]` CHANGELOG entry.
- **Verification:** `grep '^## ' SECURITY.md` confirms Reporting now precedes Security Documentation; link checker clean (no broken links); both ToC anchors resolve.
- **Follow-ups / Open Items:** none.

### 2026-11-19 — Readability/accessibility review; threat-model figures converted to Mermaid
- **Task:** User: review the README and updated doc pages for readability and accessibility; assess whether Threat Model figures can become Mermaid diagrams.
- **Decisions & Rationale:** (1) README intro de-duplicated: the old line-21 paragraph repeated what the intro + RFC 8628 section already said ("enables OIDC using the Device Authorization Grant" appeared twice; the smart-TV sentence appeared twice); it was merged into a single "what it is" intro paragraph, and the RFC section now ends with the smart-TV sentence + guide link. (2) "How It Works": the 4-item numbered step list restated the sequence diagram; replaced with three bullets carrying only non-diagram details (Enter-flush of keyboard-interactive prompts, monotonic-clock polling, fail-closed validation). (3) `docs/device-flow.md` has exactly 4 H2 sections, meeting the project's long-guide threshold (4+ H2, context.md §8), so it got a Table of Contents; "How That Translates to a Linux PAM Module" reworded to "How This Maps to a Linux PAM Module" (docs style is declarative). (4) Mermaid conversion: Figure 1 (Trust boundary overview) and Figure 2 (Access-control decision flow) in `docs/threat-model.md` gained flowcharts — Figure 2 is a literal linear gate sequence with reject/continue branches (ideal flowchart), Figure 1 is three zones with four labeled cross-boundary relationships (ideal subgraph flowchart). The existing reference tables were KEPT (tables remain the precise reject/continue reference and are the screen-reader-friendly form); the Threat Matrix was deliberately NOT converted (reference data, not a flow). Both new diagrams follow the figure-caption rule: the existing bold "Figure N — …" prose description now introduces the diagram. (5) context.md's long-guide list updated to include `docs/security.md` and `docs/device-flow.md`; CHANGELOG `[0.3.6]` restructure bullet extended with the readability pass.
- **Gotchas & Lessons:** Mermaid node labels containing special characters (`&`, parens, slashes) must be double-quoted and `&` escaped as `&amp;`; edge labels may carry `<br/>` for wrapping but a stray trailing comma inside a quoted node label (`uid-0 check,`) is a syntax hazard — keep labels clean. `mmdc` is not installed locally and no CI gate lints Mermaid, so diagram syntax is unverified by tooling — keep labels simple (quoted, no bare special chars) to minimize render risk.
- **Verification:** `python3 /tmp/mdcheck.py` — no broken links (the "no blank after heading" hits are `#` comments inside code fences, known false positives). All five H2 anchors in device-flow's ToC exist; both new mermaid blocks follow the same quoting style as the pre-existing README sequence diagram.
- **Follow-ups / Open Items:** diagrams render on GitHub only (no local renderer available); worth a quick visual pass on GitHub before the v0.3.6 tag.

### 2026-11-19 — README restructured around primary value proposition; docs split out
- **Task:** User: address 7 documentation review findings on the README — (1) move substantial sections into dedicated docs, (2) add an architecture diagram, (3) add a "Why would I deploy this?" section, (4) make the Quickstart actually quick, (5) add terminal screenshot/examples of the verification URL + user code + QR, (6) elevate the buried MFA discussion, (7) de-emphasize the QR-code feature so it reads as a convenience feature, not an architectural pillar.
- **Decisions & Rationale:** New `docs/device-flow.md` (RFC 8628 background + "you have used this flow" + PAM translation), `docs/security.md` (credential handling; got a Table of Contents because it has 5 H2 sections — context.md §8 long-guide rule), `docs/accessibility.md` (mandates + concrete WCAG criteria + barrier reporting). README kept short summaries + links for all three; Third-Party Components condensed to a summary pointing at `THIRD_PARTY_NOTICES.md` (which already had the full table — renamed the README anchor `#third-party-components` and updated the link in THIRD_PARTY_NOTICES.md). New `## Use Cases` section right after the intro (user's verbatim bullets). Mermaid sequence diagram added at the top of "How It Works" with a preceding bold prose figure description (context.md §8 requires prose figure descriptions before diagrams). Terminal example uses the exact built-in prompt from `src/message.c` (`Sign in via browser:` / `Manual entry: … | Code: …` / `Waiting for approval (expires in 2m; auto-completes on sign-in).` / `Press [Enter] to begin...`) — verified against `render_prompt_message()`. MFA note promoted from a `> [!NOTE]` buried in "How It Works" to a top-level `## What "Multi-Factor" Does and Does Not Mean Here` section with cross-links. QR repositioned: moved to the last Key Features bullet, retitled "Convenience: Terminal QR Sign-In", "off by default / plays no role in the authentication architecture" language added throughout. Quickstart trimmed: distro dependency lists replaced with a pointer to Getting Started §2 (they were already there), config reduced to the four required endpoints + required `claim_regex`, extended sshd hardening replaced with a pointer to Getting Started §4. Documentation table gained rows for the three new guides.
- **Gotchas & Lessons:** (a) The `editor` tool repeatedly failed to match multi-line old_text containing `\n` escape sequences in the README (likely display/escaping round-trip); switched to small Python splice scripts written via the editor to /tmp and run with `python3` — reliable. (b) A long `cat > file <<'EOF'` heredoc via the terminal was truncated/mangled (created a corrupted `docs/device-flow.md` with interleaved garbage text) — always verify file content after shell-based file creation; prefer the `editor` tool for creating files. (c) When condensing a section, the splice must preserve the blank line after the H2 — the "## Security & Credential Handling\nThe module keeps…" bug came from replacing `h2+1:` which consumed the blank line; fixed by post-hoc `lines.insert`. (d) context.md §8 rules checked against the new docs: ToC for 4+ H2 guides, prose figure description before diagrams, WCAG 2.4.4/2.4.5 link labels.
- **Verification:** Python link-integrity check over README + all docs/examples: no broken local links; all README anchor targets exist (including `#third-party-components` rename). All 7 findings addressed (grep: QR now appears only as convenience/off-by-default; Use Cases present; mermaid block present; terminal example present; MFA is a top-level H2). No code changes — docs only; `make lint` gates unaffected (no C/Makefile changes), so no gate re-run.
- **Follow-ups / Open Items:** CHANGELOG `[0.3.6]` gained a docs bullet describing the restructure (pending with the release commit); tag `v0.3.6` on release day (2026-11-20) per the prior session's plan.

### 2026-11-19 — Prepared 0.3.6 release; bumped version across five synced sources
- **Task:** User: prepare the project for the 0.3.6 release — all changes after 0.3.5 must live under `[0.3.6]` with tomorrow's date (2026-11-20), combining `[Unreleased]` and `[0.3.6]`; clean up anything added since 0.3.5 that was later removed.
- **Decisions & Rationale:** The changelog work was already complete at commit time: `c8cee2d` created `## [0.3.6] - 2026-11-20` containing the single post-release docs bullet (RFC 8628 lead-in + non-SSH generalization + MFA clarification), no `[Unreleased]` section exists, and `git diff v0.3.5..HEAD -- CHANGELOG.md` shows the *only* deltas since the tag are that new section plus one removed stray blank line — the released 0.3.5 body is intact. There were no "added-since-0.3.5-then-removed" artifacts: exactly two post-tag commits (`7642f5b`, `c8cee2d`), both docs-only additions, working tree clean. No CHANGELOG text edits were required. The version bump touched exactly the five synced locations: `include/metadata.h` (`MODULE_VERSION "0.3.6"`), `Makefile` (`VERSION ?= 0.3.6`), `packaging/pam_oidc_device.spec` (`%global mod_version 0.3.6`), `packaging/gen-changelog.py` (`default_ver` fallback `'0.3.6'`), `.agents/context.md` (project identity `v0.3.6`).
- **Gotchas & Lessons:** The user's release-prep request repeats the same phrasing as the 0.3.5 round ("combine `[Unreleased]` and `[X.Y.Z]`") — always verify actual state with `git diff vX..HEAD -- CHANGELOG.md` + `grep -n '^## ' CHANGELOG.md` before assuming sections that may already have been combined at commit time.
- **Verification:** Grep confirms `0.3.6` at all five synced locations. `python3 packaging/gen-changelog.py` emits `* Fri Nov 20 2026 … - 0.3.6-1` (1 docs bullet) ahead of `0.3.5-1` (3 bullets). Repo-wide grep: no `0.3.5` references remain outside CHANGELOG history, this memory file, and gitignored stale build artifacts. No code changes this session (version literals only), so no gate re-run performed; the next Linux/CI build picks up the new literal.
- **Follow-ups / Open Items:** commit the five version-literal files (user decides whether to fold with anything else); tag `v0.3.6` on release day.

### 2026-11-19 — Docs: RFC 8628 README lead-in + non-SSH generalization + MFA claim clarification
- **Task:** (1) Add a README introduction to the OAuth 2.0 Device Authorization Grant (protocol + PAM mapping) — done earlier this session; (2) generalize the docs beyond SSH while keeping SSH the primary focus; (3) clarify MFA references so the module is not read as enforcing 2FA.
- **Decisions & Rationale:** "Out-of-band multi-factor authentication (MFA)" replaced with "out-of-band sign-in and step-up login" in the README pitch line and "How It Works" intro, and "step-up/MFA" → "step-up" in getting-started §5; new `> [!NOTE]` after "How It Works" states the module enforces one out-of-band factor and that multi-factor strength depends on the surrounding PAM stack + what the IdP enforces during the browser sign-in. New README H2 "Beyond SSH: Other PAM Services" (after Quickstart Step 4, before Documentation) + new Documentation-table row; getting-started gains an intro scope sentence, a §1 prerequisite note, and a new §5 H3 "Other PAM Services (Beyond SSH)" (sudo/su, console/DM logins, PAM-aware daemons; interactive-terminal requirement; required/requisite everywhere; shared-stack scope; authselect persistence). examples/README MFA bullet re-attributed to the IdP (conditional-access / MFA during approval — matches the `entra_id.conf` `max_poll_seconds = 600` comment). threat-model.md gained one scope sentence (SSH = concrete example; boundaries hold for any PAM service, linking the README anchor). CHANGELOG `[0.3.5]` gained a `### Changed` docs bullet covering both this session's README changes.
- **Gotchas & Lessons:** (a) `run_commands` broke mid-session (the JSON array passed literally to bash — even `echo hello` failed); worked around via `search_codebase` context probes. (b) ranged `read_files` on `docs/getting-started.md` returned "[outdated - see the latest file content]" for every range while full-file reads worked (middle ~15 KB truncated); stitched exact line text via targeted regex searches instead. (c) The "shared stack applies to every service… use Option A" warning block lives in §6 (authselect), not §5 — verify section boundaries before assuming insertion context.
- **Verification:** All hunks verified by post-edit diff/research: README intro/How-It-Works/NOTE/new H2/table row; getting-started intro/§1/§5 H3/§5 MFA line; examples/README bullet; threat-model scope sentence; CHANGELOG 0.3.5 `### Changed` placed between `### Fixed` and `## [0.3.4]`. Markdown-only change — no code/build impact, no gate re-run needed. New anchor `#beyond-ssh-other-pam-services` referenced from the README intro, the Documentation table, and the threat-model scope sentence.
- **Follow-ups / Open Items:** commit these doc changes (user may fold into the pending v0.3.5 release commit); remaining release steps (rebase/squash, tag `v0.3.5`, review-branch sync, public release Nov 23, 2026) unchanged.

### 2026-11-19 — Bumped project to 0.3.5; consolidated/audited CHANGELOG post-0.3.4 state
- **Task:** User: make the project reference version 0.3.5; refactor the CHANGELOG so all changes after 0.3.4 live under `[0.3.5]` with today's date (combine `[Unreleased]` and `[0.3.5]`); clean up anything added after 0.3.4 that was later removed.
- **Decisions & Rationale:** The "combine" was already complete at commit time: `1120f40` created `## [0.3.5] - 2026-11-19` with both post-release fixes (ERANGE passwd buffer, NO_PROXY bypass) and reverted the `fb81b10` rewrite of the *released* 0.3.4 section — that rewrite was the only "added since 0.3.4, later removed" artifact, and it is fully reverted. `4c2dbe2` then added the third bullet (proxy TLS pinning). Verified: the 0.3.4 section is byte-identical to `git show v0.3.4:CHANGELOG.md`, no `[Unreleased]` section remains, and all three 0.3.5 bullets match live code (http.c `CURLOPT_NOPROXY` + `CURLOPT_PROXY_SSL_*` setopts; identity.c `PWNAM_BUF_INITIAL_LEN`=4096 / `PWNAM_BUF_MAX_LEN`=1 MiB with `sysconf(_SC_GETPW_R_SIZE_MAX)` hint; test pins all three). No CHANGELOG text edits were required. The version bump touched exactly the five synced locations: `include/metadata.h` (`MODULE_VERSION`), `Makefile` (`VERSION ?=`), `packaging/pam_oidc_device.spec` (`%global mod_version`), `packaging/gen-changelog.py` (`default_ver` fallback), `.agents/context.md` (project identity). No changelog bullet for the `docs/developer/review.md` sync commit (`5ee65d5`) — internal-doc maintenance is a "trivial edit" per log rules; the Makefile `-ldl` test-link change (EL8 glibc < 2.34) is subsumed by the ERANGE bullet's "scripted `getpwnam_r()` override" mention.
- **Verification:** `python3 packaging/gen-changelog.py` now emits `* Thu Nov 19 2026 … - 0.3.5-1` (3 bullets) ahead of `0.3.4-1`. Repo-wide grep: no `0.3.4` references remain outside CHANGELOG history, this memory file, and gitignored stale build artifacts (`src/*.o`, `pam_oidc_device.so` — `make clean` territory). No code changes this session beyond the Makefile version literal and docs, so no gate re-run was performed; the next Linux/CI build will pick up the new literal.
- **Follow-ups / Open Items:** none (bump not yet committed/tagged at log time — user to commit; CI gates confirm on push).

### 2026-11-19 — Proxy TLS leg explicitly pinned to cert validation + TLS >= 1.2 (review doc §3E)
- **Task:** `src/http.c`'s comment claimed the strict provider-side TLS options also applied to the proxy connection, but `CURLOPT_SSL_VERIFYPEER`/`SSL_VERIFYHOST`/`SSLVERSION` govern only the endpoint leg; the proxy leg's cert checks were libcurl-default-on, and its TLS 1.2 minimum was never enforced.
- **Decisions & Rationale:** `http_request()` now sets `CURLOPT_PROXY_SSL_VERIFYPEER=1`, `CURLOPT_PROXY_SSL_VERIFYHOST=2`, and `CURLOPT_PROXY_SSLVERSION` to `CURL_SSLVERSION_TLSv1_2` on every request, behind the same `#if LIBCURL_VERSION_NUM >= 0x073400` guard as the provider-side `CURLOPT_SSLVERSION` (options exist since libcurl 7.52; EL8 ships 7.61.1). Comment/doc claims corrected: `src/http.c` setopt block comment and `docs/developer/review.md` §3E now state the proxy TLS pin explicitly.
- **Gotchas & Lessons:** the test suite's weak-symbol `curl_easy_setopt` override was extended to capture the `CURLOPT_PROXY_SSL_*` values; `test_http_request_proxy_routing` now asserts the pins on BOTH the with-proxy and without-proxy paths (pins are set unconditionally, so they must hold even when no proxy is configured).
- **Verification:** ubuntu:24.04 CI-mirror container: gcc and clang builds zero-warning, CMocka suite green under gcc and clang, ASan+UBSan+LSan suite green, clang-tidy gate clean (user-committed as `4c2dbe2`).
- **Follow-ups / Open Items:** none.

### 2026-11-19 — Review finding: large passwd entries lock out legitimate accounts (LOW, HARDENING)
- **Task:** `verify_user_access()` resolved the requesting uid with a fixed 4096-byte
  stack `getpwnam_r()` buffer; an account with a larger passwd record (LDAP/SSSD long
  GECOS/home paths) hit `ERANGE` and, with either uid guard on, failed closed → lockout.
  Second half of the v0.3.3 recommendation (fail-closed on lookup error landed in
  0.3.3/0.3.4; growing-buffer retry was the deferred half).
- **Decisions & Rationale:** Heap buffer starting at `sysconf(_SC_GETPW_R_SIZE_MAX)`
  (4 KiB floor — glibc reports -1) doubling on `ERANGE` via `realloc` up to
  `PWNAM_BUF_MAX_LEN` (1 MiB), then reporting a genuine lookup error: persistent ERANGE
  and OOM still fail the uid gates closed, so the security default is unchanged; the
  cap terminates a pathological backend. Constants + rationale documented in
  `src/identity.c`; doc comments updated ("ERANGE from the internal buffer" was no
  longer the expected failure mode).
- **Gotchas & Lessons:** `PWNAM_ERROR` became deterministically testable via a weak
  `getpwnam_r()` override in `tests/test_suite.c` that forwards unscripted calls to the
  real NSS lookup with `dlsym(RTLD_NEXT, "getpwnam_r")` (RTLD_DEFAULT would re-find the
  executable's own weak symbol → recursion); that is why the test link lines gained
  `-ldl` (EL8 glibc < 2.34; no-op stub elsewhere). The fake's "ERANGE N times then
  FOUND with uid 1500" script makes the regression pin platform-independent
  (exactly 3 intercepted calls). Realloc-failure path deliberately leaves `pw_buf`
  pointing at the original allocation (realloc leaves it intact on failure) so the
  single `free()` after the loop cannot double-free.
- **Verification:** PASSED in `ubuntu:24.04` CI-mirror container (`pamed-review`):
  gcc + clang builds zero-warning with `-Werror`; 79/79 CMocka tests under both
  compilers (was 78; +1 `test_verify_user_access_large_entry`); `make
  test-sanitize CC=clang` 79/79; `make lint` (clang-format/clang-tidy/cppcheck/
  flawfinder/memory-scrub) clean; `make check-licenses` clean on the macOS host.
- **Follow-ups / Open Items:** none.

### 2026-11-19 — Review finding: NO_PROXY env bypass of configured proxy (LOW, CONFIRMED)
- **Task:** `http_request()` set `CURLOPT_PROXY` but not `CURLOPT_NOPROXY`, so libcurl read
  `no_proxy`/`NO_PROXY` from the environment — user-controlled under a setuid PAM caller (e.g.
  `su`), able to bypass a configured `[oauth] proxy`.
- **Decisions & Rationale:** Added `CHECK_SETOPT(CURLOPT_NOPROXY, "")` next to the existing
  `CURLOPT_PROXY` setopt in `src/http.c`. Empirically verified on libcurl 8.5.0 (CI version)
  with a two-case probe (listener on 127.0.0.1 + `NO_PROXY=*`): unset NOPROXY → proxy bypassed
  (direct connect, rc=0); explicitly empty NOPROXY → proxy used (listener connected, rc=56 via
  non-proxy listener). Backed by libcurl source: the `no_proxy` env is consulted only when
  `CURLOPT_NOPROXY` was never set — an explicitly set empty string counts as "set", so the env
  fallback is suppressed (stable behavior since no_proxy support landed; well above our 7.61
  minimum).
- **Gotchas & Lessons:** The libcurl man-page wording ("not set or is empty") is misleading —
  libcurl distinguishes "option never set" from "option set to empty string"; always verify
  setopt semantics empirically before relying on documented edge cases.
- **Verification:** Extended `test_http_request_proxy_routing` (`tests/test_suite.c`): weak
  `curl_easy_setopt` override now captures `CURLOPT_NOPROXY` (new
  `g_fake_curl_noproxy`, reset in `reset_fake_curl_transport()`); asserts `""` for both the
  no-proxy and configured-proxy cases. Wording corrected (the old "never honored" claim
  covered only `*_proxy`): `src/http.c` (both the doc comment and the inline proxy comment),
  `include/pam_oidc_device.h`, `config/pam_oidc_device.conf`, `CHANGELOG.md` 0.3.4 entry
  (proxy paragraph + test paragraph). 0.3.3 changelog entry left as history.
- **Follow-ups / Open Items:** none.

### 2026-11-18 — Review finding M-3: document the claims-only / no-JWKS trust model for operators
- **Task:** Address review finding 5 (M-3) — document clearly for operators in `SECURITY.md`/threat-model that JWT handling is **claims-only** and the signature is intentionally NOT verified, that there is **no JWKS signature path**, and that offline ID-token consumption would make this High severity.
- **Decisions & Rationale:** Trust for the returned token rests entirely on (1) enforced HTTPS/TLS 1.2+ transport and (2) the provider's UserInfo endpoint — the module's single authoritative validity/signature checkpoint. `verify_token_metadata()` and `jwt_extract_claim_string()` (`src/jwt.c`) are claims-only inspectors; no local signature verification. `jwks_url`/`introspection_endpoint` are parsed+HTTPS-validated but **unused** (load-time notice). If a deployment ever consumes ID-token claims directly/offline, this escalates to **High** and requires a JWKS/RFC 7517 signature path (module does not provide it). Kept the documented-jargon aligned with the standing invariant: do NOT overclaim "zero-trust"/"replay protection."
- **Gotchas & Lessons:** `docs/threat-model.md` §5 already had a "Cryptographic Boundary" NOTE and `docs/jwt-validation.md` a claims-only WARNING, but neither stated the NO-JWKS fact explicitly nor the offline-ID-token severity escalation — added explicit operator callouts (`[!IMPORTANT]` trust model, `[!CAUTION]` escalation) to both, plus a dedicated M-3 bullet in `SECURITY.md`. Reused the existing `[!NOTE]`/`[!IMPORTANT]` admonition style already present in both docs.
- **Verification:** Docs-only change (no build/test needed). `git diff` limited to `SECURITY.md`, `docs/threat-model.md`, `docs/jwt-validation.md`, `.agents/memory.md`. Anchored the `#5-...` anchor link to the exact existing heading slug in threat-model TOC.
- **Follow-ups / Open Items:** JWKS signature verification and RFC 7662 introspection remain unimplemented (accepted-but-unused keys) — a future High-severity item if offline ID-token-trust is ever adopted.

### 2026-11-18 — USER_NOTICE_* PIC-link fix + full Linux-gate re-confirmation at 73 tests + workflow least-privilege/SHA-pinning audit
- **Task:** (a) Fix CI `-Werror` link failures (`R_X86_64_PC32` relocation after the M-2
  `message.c` extraction) by converting the 4 exported `const char *const USER_NOTICE_*`
  globals in `src/message.c` into `#define` string-literal macros in `src/device_flow.h`;
  (b) address review finding #3 — re-run the full Linux gate set since the in-tree test count
  is now 73 vs. the previously recorded 61; (c) run a dedicated CI least-privilege /
  SHA-pinning audit of `.github/workflows/`.
- **Decisions & Rationale:** Root cause of the link failure: a shared-object (PIC) build that
  references exported data symbols (`USER_NOTICE_*`) across TUs emits `R_X86_64_PC32`
  relocations, which `ld.bfd` rejects (`relocation ... can not be used when making a shared
  object`); toolchain-dependent (container GCC 13 did not reproduce — CI's GCC did). Fix is
  attribute-free and works on all toolchains: the macros inline the string literal at each call
  site, eliminating the cross-TU data reference entirely. Option (b) re-confirms: the local
  container runs are green at **73/73 CMocka** under gcc and clang (`-Werror` zero-warning),
  73/73 under `make test-sanitize CC=clang` (ASan/UBSan/LSan), `make lint` full
  (clang-format/clang-tidy/cppcheck/flawfinder/check-scrub) clean, and `make sandbox` e2e
  **9/9 scenarios green**. Option (c): every `uses:` across all 5 workflows is SHA-pinned to
  actions/checkout commit `3d3c42e5…90b1` — API-verified as exactly the commit that tag
  `v7.0.1` points at ("prep v7.0.1 release (#2531)") — and all workflows set a top-level
  `permissions: contents: read` with no job-level grants, no `id-token`, no elevation
  (license-audit's `GITHUB_TOKEN` use is a read-only dependency-graph query). Audit: NO
  action-version or least-privilege changes required.
- **Gotchas & Lessons:** (1) The reviewer's "last recorded green run = 61/61" was stale —
  memory.md's newest dated gate entry was older than the 61→73 test growth, and the actual
  container re-runs during this work were NOT recorded in `.agents/memory.md`, so a reviewer
  reading only the log correctly concluded "unconfirmed at 73" and flagged a re-run. Lesson:
  end every session that runs Linux gates in the container with a fresh Interaction Log entry
  stating the current CMocka count, so the log never lags the tree. (2) `make sandbox` runs
  the host's Docker (not docker-in-docker) and does NOT need the separate CI-mirror container;
  it is a real installed-module PAM-stack e2e vs the in-repo HTTPS mock provider.
- **Verification.** PASSING — full CI-mirror `ubuntu:24.04` container + host Docker: gcc &
  clang `-Werror` builds zero-warning, **73/73** under both compilers, **73/73** under
  `make test-sanitize CC=clang` (ASan/UBSan/LSan), `make lint` clean, `make check-scrub`
  clean, and `make sandbox` **9/9** e2e scenarios. No public API (include/) or packaging
  touched — internal-only reorg (`src/device_flow.h` macros + `src/message.c` comment).
- **Follow-ups / Open Items.** Push to trigger real CI runners (Compile & Test, e2e-sandbox,
  all 6 distro-build legs) to independently confirm; `make fuzz` remains the only gate not yet
  exercised. This entry supersedes the stale 61/61 record for gate-status purposes.
### 2026-11-17 — Low-priority review batch: Base64 padding fix + 4 regression tests + docs/Makefile/.gitattributes
- **Task:** Close 7 low-priority code-review findings: reject excess Base64 padding in
  `base64url_decode()` (OpenSSL's lenient `BIO_f_base64` decodes 1-mod-4 segments into garbage);
  threat-model callout that the JWT-sub/UserInfo-sub consistency check requires
  `verify_jwt_claims = true` (off by default); `EXTRA_CFLAGS ?=` in Makefile; drop stale
  `REVIEW.md` `.gitattributes` line; document the `strlen`→int cast + TLS-1.2 version guard in
  `src/http.c`; add 4 regression tests.
- **Decisions & Rationale:** padding check computes `total_pad = (in_len - pad_start) +
  (padded_len - in_len)` and fails closed on `> 2` (RFC 4648 §3.5). New tests:
  `test_jwt_base64url_excess_padding_rejected`, `test_http_request_proxy_routing` (weak
  `curl_easy_setopt` captures `CURLOPT_PROXY`: `""` when unset — env-var override defense — and
  verbatim when configured), `test_http_request_response_size_cap` (fake `curl_easy_perform`
  feeds the body through the module's write callback; exactly-256 KiB accepted, +1 byte
  rejected; `http_request` return value intentionally unasserted on the reject case because the
  fake transport still reports `CURLE_OK`), `test_pam_oauth_log_line_dropped_marker`
  (`vsnprintf` encoding error via `(wchar_t)-1` `%lc` on glibc; 9000-char arg exercises the
  8192-byte truncation path; live `pam_start` handle needed since `pam_oauth_log` early-returns
  on NULL). CHANGELOG gained the `[Unreleased]` section.
- **Gotchas & Lessons:** this CMocka has **no** `assert_ptr_null`/`assert_ptr_not_null` — use
  `assert_null`/`assert_non_null`. `make clean` runs `rm -rf build/`, so keep scratch scripts
  and logs OUTSIDE the repo (used `/tmp/pam_verify.sh` + `/tmp/pam_verify.log`). On the arm64
  Docker host, `make test-sanitize CC=clang` additionally needs `libclang-rt-18-dev` (ASan
  runtime) beyond the usual dev packages; x86_64 CI doesn't.
- **Verification:** all gates green in `ubuntu:24.04` container (arm64): `make` gcc and clang
  with `EXTRA_CFLAGS=-Werror` (zero-warning), `make test` gcc + clang (66/66),
  `make test-sanitize CC=clang` (66/66 under ASan+UBSan+LSan), `make lint` with all five
  checks active (clang-format/clang-tidy/cppcheck/flawfinder/memory-scrub, no skips),
  `make check-licenses`. Working tree: only the 7 intended files modified.
- **Follow-ups / Open Items:** none; the `pam_oauth_log` escape-buffer malloc-failure branch
  remains intentionally untested (requires a failing malloc).

### 2026-11-17 — Default prompt gains a leading blank line when `[qr] enabled = false`
- **Task:** User: the first prompt line "gets lost" on a live SSH host — it shares the banner/prompt line (`(bglick@cc-login-test3...) Sign in via browser:`). Request: start the default prompt with a leading blank line when `[qr] enabled = false`.
- **Decisions & Rationale:** `render_prompt_message()` default branch now prepends `"\n"` via `const char *lead = cfg->qr_enabled ? "" : "\n";` + a leading `%s` in BOTH snprintf formats (direct-link and plain-URL branches). Config-driven and deterministic: `prompt_buf` is rendered before the QR block is emitted (Step 4b), and the rendered result still passes the line-by-line `is_safe_rendered_prompt()` check (a leading empty line is safe). When the QR code is enabled the leading blank line stays omitted — the QR block's bottom vertical quiet zone already separates art from the "Sign in via browser:" line. Edge case (QR enabled but rendering fails → no leading blank line) accepted: rare, non-fatal debug-logged path, back to the prior display.
- **Gotchas & Lessons:** (a) PAM keyboard-interactive clients print PAM_TEXT_INFO without a leading newline, so the FIRST rendered line lands on the host-banner line — any future first-line prompt reword must keep the leading `\n` when QR is off. (b) `test_prompt_rendering`: all six default-case expectations re-pinned with a leading `"\n"`; NEW pin `def_qr_cfg` (fresh config, `qr_enabled = 1`) asserts the NO-leading-newline output so both branches stay pinned; the escape-rejection tests below still use the shared `def_cfg` (QR off) and are unaffected. (c) Wording now quoted in: shipped-config `[prompt]` comment, `docs/getting-started.md` [prompt] sample (both show the leading blank line + note), CHANGELOG 0.3.4 prompt bullet. Examples' `[prompt]` blocks do NOT quote the rendered layout → untouched; e2e conf uses a custom `init_message` → untouched.
- **Verification:** PASSED — the `run_commands` wrapper recovered mid-session: local `clang-format --dry-run --Werror src/*.c include/*.h tests/*.c` clean (it flagged one bin-packing nit in the new `def_qr_cfg` call — fixed), `make check-scrub` OK, and the ubuntu:24.04 Docker CI-mirror gate: gcc zero-warning build + 62/62 CMocka, clang zero-warning build + 62/62 CMocka, clang-tidy clean, `make test-sanitize CC=clang` 62/62 → `CI_MIRROR_GATE_ALL_PASS`. Remaining: push + GitHub CI, then `v0.3.4` tag (user authority).
### 2026-11-17 — Sign-in prompt rebased: new default layout + compact expiry units + shipped config/examples on built-in default
- **Task:** User: "rebase the default prompts to be more user friendly" with an explicit mock layout (direct link up top, `Manual entry: <url>  |  Code: <code>` line, blank line, `Waiting for approval (expires in 2m; auto-completes on sign-in).`). Scope confirmed by user: rebase built-in default AND shipped config + examples; compact expiry units ("15m"/"2m"/"1h").
- **Decisions & Rationale:** (a) `format_expiry_seconds()` now renders compact units: `45s` (<60s), `Nm` (rounded-up minutes <1h), `Nh [Mm]` (>=1h, total-minutes round-up preserved). Used by BOTH the default status clause and the `{expiry}` token, so custom templates get compact units too. (b) Built-in default in `render_prompt_message()`: with a distinct `url_complete` → "Sign in via browser:\n  <url_complete>\n\nManual entry: <url>  |  Code: <code>\nWaiting for approval<clause>\n"; else "Sign in via browser:\n  URL:  <url>\n  Code: <code>\n\nWaiting for approval<clause>\n". Clause: show_expiry && known window → " (expires in 15m; auto-completes on sign-in)."; show_expiry off OR unknown window → "; auto-completes on sign-in." — the auto-completes note is now ALWAYS present. `status_clause[64]` (was `expiry_clause[48]` — the clause grew: "(expires in 1h 59m; auto-completes on sign-in)." fits). (c) Shipped `config/pam_oidc_device.conf` + all three `examples/*.conf` now leave `init_message` UNSET (commented-out sample + full placeholder docs in its place) so they render the new built-in layout — the conditional direct-link/manual-entry structure is NOT expressible in a single template: `{url_complete}` falls back to `{url}` when absent (duplicate-URL line) and `{expiry}` → "(; auto-completes...)" when unknown. `tests/e2e/pam_oidc_device.e2e.conf` kept its `[E2E Sandbox]` custom template deliberately (exercises the custom-template path end-to-end). (d) `Press [Enter] to begin...` stays the separate `PAM_PROMPT_ECHO_ON` flush prompt (Step 4c) — NOT embedded in the PAM_TEXT_INFO (would double-print; the round-trip is what flushes the text to OpenSSH keyboard-interactive).
- **Gotchas & Lessons:** (a) The deliberate blank line between the sign-in block and status line reverses the 2026-11-10 "no internal blank line" compactness decision — the user's new mock wins; the QR bottom quiet zone still separates art from the header line. (b) Wording now quoted in: `include/pam_oidc_device.h` show_expiry field doc, `docs/getting-started.md` [prompt] sample (now shows the full rendered default), shipped-config show_expiry comment, CHANGELOG 0.3.4 `### Changed`. Grep targets for future prompt-wording changes: "Sign in via browser", "Manual entry:", "auto-completes on sign-in", "expires in". (c) The `run_commands` wrapper intermittently broke mid-session (whole JSON array executed as one literal string, `[cmd]: command not found`) — retry or use the editor/search tools; it may self-recover.
- **Verification:** PENDING at log time: local `clang-format --dry-run --Werror` (src/tests/include), then the ubuntu:24.04 CI-mirror container gate (gcc & clang zero-warning builds, CMocka suite incl. re-pinned `test_prompt_rendering` expectations, clang-tidy, ASan/UBSan/LSan). `test_prompt_rendering` pins all four default cases (direct/plain × expiry on/off/unknown) + `{expiry}` 900s→"15m", 3600s→"1h", 0→empty.
- **Follow-ups / Open Items:** None. (The v0.3.4 release-tag task from the audit context is still open pending user confirmation.)

### 2026-11-17 — Third independent review: full removal of in-prompt host display (F1) + PAM_RHOST corrections
- **Task:** Address two findings: (F1, HIGH residual) the hostname in the prompt reaches the
  ssh *initiator* (the attacker in device-code phishing), not the approving victim — the
  reviewer directed that the host-display prompt options be removed *entirely*, with the
  guidance changed to descriptive per-host OAuth client names and source-network limits;
  (LOW docs) "PAM exposes no peer-address API" is factually wrong — sshd sets `PAM_RHOST`,
  readable via `pam_get_item(PAM_RHOST)`; threat-model §8/§9, the prompt code comment, and
  the v0.3.3 changelog all relied on the opposite claim.
- **Decisions & Rationale:** Full removal: `config_t.show_host`, `[prompt] show_host` parsing
  (a config containing the key now fails to load as an unknown key — fail-closed), the
  `{host}` template token, the built-in default's host clause (wording reverts to
  "Waiting for your approval; ..."), the `host` parameter of `render_prompt_message()`
  (public-header signature), `sanitize_host_for_display()` + `PAM_OAUTH_HOST_DISPLAY_MAX`,
  and the `gethostname()` block in `pam_sm_authenticate()` (`<unistd.h>` no longer needed in
  pam_module.c). All shipped templates (config/, examples/{keycloak,entra_id,cilogon}.conf,
  tests/e2e conf) demoted to host-free wording. A template still referencing `{host}` now
  renders the literal text (consistent with existing unknown-token behavior) — documented in
  the CHANGELOG upgrade note. PAM_RHOST correction: the source *is* identifiable; the real
  in-module scope boundary for per-source rate limiting is process isolation (each PAM
  invocation is a separate sshd worker with no shared state) — restated in threat-model
  §8/§9, getting-started §4, the code comment, and a [Unreleased] Documentation erratum
  (the v0.3.3 entry is historical and was not rewritten, per the standing invariant). New §8
  guidance: register one descriptive OAuth client per host/cluster (e.g. "ssh:db-prod-3") so
  the IdP's *approval page* — the only surface the victim reads — names the machine; limit
  device-flow sign-ins by source network; privileged accounts get a second factor on the
  approval session + alerts on new source addresses. Caveat documented: on console logins
  PAM_RHOST is the local host name — identifying context, not a trusted input.
- **Gotchas & Lessons:** The v0.3.3 prompt-based mitigation repeated the same audience flaw
  as the original 0.3.2 "show client context in the prompt" recommendation: anything
  rendered into the ssh terminal is read by the *attacker* in this attack. Before adding
  user-facing mitigation for an attack where the attacker holds a terminal session, ask who
  actually reads the output. Also: bulk C-test rewrites (many call-signature + expected-string
  edits with subtle indentation) are more reliable as a count-asserted Python `str.replace`
  script than many hand-matched editor calls; the heredoc `python3 -` form mangled multi-line
  literals, so write the script to a file instead.
- **Verification:** All gates green in the CI-mirror `ubuntu:24.04` container: gcc &
  clang zero-warning builds, 62/62 CMocka tests under both compilers (63 minus the
  removed `test_sanitize_host_for_display`), `clang-tidy` clean, `make test-sanitize
  CC=clang` (ASan/UBSan/LSan) 62/62, `make lint` (clang-format → clang-tidy → cppcheck →
  flawfinder → scrub) OK, local `make check-scrub` OK, `bash -n` on the e2e script OK.
  `make sandbox` (e2e-sandbox CI job) not re-run locally: the harness asserts no prompt
  text (verified by grep) and the conf change is wording-only; CI will confirm.
- **Follow-ups / Open Items:** Close F1 + the PAM_RHOST finding externally (alongside the
  three prior findings from the second review session).
### 2026-11-17 — Second independent review: log-escaper silent drop, e2e trap residue, non-ASCII hostname lockout
- **Task:** Address three review findings: (1) `pam_oauth_log()` dropped a log line silently
  when its escape buffer allocation failed; (2) the e2e EXIT trap never removed the
  `conf.uidrange.{orig,tmp}` config copies (0700 workdir kept credential-bearing copies);
  (3) a hostname containing non-ASCII bytes made the rendered-prompt safety check reject the
  prompt, failing *every* login while `show_host` was on (the default).
- **Decisions & Rationale:** (1) No-silent-drop discipline: on `vsnprintf` failure or
  `malloc` failure, scrub the rendered `line` buffer and emit a static
  "pam_oidc_device: log line dropped (...)" marker via `pam_syslog` — the audit trail
  records that a line was attempted; the untrusted content is withheld. (2) Trap now removes
  both backup pairs (`conf.uid0.*` + `conf.uidrange.*`). (3) The hostname is *display-only
  context, not an authorization input* (set by root on the host; per-login attacker control
  is not a threat) — so it is sanitized at the source instead of failing closed: new
  `sanitize_host_for_display()` (`src/pam_module.c`, declared in the public header following
  the established test-export pattern) keeps only printable ASCII, caps at
  `PAM_OAUTH_HOST_DISPLAY_MAX` (64), and `pam_sm_authenticate()` falls back to `(unknown)`
  when nothing printable remains. The fail-closed `is_safe_rendered_prompt()` check is
  retained as defense-in-depth for the template, provider URL(s), and user code — the
  existing test asserting raw non-printable hostnames still fail `render_prompt_message()`
  was kept, with its comment updated.
- **Gotchas & Lessons:** fail-closed is appropriate for *attacker-influenced* prompt content
  (template/URL/code) but wrong for *local display-only* data (hostname): the safety
  invariant (no unsafe bytes reach the terminal) can be met by sanitizing at the source.
  Test-exported helpers are declared in `include/pam_oidc_device.h` (same as
  `is_safe_terminal_string`, `render_prompt_message`) — no separate test shim.
- **Verification:** `make check-scrub` + e2e `bash -n` pass locally (macOS); full
  gcc/clang build+test, clang-tidy, sanitizer, and `make lint` gates running in the
  `ubuntu:24.04` CI-mirror container (see follow-up). New `test_sanitize_host_for_display`
  (ASCII passthrough, UTF-8/control-byte drop, 64-char cap, tight-dst cap, NULL/zero-cap
  inputs) registered after `test_prompt_rendering`.
- **Follow-ups / Open Items:** confirm container gate run green; docs updated (threat-model
  §1, getting-started + conf `show_host` comments, CHANGELOG [Unreleased] "Fixed").


### 2026-11-17 — Independent review: fail-closed uid guards + HTTPS-only `[oauth] proxy` + upgrade notes
- **Task:** Address two independent-review MEDIUM findings: (1) uid-0 / system-UID
  guards skipped when `getpwnam_r()` errors; (2) upgrade from ≤0.3.2 breaks on
  required `claim_regex`, default-deny UIDs 0–999, and disabled env-var proxies.
- **Decisions & Rationale:** (1) Implemented as a three-state lookup in
  `verify_user_access()` (`PWNAM_FOUND`/`PWNAM_NOT_FOUND`/`PWNAM_ERROR`):
  not-found still skips both gates (a name with no local account cannot hold a
  local uid; the user lists decide), while a lookup *error* (ERANGE,
  NSS/LDAP outage) is refused fail-closed by each active gate with an
  actionable log line naming the errno and the config key that disables the
  gate. The reviewer's finding was taken against the committed baseline (HEAD)
  — the working tree already carries the fix; re-verified after clang-format.
  (2) The explicit proxy mitigation is the new `[oauth] proxy` key:
  HTTPS-only (validated by `is_valid_https_url`, which also rejects embedded
  userinfo — no proxy credentials), parsed in `load_config()` with
  duplicate-key rejection, threaded through `http_request()` and
  `discovery_probe_pkce()` (all four call sites in `pam_module.c`, 11 test
  call sites); when unset, `CURLOPT_PROXY` is set to `""` so libcurl never
  falls back to the caller's `*_proxy` env vars. Added "### Upgrade notes
  (from ≤ 0.3.2)" to `CHANGELOG.md` [Unreleased] covering all three breakers
  (all three shipped in 0.3.3; the proxy key is the new mitigation), plus a
  commented `proxy` sample in `config/pam_oidc_device.conf` and the
  `[oauth]` row of the getting-started config table.
- **Gotchas & Lessons:** `PWNAM_ERROR` cannot be induced deterministically in
  the CMocka harness (needs a real NSS/DB outage or ERANGE), so that branch is
  code-reviewed only; the `PWNAM_NOT_FOUND` branch *is* unit-tested (unknown
  name → uid gates skip, lists decide). A sed bulk-edit of the 11 test call
  sites once clobbered a doc comment (missing `/**` opener) — caught by the
  gcc test build (`stray '@' in the program`); recovered via `git checkout` +
  targeted editor edits. `init_config_defaults()` needed no change: it
  `memset`s to zero first, matching `load_config()`, so `proxy` defaults to
  `""` in both.
- **Verification:** PASSED in `ubuntu:24.04` CI-mirror container: gcc + clang
  builds zero-warning; 62/62 CMocka tests under both compilers (was 58/58;
  +1 proxy test + pre-existing adds); `clang-tidy src/*.c -- -Iinclude
  -D_GNU_SOURCE` clean; `clang-format --dry-run --Werror` clean (one
  in-container `clang-format -i` pass on wrap-width fixes); `make
  test-sanitize CC=clang` (ASan/UBSan/LSan) 62/62; macOS-native `make
  check-scrub` + `check-licenses` clean.
- **Follow-ups / Open Items:** none — both findings closed; changes uncommitted
  (8 files: CHANGELOG, config, header, 4 src, test_suite).

### 2026-11-17 — `discovery_probe_pkce()` provider-JSON scrub gap closed (comprehensive review finding)
- **Task.** Comprehensive review flagged the one Low finding: `discovery_probe_pkce()` (src/http.c)
  released the provider-parsed discovery document with bare `json_object_put()` on two exit paths
  (non-object doc branch and the success path), deviating from the module-wide
  `secure_zero_json_tree()`-before-`json_object_put()` discipline.
- **Decision & Rationale.** Added `secure_zero_json_tree(doc)` before both `json_object_put(doc)`
  calls so provider-controlled string elements cannot survive in freed json-c memory. The gap was
  invisible to `check-scrub` S3, whose pairing pattern only catches scrub+put in the contexts the
  other parse sites use — a reminder that a mechanical gate passing does not prove the convention
  holds everywhere.
- **Verification.** PASSING — full CI-mirror `ubuntu:24.04` container re-run green: 61/61 CMocka
  under gcc, 61/61 under clang, 61/61 under `make test-sanitize CC=clang` (ASan/UBSan/LSan), and
  `make lint` (clang-format/clang-tidy/cppcheck/check-scrub) all pass; zero warnings.
- **Follow-ups / Open Items.** Commit `95ef42d` pushed to `wglick/improvements3`; remote
  GitHub Actions gates pending. Optional hardening: extend `scripts/check-memory-scrubbing.sh`
  S3 to catch unpaired `json_object_put()` on provider-parsed trees in any context.

### 2026-11-17 — `test_verify_user_access` made distribution-agnostic (distro-build CI failures)
### 2026-11-17 — `test_verify_user_access` made distribution-agnostic (distro-build CI failures)
- **Task.** `make test` failed on the `distro-build` images (Rocky 8/9/10, openSUSE Leap 16.0) because `test_verify_user_access` asserted on conventional system accounts that differ per distro (`sync` uid 4 missing on openSUSE; `daemon` is uid 2 on RHEL, uid 1 on Debian; no uid-1..999 non-root accounts at all on openSUSE).
- **Decisions & Rationale.** The test now splits into deterministic and dynamic parts. Deterministic: `root` (the module hardcodes the name→uid-0 resolution) covers uid-0 denial even with `allow_users = "root"` and the `allow_root = true` exemption — guaranteed on every platform. Dynamic: new file-static helper `find_system_range_account()` (tests/test_suite.c) parses `/etc/passwd` directly (third colon-delimited field = uid; picks the first account with uid 1..999) and every non-root in-range assertion (range-gate denial, raising `system_uid_min` above its uid, guard-off, inverted-range inactive) runs only when such an account exists — vacuously skipped on openSUSE by design. Parsed `/etc/passwd` instead of `getpwent_r`/`setgrent` because those APIs need `_GNU_SOURCE`, which the test target is not compiled with (first dynamic attempt failed the EL builds with implicit-declaration errors under `-Werror`).
- **Gotchas & Lessons.** (a) `verify_user_access()` has TWO gates: a uid-0 gate (denies `root` unless `allow_root`, runs BEFORE the range gate) and the `[system_uid_min..system_uid_max]` range gate — root therefore can never exercise range-boundary behavior, only a non-root in-range account can. (b) `allow_users` is a separate gate that runs AFTER both uid gates; when a test block reuses a `cfg` where `allow_users` was set to "root", it must be cleared (`cfg.allow_users[0] = '\0'`) before non-root assertions — this was the cause of the second round of Rocky failures at the "raise system_uid_min" assert. (c) Containerized gate runs that share one mounted repo directory stomp on each other's `build/` (parallel `make clean`); run each distro job against its own `cp -R` copy. (d) openSUSE's `opensuse/leap:16.0` image is aarch64-only on this host; `zypper` 404s on the first `libjson-c-devel` mirror and retries — expected, not a failure.
- **Verification.** PASSING — all five CI-mirrored container runs green (61/61 CMocka under both gcc and clang): `rockylinux:8`, `rockylinux:9`, `rockylinux:10`, `opensuse/leap:16.0` (each: deps + build + test, the distro-build job steps) and `ubuntu:24.04` full gate (lint → gcc/clang build+test → clang-tidy → `make test-sanitize CC=clang` ASan/UBSan/LSan clean → `check-scrub` → flawfinder no-hits → `clang-format --dry-run --Werror`).
- **Follow-ups / Open Items.** None — commit the `tests/test_suite.c` change with the F8-F11 work.

### 2026-11-17 — review findings F8/F9/F10/F11 (log escaping, slist scrub, proxy, required claim_regex)
- **Task.** Address four LOW review findings: (F8) untrusted text reaches syslog unescaped;
  (F9) libcurl's `curl_slist` copy of the Authorization header freed but not scrubbed;
  (F10) `*_proxy` env vars honored inside setuid programs; (F11) permissive `^(.*)$` claim
  default + internally inconsistent shipped config.
- **Decisions & Rationale.**
  - F8 fixed at the *choke point*: `pam_oauth_log()` (src/http.c) now vsnprintfs the formatted
    line, escapes non-printable-ASCII bytes (`\n`→`\\n`, `\r`→`\\r`, `\t`→`\\t`, else `\xHH`),
    and calls `pam_vsyslog(pamh, priority, "%s", escaped)` with a literal format. All module
    logging funnels through this one wrapper (verified: no direct `pam_vsyslog` elsewhere in
    src/), so escaping trusted text is a no-op and every untrusted value is covered. 8192-byte
    line cap (`PAM_OAUTH_LOG_LINE_LEN`); both buffers `secure_memzero`d (heap one before
    `free`) to satisfy the scrub gate.
  - F9: `scrub_and_free_slist()` static helper in src/http.c walks the slist and
    `secure_memzero`s each entry's `data` before `curl_slist_free_all()`. Chosen over
    `CURLOPT_XOAUTH2_BEARER` because the token would still live in curl's own setopt copy.
    All six `curl_slist_free_all(headers)` call sites in `http_request()` now use the helper.
  - F10: `CHECK_SETOPT(CURLOPT_PROXY, "")` in `http_request()` — empty string is libcurl's
    documented way to explicitly disable the proxy and overrides the `*_proxy` env fallback.
  - F11: `claim_regex` is now REQUIRED. Check lives in `parse_config_file()` (right before
    `regcomp`): `strlen(cfg->claim_regex) == 0` → error + `secure_memzero(cfg)` + -1. Removed
    the `"^(.*)$"` default from `load_config()` step 1 (and from the test helper
    `init_config_defaults`). Rejected value is logged as
    `claim_regex must be explicitly set in the [claim] section`.
  - F11 consistency fix: `preferred_username` is normally a bare local username, so the
    shipped config (`config/pam_oidc_device.conf`), `docs/getting-started.md` quick start, and
    `docs/access-control.md` complete example now use `claim_regex = ^([a-zA-Z0-9._-]+)$`
    (matches `examples/keycloak.conf`), with the domain-pinned e-mail pattern
    `^([^@]+)@example[.]edu$` documented as the alternative for e-mail-shaped claims. The
    `examples/*.conf` templates (eppn/email domain-pinned; preferred_username bare) were left
    unchanged — they were already consistent.
- **Gotchas & Lessons.**
  - Making a key required cascades into *every* parse test fixture that asserts
    `parse_config_file(...) == 0`: minimal_valid, long_access_list, whitespace_and_comments,
    pkce_auto, jwt_claims_requires_binding (all four fixtures, including the -1 ones — keep
    them focused on their own branch), and the `QR_TEST_BASE_CONF` macro. Only 7 tests assert
    parse success; add `[claim]\nclaim_regex = ...\n` to any new success fixture.
  - The claim_regex line in a fixture must sit under `[claim]` (or after a `[claim]` header),
    not under `[oauth]` — `parse_config_kv` rejects keys in the wrong section.
  - New test: `test_parse_config_file_claim_regex_required` (missing → -1 + scrub;
    explicitly empty `claim_regex = ` → -1 + scrub).
- **Verification.** VERIFIED in a `ubuntu:24.04` CI-mirror container: gcc and clang builds
  zero-warning, 61/61 CMocka tests under gcc, clang, and ASan/UBSan/LSan (`make test-sanitize`),
  `clang-tidy` clean, `make check-scrub` OK, `make lint` OK (clang-format auto-fixed
  continuation-line alignment in the CHECK_SETOPT macro and two jwt test fixtures), and
  `make sandbox` e2e 9/9 scenarios (e2e config already sets claim_regex explicitly, so the
  new requirement does not break it).
- **CI follow-up fixes (after first green container run, GitHub Actions reported 3 new
  failures; all fixed and re-verified in the same container: full gate green incl.
  `flawfinder --minlevel=3 --error-level=3` — "No hits found" with 2 suppressed):**
  - *clang-tidy `readability-math-missing-parentheses`* (newer clang-tidy in CI than
    ubuntu:24.04's 18, which missed it): `len * 4U + 1U` now written `(len * 4U) + 1U` in
    `pam_oauth_log()` (malloc + secure_memzero).
  - *Flawfinder level-4 `vsnprintf` format hit* in `pam_oauth_log()`: suppressed same-line
    (`// flawfinder: ignore`) — false positive: every caller passes a compile-time literal
    `fmt`; untrusted bytes flow only as argument values and vsnprintf enforces the bound.
  - *SUSE e2e test failure `test_verify_user_access`*: the uid-range assertions used
    account `"sync"` (uid 4), which does not exist on openSUSE — `getpwnam_r` misses so
    `uid_known` stays 0 and the gate permits. Replaced with `"daemon"` (uid 1, POSIX
    account present on all supported platforms) and adjusted the range-narrowing branch to
    raise `system_uid_min` above 1 instead of lowering `system_uid_max` below 4.
- **Follow-ups / Open Items.** No version bump performed ("ask first" boundary). Uncommitted
  work under the `0.3.3` CHANGELOG heading; note `src/jwt.c` still carries unrelated
  pre-existing uncommitted changes from an earlier session — scope commits accordingly.

### 2026-11-17 — system-account UID-range guard (`deny_system_uids`, new [access] keys)
- **Task:** User request: like the uid-0/root guard, add an optional system-account UID guard — default ON, configurable range; default range uids 0-999.
- **Decisions & Rationale:** New `[access]` keys: `deny_system_uids` (bool, default `true`), `system_uid_min` (int, default `0`), `system_uid_max` (int, default `999`) — inclusive bounds, `parse_int_range(val, 0, INT_MAX)` per key, and a fail-closed cross-field check in `parse_config_file()` rejecting `system_uid_min > system_uid_max` (mirrors the `verify_jwt_claims`/issuer/audience up-front rejection; secure_memzero + -1 on failure). Guard lives in `verify_user_access()` **after** the uid-0 gate and **before** `allow_users`: resolves the uid (`root`→0 shortcut reusing the name-based convention, else `getpwnam_r` 4096 stack buffer — established F3 pattern) and refuses in-range uids regardless of `allow_users` (uid-not-name, same semantics as the uid-0 gate). Deliberate: an explicit `allow_root = true` **exempts uid-0 accounts from this second gate only** — without the exemption the default 0-999 range would silently neuter `allow_root`. A name resolving to no local account is NOT refused (IdP-first flows; same deviation rationale as F3). Inverted ranges are treated as inactive defensively in the gate (load rejects them). e2e: new scenario 7/9 `system-uid-denied` (account `sync`, uid 4, conventional on all supported distros) mirrors the toor scenario's masking-gate trick (temporarily strip `allow_users` via `sudo tee`/redirect so only the uid-range gate can block it; scenarios renumbered 9 total). Unit: `init_config_defaults()` kept in sync (1/0/999); `test_verify_user_access` blocks for default-deny/absent-name pass/allow_users-can't-grant/range-narrow/disable/inverted-inactive/allow_root-exemption. No version bump (ask-first).
- **Gotchas & Lessons:** (1) The e2e fixture `deny_users = daemon` — do **not** use `daemon` for the new scenario (ambiguous attribution); `sync` (uid 4) is clean. (2) Tests `memset(&cfg,0)` build configs, so "default true" lives in `load_config()` step 1, not the zeroed struct — any new default-true gate needs its defaults explicit in test blocks that exercise it (and in `init_config_defaults()` for parse tests). (3) `daemon` is uid 1 on Ubuntu but uid 2 on RHEL — distro-dependent uids are test hazards; `sync`=4 is stable.
- **Verification:** PASSED — local `clang-format -i` on the four C files (headers: doxygen comment alignment in `config_t` needed rewrap; plain `clang-format <files>` prints to stdout, must pass `-i`); `make check-scrub` green. ubuntu:24.04 CI-mirror container (arm64 docker, same recipe as F7): clang + gcc builds zero-warning, **60/60** CMocka under gcc and clang (new `test_parse_config_file_system_uid_range_invalid`), `make test-sanitize CC=clang` ASan+UBSan+LSan clean, `make lint` clean, clang-tidy 0 warnings. `make sandbox`: **9/9** e2e scenarios, new scenario 7/9 `system-uid-denied` → PAM rc 6 (`PAM_PERM_DENIED`) as expected; also updated stale "7-scenario harness" counts in `.agents/context.md` and `.agents/skills/run-e2e/SKILL.md` → 9.



### 2026-11-17 — claim values logged below VERBOSE (F7, review finding, CONFIRMED IN CODE)
- **Task:** Address F7: raw provider claim values reached syslog below the VERBOSE level — `verify_claim()` logged the raw claim value at DEBUG on regex non-match and the extracted identity at DEBUG (match) / ERROR (mismatch); `verify_token_metadata()` logged the received `iss` at ERROR on mismatch and the full received `aud` JSON (`json_object_to_json_string`) at ERROR — while the function's own comment (identity.c:119) says raw values are VERBOSE-only.
- **Decisions & Rationale:** Per the finding's fix ("Below VERBOSE, log claim names and lengths, never values"): (a) identity.c regex-non-match DEBUG line → `(length %zu)` of `raw_claim`; (b) identity.c match-verified DEBUG + mismatch ERROR lines → `(length %zu)` of the extracted identity (reusing the in-scope `extracted_len`; the match-verified DEBUG line wasn't cited in the finding but had the same defect class, so it was fixed too); (c) jwt.c iss-mismatch ERROR → keep configured expected value (admin config, not provider data), log received value length (guarded: only string-typed `iss` yields a length, else 0); (d) jwt.c aud-mismatch ERROR → keep expected, log `strlen(json_object_to_json_string(j_aud))` (handles both string and array forms, NULL-safe). No VERBOSE-gated value logs were *added* — the existing `verify_claim()` VERBOSE line already covers the raw value; jwt iss/aud have none and none was mandated. `pam_user` values in access/group logs left as-is (module-wide convention; not provider claim data). No behavior/return-value/scrub changes; subsequent `secure_zero_json_tree()`/`json_object_put()` paths untouched.
- **Gotchas & Lessons:** The `pam_oauth_log(pamh, cfg_level, msg_level, ...)` wrapper emits when `cfg_level >= msg_level`, so a `LOGLEVEL_VERBOSE` message is VERBOSE-only — that is how the "values only at VERBOSE" policy is expressed in this codebase (see the `verify_claim()` entry log). The finding's cited line numbers (jwt.c:309/368) predate F6's line shifts; grep for the message text, not the number.
- **Verification:** local clang-format clean (one rewrap in identity.c); CI-mirror ubuntu:24.04 container: clang + gcc builds zero-warning, 59/59 CMocka under both compilers, ASan+UBSan+LSan run clean, `make lint` clean, CI clang-tidy gate clean; `make sandbox` e2e all 8 scenarios passed (scenarios 2 & 7 exercise the new identity/jwt mismatch log lines live). Container-gotcha: the gate needs `libcurl4-openssl-dev` (curl/curl.h) and a `/usr/local/bin/clang` → `clang-17` symlink because `make test` hardcodes `CC=clang` internally; `set -e` + `/dev/null`-redirected `make` lines can swallow build failures — log build output to a file.

### 2026-11-17 — every token-phase failure reported as "sign-in code expired" (F12, review finding, REPRODUCED)
- **Task:** Address F12: any `poll_for_access_token()` failure other than a user abort (token_type mismatch, oversized token, fatal network error, provider denial, ...) showed the single USER_NOTICE_EXPIRED text, so a user whose sign-in was declined was told the code had expired.
- **Decisions & Rationale:** Distinguish internal reasons from the polling phase: new `token_phase_t` enum (`TOKEN_PHASE_EXPIRED` / `TOKEN_PHASE_DENIED` / `TOKEN_PHASE_UNAVAILABLE`) + `*phase` out-param on `poll_for_access_token()`, defaulted to UNAVAILABLE at entry and set only at the expired-code sites (the three deadline/`remain_ms<=0` loop breaks) and the definitive-4xx site (`expired_token` → EXPIRED, `access_denied` → DENIED; all other definitive errors stay UNAVAILABLE). `pam_sm_authenticate()` maps: DENIED → new `USER_NOTICE_NOT_APPROVED` ("Sign-in was declined..."), EXPIRED → existing `USER_NOTICE_EXPIRED`, else → existing `USER_NOTICE_SERVICE`. PAM status codes, audit logs, and the no-notice-on-PAM_ABORT behavior all unchanged — only which user-visible notice is shown. e2e: `run_case` gained an optional 5th arg (expected notice substring, grep -qF against the case's `.out`, which already captures every `PAM_TEXT_INFO` the driver prints); scenarios 3 (`provider-denied`) and 7 (`code-expired`) now assert the exact notice. Docs: getting-started "User-Visible Failure Notices" rewritten to describe the outcome-matched notices.
- **Gotchas & Lessons:** The `USER_NOTICE_*` constants block already existed with an EXPIRED notice; the bug was only in the caller's single-branch mapping. Notice strings must stay printable-ASCII (stated invariant in the constants' doc comment) and "intentionally generic" about *which security control* — but naming the provider outcome (declined vs expired vs service-unavailable) is exactly what the finding asked for and leaks no local control detail.
- **Verification:** In progress at log time: `clang-format --dry-run --Werror` clean, `bash -n` clean, `make check-scrub` OK, `gen-changelog.py` parses the new 0.3.3 `### Changed` bullet. Running: ubuntu:24.04 CI-mirror gate (gcc/clang builds + CMocka + clang-tidy + ASan/UBSan/LSan) and `make sandbox` (asserts the new notices end-to-end in the declined and expired scenarios).

### 2026-11-16 — JWT exp/nbf checks accepted NaN (F6, review finding, REPRODUCED)
- **Task:** Address F6: json-c parses the non-standard `NaN`/`Infinity` literals as json_type_double, and all NaN comparisons are false, so `"exp": NaN` (or `nbf`) bypassed the expiry/not-yet-valid checks in `verify_token_metadata()`.
- **Decisions & Rationale:** `src/jwt.c`: added `#include <math.h>` (isfinite compiles to a builtin, no `-lm` needed in the Makefile LIBS). After the existing int/double type dispatch, `exp_val` and `nbf_val` are rejected via `!isfinite(...)` with a distinct audit-log line ("non-finite 'exp'/'nbf' claim"), scrubbed+`json_object_put` on the way out (fail-closed, matching every sibling branch). Step 3/4 doc comments updated to state the finiteness requirement. Tests: new CMocka case `test_jwt_non_finite_claims_rejected` (fixtures: exp=NaN, exp=Infinity, nbf=NaN → -1; finite far-future exp control → 0), registered right after `test_jwt_numeric_date_and_exp_policy`. Base64url fixtures generated via Python (`eyJ...IiwiZXhwIjpOYU59`-style payloads). No Makefile link change.
- **Gotchas & Lessons:** (a) The editor's first include edit failed because I used `#include "pam_oidc_device.h"` — the real line is `#include "../include/pam_oidc_device.h"`; verify exact text before constructing old_text. (b) read_files returned "[outdated]" for src/jwt.c this session; fall back to `sed -n` when that happens.
- **Verification:** PASSED — ubuntu:24.04 CI-mirror gate: gcc & clang builds zero-warning, 59/59 CMocka tests under gcc, clang, and ASan/UBSan/LSan, clang-tidy clean. New `test_jwt_non_finite_claims_rejected` OK in all three runs. Local: `clang-format --dry-run --Werror` clean; `make check-scrub` exit 0; regenerated `%changelog` exactly 6 valid `*` headers, 0 stray. Working tree cleaned.

### 2026-11-16 — provider rate-limit exhaustion via connection loops (F5, review finding, DESIGN, documented)
- **Task:** Address F5: every SSH connection for an allowed username sends a device-authorization request to the provider *before* user input; a connection loop can exhaust the provider's rate limit for this client and lock out real users.
- **Decisions & Rationale:** Documented rather than in-module code. The finding offered "document sshd tuning, or add a local per-source rate limit" — the code option is not implementable in this layer: PAM exposes no peer-address API (already established in the §8/show_host work), so per-source limiting in the module is impossible, and a host-wide limiter would need cross-process state shared by concurrent sshd workers (out of PAM scope) plus a new config key ("ask first" boundary). sshd enforces per-source pre-auth throttling and is the correct layer: `PerSourcePenalties` (OpenSSH ≥ 9.7), `MaxStartups`, `MaxAuthTries`, `LoginGraceTime`. Changes: (a) `docs/getting-started.md` §4 new "Protecting the Provider from Connection Bursts" subsection with a recommended drop-in + `sshd -T` verification command; (b) `docs/threat-model.md` new "Provider Rate-Limit Exhaustion (Self-DoS)" matrix row + new §9 (attack, in-module scope boundary, control table, drop-in, monitoring) + TOC entry; (c) CHANGELOG 0.3.3 `### Documentation` bullet. No code changes. Confirmed `verify_user_access()` runs before `request_device_authorization()` (pre-flight), so a narrow `allow_users`/`AllowUsers` caps provider contact.
- **Gotchas & Lessons:** When a finding offers "document X or implement Y", check whether the code is even implementable in the layer — here PAM's missing peer-address API was already established in-repo; re-deriving that constraint per finding wastes cycles, so cite it.
- **Verification:** Docs-only change — no build/test gates needed. Regenerated `%changelog` via `packaging/gen-changelog.py`: still exactly 6 valid `*` entry-header lines, 0 stray `*`-leading lines (the F4-era generator bug stayed fixed for the new bullet's wraps).

### 2026-11-17 — token_type compared case-sensitively (F4, review finding, REPRODUCED)
- **Task:** Address review finding F4: `strcmp(ttype, "Bearer")` in the token-response handling broke compliant providers sending lowercase "bearer" (RFC 6749 §5.1 says the value is case-insensitive; docker repro showed "Bearer"→0, "bearer"→PAM_AUTH_ERR).
- **Decisions & Rationale:** `src/pam_module.c` (~line 899): `strcmp` → `strcasecmp`; comment updated to cite the RFC's case-insensitivity. No new `<strings.h>` include — repo convention: `src/config.c` already uses `strcasecmp` with just `<string.h>` (glibc declares it under `_GNU_SOURCE`) and passes every gate; keep includes minimal/consistent. Fail-closed semantics for missing/foreign token types unchanged. Added a 0.3.3 `### Fixed` changelog bullet (newest-first position).
- **Gotchas & Lessons:** None new. Note the finding cited `src/pam_module.c:787` — the actual code was at ~line 897 (file shifted since the finding was written); always grep for the code, not the cited line.
- **Verification:** PASSED — `clang-format --Werror` clean; regenerated `%changelog` exactly 6 valid `*` headers, 0 stray. ubuntu:24.04 CI-mirror gate: gcc & clang zero-warning, 58/58 tests under gcc/clang/ASan-UBSan-LSan, clang-tidy clean. rockylinux:8 full `make rpm` loop (incl. spec %check) built + installed the RPM and passed the layout check.

### 2026-11-17 — `[prompt] show_expiry` default flipped false → true
- **Task:** User: "I think the show_expiry should default to true." (explicit schema-default change; user is authority per AGENTS.md "ask first" boundary.)
- **Decisions & Rationale:** The built-in default template's trailing status line now carries "(expires in …)" by default whenever the provider advertises `expires_in` — honest, useful time-boxing for the approver; opt-out via `show_expiry = false`. Semantics unchanged: the flag still only affects the BUILT-IN default template; `{expiry}` in any custom `init_message` is independent of it. Shipped `config/pam_oidc_device.conf` and all `examples/*.conf` use CUSTOM `init_message`s without `{expiry}`, so no shipped deployment's prompt changes — only deployments relying on the built-in default. Changes: `src/config.c` default `0` → `1` (+ comment); `include/pam_oidc_device.h` field doc ("1 (default) adds …; 0 hides it"); `src/pam_module.c` doc comments (3 places); tests: minimal-valid config default assert `0` → `1`, full-sections line flipped to `show_expiry = false` → assert `0` (both bool parse directions stay pinned; no new test function — sibling keys already pin `parse_bool` true/false); render-test comment "(default)" dropped (flag is explicit there, not a config default). Shipped config + getting-started.md commented sample became `#show_expiry = false` (opt-out) with "Set to false to hide" wording; CHANGELOG 0.3.3 bullet rewritten: default `true`, and the old "default prompt wording is unchanged" claim replaced with "the only out-of-the-box wording change is the built-in default template."
- **Gotchas & Lessons:** (a) When a config default flips, grep for the STATED default in prose, not just the code: doc comments in 3 C files, 2 config examples, docs, and CHANGELOG all asserted the old default. (b) The editor tool's displayed indentation in read_files output is NOT reliable for exact-match edits in this repo — verify indented comment blocks with `python3 -c "print(repr(open(...).readlines()[n:m]))"` before constructing old_text; two edits failed on 1-space indent mismatches (9 vs 10, 5 vs 6 spaces). (c) Two containers mounting the same in-tree-build source dir in parallel RACE on `src/*.o`/`build/` — run distro gate containers strictly sequentially.
- **Verification:** PASSED — ubuntu:24.04 CI-mirror gate: gcc & clang builds zero-warning, 58/58 CMocka tests under gcc, clang, and ASan/UBSan/LSan, clang-tidy clean. rockylinux:8 full `make rpm` loop (incl. spec %check) built `pam_oidc_device-0.3.3-1.el8.aarch64.rpm`, installed, and passed the `/lib64/security` + `/etc` layout check. Local: `clang-format --dry-run --Werror` clean; regenerated `%changelog` still exactly 6 valid `*`-entry-header lines. NOTE: first container run FAILED because `tests/test_suite.c`'s `init_config_defaults()` helper (line ~1433, "Keep in sync with load_config() defaults") did not mirror the new `cfg->show_expiry = 1;` default — the config-parse default actually lives in `load_config()` (config.c ~line 964), and the test helper is a second, independent copy. Any future default change must be mirrored in BOTH places.

### 2026-11-17 — CI EL8 RPM failure: `gen-changelog.py` emitted `*`-leading body lines into `%changelog`
- **Task:** Fix CI job "EL8: Rocky Linux 8 (RPM)" — `rpmbuild` died with `error: bad date in %changelog: which machine* the sign-in belongs to — the one piece of context a user can use` during `make rpm`.
- **Root cause:** `packaging/gen-changelog.py` collected changelog items with `stripped.startswith('-') or stripped.startswith('*')` on the STRIPPED line — so indented wrapped-continuation lines of a bullet (e.g. `  *which machine* the sign-in belongs to …`, an inline-emphasis wrap in the new 0.3.3 "Security hardening" bullet; also `**device-code phishing**…` and `**uid 0, …**` wraps) became `%changelog` lines starting with `*`. rpmbuild parses ANY `*`-leading `%changelog` line as a new entry header and demands a valid `Day Mon DD YYYY` date there → "bad date". Latent since the generator was written; first triggered by the 0.3.3 bullets (earlier sections only ever had column-0 `-` bullets whose wraps didn't start with `*`).
- **Fix (generator, not the prose):** item collector now (a) only accepts bullets at column 0 (`line.startswith('- ')` / `'* '`, first char not whitespace — indented lines are prose continuations), and (b) normalizes every emitted item to `- …` so no generated `%changelog` line can ever begin with `*`, even if a future CHANGELOG section uses `*` bullets. CHANGELOG.md prose untouched (the wrapped `*which machine*` line is correct Markdown).
- **Gotchas & Lessons:** Any generator that feeds text to an rpm `%changelog` must remember rpmbuild's header grammar: `*`-leading line == entry header == must carry a parseable date. When editing CHANGELOG.md, re-run `python3 packaging/gen-changelog.py` and eyeball the output (or run `make rpm` in a rockylinux container) before pushing — the RPM gate is the only consumer. Also note the distro CI job (`distro-build.yml`) does the full loop: build → `make rpm` → `dnf install` the RPM → layout check; mirror it in `rockylinux/rockylinux:8` (dnf-utils + powertools + gcc/pam-devel/libcurl-devel/json-c-devel/openssl-devel/libcmocka-devel/rpm-build — spec `%check` runs the CMocka suite).
- **Verification:** PASSING — `rockylinux/rockylinux:8` container re-run of the exact CI loop: `make rpm` (rpmbuild -ba incl. spec `%check`) succeeded, `pam_oidc_device-0.3.3-1.el8.aarch64` installed via dnf, `/lib64/security/pam_oidc_device.so` + `/etc/pam_oidc_device.conf` present (`EL8_GATES_PASSED`). Local: regenerated changelog machine-checked — 6 entries, all 6 `*`-leading lines match the valid entry-header grammar, all item lines `-`-leading, zero stray `*` lines.

### 2026-11-17 — Trailing status line reworded: "on <host>" → "to sign in to <host>"
- **Task:** User called out that "Waiting for your approval **on** <host>; ..." is inaccurate: the approval is not performed *on* that machine — the sign-in request is *for* that machine.
- **Decisions & Rationale:** New canonical wording: "Waiting for your approval **to sign in to** <host>; this session completes automatically once you sign in." The approval is *for the purpose of signing in to* the named host. Applied to: (a) the built-in default template — `host_clause` format in `render_prompt_message()` changed from `" on %s"` to `" to sign in to %s"` (buffer grown 264 → 280: 15-char prefix + 255-char max hostname + NUL); (b) every shipped `init_message` (`config/pam_oidc_device.conf`, `examples/{cilogon,entra_id,keycloak}.conf`, `tests/e2e/pam_oidc_device.e2e.conf` — the e2e line keeps its article-less "Waiting for approval to sign in to {host}"); (c) all quoted wording in docs (`docs/getting-started.md`, `docs/threat-model.md` §8, `include/pam_oidc_device.h` field docs, shipped-config comments, CHANGELOG 0.3.3 bullet — revised in place since 0.3.3 is unreleased); (d) `test_prompt_rendering` expected strings. The `{host}` template token semantics are UNCHANGED (still the bare hostname — presentation glue lives in template text). Left alone: README.md's "approval on the second device" (different, accurate context) and memory.md historical entries.
- **Gotchas & Lessons:** Wording-length changes break the clang-format line-wrapping of test expected-strings: `sed` the wording first, then `clang-format -i tests/test_suite.c`, then the `--dry-run --Werror` check — the round-1 formatted layout is stale once strings grow.
- **Verification:** PASSING — CI-mirrored ubuntu:24.04 container re-run: gcc+clang builds 0 warnings, 58/58 CMocka (incl. updated `test_prompt_rendering` expectations), clang-tidy clean, ASan/UBSan/LSan clean (`ALL_GATES_PASSED`). Local: `make check-scrub` OK, `clang-format --dry-run --Werror` clean.

### 2026-11-17 — Device-code approval window in the prompt: `[prompt] show_expiry` + `{expiry}` token
- **Task:** User follow-up on the demoted host status line: the trailing line should also be able to show how long the user has to complete the approval ("Waiting for your approval; ..."), optionally — only displayed if a `[prompt]` config option is set and/or a prompt placeholder is present.
- **Decisions & Rationale:** New `[prompt] show_expiry` boolean, **default `false`** (opt-in — new information, unlike `show_host` which was already shown). `true`: built-in default template gains the clause → "Waiting for your approval on <host> (expires in 15 minutes); ...". New `{expiry}` template placeholder in ANY `init_message`: expands to a human-readable duration via new static `format_expiry_seconds()` in pam_module.c ("45 seconds" < 1 min; whole minutes rounded up < 1 h; "N hour(s) [M minute(s)]" ≥ 1 h; round-up happens on TOTAL minutes first so 7199 s → "2 hours", never "1 hour 60 minutes"); unknown window (0) → empty string (same convention as `{host}` off). OR-semantics per user request: `show_expiry` alone (default template) or `{expiry}` alone (any template) is enough. Value shown = `dev.expires_in` — the provider's `expires_in` clamped by `[runtime] max_poll_seconds`, i.e. the module's effective wait window (documented as such; honest, conservative). `render_prompt_message()` gained an `int expires_in` parameter (public-header signature change; `pam_sm_authenticate` passes `dev.expires_in` — prompt renders in Step 4, after `request_device_authorization` in Step 3). Default-template rendering refactored: the 4 host-branch snprintfs collapsed into 2 (direct/plain URL) + optional `host_clause[264]` (" on <host>") + `expiry_clause[48]` (" (expires in <X>)") composed into the trailing line — host-off/expiry-off combinations render byte-identical to the pre-change wording. No shipped template/example carries `{expiry}` (opt-in), so default prompt is unchanged. Related history: the live in-place `show_countdown` MM:SS timer was built 2026-11-08 and deliberately removed 2026-11-09 (inter-poll repaint noise) — this is the static one-shot successor, not a resurrection.
- **Gotchas & Lessons:** (a) 14 `render_prompt_message` call sites in test_prompt_rendering needed the new arg — updated with a /tmp Python regex helper (pattern anchored on the `"BCD-123"[...]` code arg + known buffer identifiers; assert count == 14), then `clang-format -i tests/test_suite.c` to normalize (file was format-clean before, so diff stays scoped). (b) `format_expiry_seconds` rounds up on total minutes, not per-unit — naive `expires_in/3600` + `ceil(%3600)` produced "1 hour 60 minutes" at 7199 s.
- **Verification:** PENDING the CI-mirrored ubuntu:24.04 container run. New CMocka coverage in `test_prompt_rendering`: default template with show_expiry on (900 s → "(expires in 15 minutes)", direct form), 45 s → "(expires in 45 seconds)" (plain form), unknown window (0) with flag on → no clause, flag off with 900 s → no clause (opt-in regression); `{expiry}` token: 900 → "15 minutes", 3600 → "1 hour", 0 → "Approval window: \n" (empty expansion). Config tests: `show_expiry` default 0 in `test_parse_config_file_minimal_valid`; `show_expiry = true` → 1 in `test_parse_config_file_full_sections`. Docs: shipped config `[prompt]` placeholder list + commented `#show_expiry = true`, getting-started.md placeholder list + option doc, CHANGELOG [0.3.3] Added bullet.

### 2026-11-17 — Host display UX follow-up: demoted to trailing status line + gated behind `[prompt] show_host`
- **Task:** User follow-up on commit `5c039d4` (the `Host:` credential-line): (a) demote the host display into the trailing status line ("Waiting for your approval on <host>; ...") so the credential block keeps its original two lines; (b) gate the display behind a config key so deployments can opt out.
- **Decisions & Rationale:** New `[prompt] show_host` boolean, **default `true`** ("opt out" semantics). `true`: built-in default template names the host in the trailing status line; `{host}` expands to the hostname. `false`: built-in default reverts to the exact pre-`5c039d4` host-free wording; `{host}` expands to an **empty string**; `gethostname()` is not called at all (empty `host_disp`). `{host}` = bare hostname (or empty) — predictable placeholder semantics; presentation glue (" on ") lives in the template text. All shipped templates (`config/pam_oidc_device.conf`, `examples/{cilogon,entra_id,keycloak}.conf`, `tests/e2e/pam_oidc_device.e2e.conf`) demoted to the "on {host}" status-line form; caveat documented: with `show_host = false` a custom template's "on {host}" renders "on ;" — opt-out deployments should drop the clause or clear `init_message` (the built-in default adapts automatically).
- **Gotchas & Lessons:** (a) Test configs are built with `memset(&cfg, 0, ...)` → `show_host` is 0 unless set explicitly: every existing `render_prompt_message` call site expecting host output needed `cfg.show_host = 1` (re-grep all call sites). `init_config_defaults()` in test_suite.c mirrors load_config defaults — keep both in sync when adding keys. (b) Terminal output in this environment escapes backslashes (`\` shown as `\\`), making C-literal `\n` vs `\\n` diagnosis from displayed output unreliable — probe with `hex(ord(c))` character codes instead of eyeballing reprs. (c) Editor-tool JSON escaping + C file bytes + shell heredocs layer up; for backslash-laden text (C string literals like `"show_host = false\n"`) a backslash-free Python helper using `chr(92)` is the reliable route.
- **Verification:** PENDING the CI-mirrored ubuntu:24.04 container run (gcc+clang builds, CMocka, clang-tidy, sanitize). New CMocka coverage: default-template host-on/host-off (direct + plain URL forms), `{host}` on/off substitution, non-printable hostname accepted when host is gated off, `show_host` parse (false→0) + default-preserved (1) in config tests.

### 2026-11-17 — F1 review finding: device-code phishing corrected in threat model; target host now shown in prompt (`{host}`)
- **Task:** Address review finding F1 (HIGH): `docs/threat-model.md:75` credited PKCE with defeating a "code-phishing relay", but device-code *phishing* (attacker initiates the flow from the victim's host, social-engineers approval) is not stopped — the attacker holds the `code_verifier` and the identity really is the victim's.
- **Decisions & Rationale:** Two-part fix. (1) **Docs (the core ask):** threat matrix — dropped "code-phishing relay" from the "Device Code Interception / Replay" row and added a scope-boundary note that PKCE only stops an *interceptor* who was not the flow's initiator; added a new **High** "Device-Code Phishing (Social Engineering)" row documented as a **residual risk**; new deep-dive §8 (attack walkthrough, why PKCE/identity checks can't stop it, mitigations: host in prompt, prefer IdPs whose approval page shows client context, network restrictions / second factor for privileged accounts, user awareness, residual-risk WARNING callout); TOC entry; out-of-scope item 4 (approver vigilance & provider approval pages). (2) **Code mitigation:** `render_prompt_message()` gained a `host` parameter (public-header signature change — user instruction explicitly requested the prompt change) + a `{host}` `init_message` placeholder; default template shows `Host: <hostname>`; `pam_sm_authenticate()` resolves it via `gethostname()` (256-byte stack buffer; failure → logged + "(unknown)" — host bytes still pass the `is_safe_rendered_prompt()` fail-closed check). All shipped `init_message` templates (`config/pam_oidc_device.conf`, `examples/{cilogon,entra_id,keycloak}.conf`, `tests/e2e/pam_oidc_device.e2e.conf`) carry the host line — remember from 2026-11-10 gotcha that deployments with `init_message` set do NOT get the built-in default. **Connecting-client IP is NOT shown:** PAM exposes no peer-address API; documented honestly instead (threat model §8 + CHANGELOG).
- **Gotchas & Lessons:** (a) The CMocka `test_prompt_rendering` had one 6-arg call site (the ESC-in-URL assert) that the harness caught — when changing a function signature, re-grep every call site for arg count, not just visual match. (b) `docs/threat-model.md` TOC sub-items use **2-space** indent, and the §1 placeholder list contains a literal double-backslash `\\n` (markdown-escaped) — both caused editor anchor misses; byte-level checks (python repr) before re-anchoring. (c) Long heredoc commands from this environment get corrupted in transit — write helper .py files with the editor tool and run `python3 /tmp/x.py` instead.
- **Verification:** LOCAL (macOS) only — isolated harness (awk-extracted real `is_safe_terminal_string` (config.c) + `is_safe_rendered_prompt`/`render_prompt_message` (pam_module.c)) compiled and ran CLEAN under strict flags (`-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wformat=2 -Wformat-security -O2`) on **clang, clang+ASan/UBSan, and gcc**: ALL PASS (11 assertion groups incl. `{host}` substitution, both default-template shapes with `Host: testhost`, non-printable-hostname rejection, NULL-host rejection, truncation). `clang-format --dry-run --Werror` clean on all 3 touched C/H files (ran `clang-format -i tests/test_suite.c` once); `make check-scrub` green. NOT RUN: `make`/`make test`/clang-tidy/cppcheck/`test-sanitize`/e2e (no libpam on this host). STILL REQUIRED: Linux gates / CI (compile-matrix gcc+clang, full CMocka incl. updated `test_prompt_rendering`, e2e sandbox — prompt text not asserted there, so the new host line is safe).

### 2026-11-17 — CI green-up: e2e uid0-alias conf backup EACCES (non-root shell redirection) + EL8 dnf best-candidate failure
- **Task:** Two CI failures on the uid-0 `allow_root` guard commit: (1) `e2e-sandbox` — `run_e2e.sh:190: /tmp/pam_oidc_device_e2e/conf.uid0.orig: Permission denied` after scenario 6/8; (2) `distro-build` EL8 — dnf `cannot install the best candidate ... nothing provides libgcc >= 8.5.0-31.el8_10 needed by gcc-8.5.0-31.el8_10`.
- **Root cause 1 (regression in the new uid0-alias scenario):** CI runs `./tests/e2e/run_e2e.sh` as a non-root user with passwordless sudo, so `$SUDO cp "$CONF" "$WORKDIR/conf.uid0.orig"` created a **root:root 0600** backup (cp-as-root copies the source's 0600 mode from `/etc/pam_oidc_device.conf`). The follow-up restore `$SUDO tee "$CONF" < "$WORKDIR/conf.uid0.orig"` fails because the **input redirection is opened by the non-root shell itself**, not by sudo → EACCES. General rule: in this script any file a later *local* redirection must read must be created via a local redirection (`$SUDO cat <rootfile> > local`), never via `$SUDO cp`.
- **Fix 1:** `tests/e2e/run_e2e.sh` scenario 6 now writes the backup with `$SUDO cat "$CONF" > "$WORKDIR/conf.uid0.orig"` + `chmod 600` (live configs may hold client credentials), and the EXIT trap now also `rm -f` the `conf.uid0.{orig,tmp}` files so a mid-flight abort does not leave a config copy (possibly with secrets) in the workdir.
- **Root cause 2 (upstream mirror skew, not our code):** Rocky 8 AppStream published `gcc-8.5.0-31.el8_10` without its matching `libgcc`/`libgomp` packages on the mirrors dnf was reading.
- **Fix 2:** `.github/workflows/distro-build.yml` EL8 install step now falls back to `dnf install -y --nobest ...` (same package list) when the best-candidate resolve fails, allowing an older resolvable gcc. Scoped to EL8 only; EL9/EL10 paths untouched.
- **Verification:** `bash -n tests/e2e/run_e2e.sh` clean; workflow YAML parses (`python3 -c yaml.safe_load`). **NOT yet verified on Linux** — both fixes need the CI `e2e-sandbox` and `EL8: Rocky Linux 8 (RPM)` jobs to go green (or an ubuntu:24.04 container run of `run_e2e.sh` for the script fix; the EL8 mirror issue is only reproducible against the affected mirrors).
- **Follow-ups / Open Items:** If EL8 keeps flapping on the broken candidate, consider pinning `gcc` to a resolvable version instead of `--nobest`. `shellcheck` is not in the local macOS toolchain; CI lint does not gate `.sh` files beyond `make lint` (no shellcheck step confirmed in `lint.yml` at edit time).

### 2026-11-17 — F2 regression test was itself buggy: inverted `json_object_object_add` check
- **Task:** The F2 commit ("fail-closed deny-only group policy") still failed Linux CI under both gcc and clang: `test_verify_group_membership_deny_only_fail_closed` → `assert_non_null(uinfo)` at `tests/test_suite.c:1248` (F2) / the allow-only mixed-array step. Reproduced locally in `ubuntu:24.04` Docker (clang 18, json-c 0.17, cmocka 1.1.7) — **deterministic, not a compiler quirk**.
- **Root cause (the whole rabbit hole):** the F2 test helper `group_claim_uinfo()` did `if (!j_claim || !json_object_object_add(uinfo, "groups", j_claim)) { put; return NULL; }`. But json-c's `json_object_object_add()` returns **0 on success, -1 on failure**, so `!json_object_object_add(...)` is true **exactly on success** → the helper freed the tree and returned NULL on the success path, and returned the tree on the failure path. `assert_non_null(uinfo)` then failed on every Linux build. Confirmed by: (a) a standalone probe (`json_object_object_add` on a fresh object prints `rc=0` on success), (b) gcc's disassembly of the helper matching the source logic (`cmp w0,#0; b.ne` into the put/NULL block on rc==0), and (c) an LD_PRELOAD shim showing `object_add#1 … -> rc=0` yet the test still failing.
- **Fix:** `tests/test_suite.c` `group_claim_uinfo()` now checks `json_object_object_add(...) != 0`. **No module code changed** — production (`src/`) never calls `json_object_object_add()`. CHANGELOG `[Unreleased]` gained a Testing entry.
- **Gotchas & Lessons:**
  1. **json-c `json_object_object_add` (and the `_add` family) return 0-on-success / -1-on-failure** — the opposite of the "nonzero = success" convention most libc helpers use. Never write `!json_object_object_add(...)` to mean "did it fail"; write `... != 0`.
  2. This bug was **invisible in the local macOS harness** because (a) the full CMocka suite can't build without Linux PAM headers, and (b) the isolated ASan/UBSan harness verified the *production* `verify_group_membership()` gate (byte-identical copy), not the test *helper* that feeds it. A helper bug only shows up when the real suite runs against a real json-c on Linux.
  3. **Reproduction recipe on macOS (no PAM):** `docker run --rm -v <repo>:/work -w /work ubuntu:24.04` after `apt-get install -y clang gcc make libpam0g-dev libcurl4-openssl-dev libjson-c-dev libcmocka-dev libssl-dev`; then `make test CC=clang EXTRA_CFLAGS=-Werror`. A persistent dev image (`pam-dev`) with those + gdb avoids re-running apt each time.
  4. Debugging dead-ends that looked plausible but were NOT the cause: clang miscompile (disproved — gcc shows the same logic), GOT/PLT slot corruption & `_dl_fixup` re-binding (red herring; slots read correctly at failure), ASan/UBSan/valgrind (all clean — because there is no memory error; it's a pure logic inversion in the helper), a "flaky"/layout-dependent failure (it's deterministic).
  5. `readelf -r`/`objdump -d` on the test binary confirmed the helper goes through the PLT and that json-c links dynamically (`libjson-c.so.5`); a `strdup`/malloc OOM theory was also wrong — `object_add` returned 0.
- **Verification (Linux, `ubuntu:24.04` Docker):** `make test CC=clang EXTRA_CFLAGS=-Werror` → 58/58 PASS; `make test CC=gcc EXTRA_CFLAGS=-Werror` → 58/58 PASS; `make test-sanitize CC=clang EXTRA_CFLAGS=-Werror` (ASan+UBSan+LSan) → 58/58 PASS; `make lint` → OK; `make check-scrub` → OK. Verified on both the F2 tree and HEAD (F3).
- **Follow-ups / Open Items:** Commit the one-line test fix; Docker e2e (`make sandbox`) re-run to confirm all 8 scenarios (incl. `uid0-alias-denied` + F2 repro claims) still pass; then version bump to 0.3.3 and tag.

### 2026-11-16 — F3 security fix: `allow_root` guard now targets uid 0, not the name "root"
- **Task:** Fix a HIGH-severity bypass (reproduced in Docker): `allow_root = false` refused only the account literally named `root`; an alternative uid-0 account (`toor` via `useradd -o -u 0`, or any site-specific admin alias) authenticated fine.
- **Changes:** `src/identity.c` `verify_user_access()`: the root gate now runs when `!cfg->allow_root`; it denies on name `root` **or** on `getpwnam_r(pam_user, ...)` resolving to `pw_uid == 0`. Added `#include <pwd.h>`. New e2e scenario `uid0-alias-denied` (Dockerfile creates `toor` with `-o -u 0`; run_e2e.sh idempotently creates it too, now 8 scenarios; the scenario temporarily strips `allow_users` from the fixture config via `sudo tee` so ONLY the uid-0 gate can block `toor` — see gotchas). Unit test pins the not-found path (a >32-char impossible login name passes the uid gate; still blockable via `deny_users`). Docs updated: `docs/access-control.md` (param table + Root Default-Deny rule), `docs/threat-model.md` (gate-1 table + bullet), `docs/testing.md` (scenario table, PAM-rc table, checklist), `config/pam_oidc_device.conf` comment, `include/pam_oidc_device.h` (config field + `verify_user_access` doc). CHANGELOG `[Unreleased]`/`### Fixed` entry added.
- **Decisions & Rationale:** Deliberate deviation from the reviewer's suggested `if (getpwnam_r(...) != 0 || !res) return 0;`: a name that resolves to **no** local account is NOT refused by this gate. Rationale: the module supports PAM flows where the local account does not yet exist (IdP-first), so fail-closing on "not in /etc/passwd" would turn gate 1 into a "local account must exist" requirement — a much broader regression than F3. Local uid-0 accounts are *always* in the account database (shadow(5) holds hashes; entries live in /etc/passwd or an NSS source getpwnam_r consults), so deny-on-confirmed-uid-0 plus the name-based `root` check fully closes the bypass; an NSS lookup failure only leaves the name check in place, which is out of scope under the threat model's untampered-host assumption.
- **Gotchas & Lessons:** (1) `getpwnam_r` returns 0 on success with `*result` possibly NULL (not found) and ERANGE on a too-small buffer — test `ret == 0 && res != NULL && res->pw_uid == 0`. (2) A 4096-byte `pw_buf` stack buffer in a PAM module is fine (established pattern; PAM runs in the service process). (3) CMocka tests can't deterministically create a second uid-0 user (CI runs unprivileged) — pin uid-0 alias behavior in the e2e sandbox instead; the unit test instead pins the fail-open-on-not-found semantics with a name longer than Linux's 32-char login limit (guaranteed absent). (4) `useradd -o -u 0 toor` needs `-o` (non-unique uid) and works in the fresh ubuntu:24.04 image where root owns uid 0. (5) **Masking gate:** the e2e fixture sets `allow_users = alice,bob`, which alone would already refuse `toor` — a new scenario that doesn't neutralize the allow list can't distinguish the uid-0 fix from an allow-list miss (both give rc 6). Fix: scenario 6/8 temporarily strips `allow_users` from the live config (`sudo tee` preserves the root:root 0600 inode; a plain `> $CONF` redirect runs as the invoking user and fails on a 0600 root-owned file), then restores it. Pre-fix the scenario yields PAM_AUTH_ERR (7, claim mismatch) instead of 6 — regression pinned.
- **Verification:** LOCAL (macOS) only — `clang-format --dry-run --Werror` clean on `src/identity.c`, `tests/test_suite.c`, `include/pam_oidc_device.h`; `make check-scrub` green; `packaging/gen-changelog.py` still parses; `bash -n tests/e2e/run_e2e.sh` clean; an isolated harness with the post-fix gate logic copied verbatim compiled zero-warning under the strict flag set (gcc) and passed all behavior asserts incl. ASan+UBSan (uid-0 alias deny, root-name deny, allow_root=true pass, not-found pass, deny_users still win). NOT RUN: `make`/`make test`/`test-sanitize`/clang-tidy/cppcheck/e2e-sandbox (no PAM headers on this host). STILL REQUIRED: Linux gates / CI.
- **Follow-ups / Open Items:** Linux CI confirmation (unit + e2e `uid0-alias-denied`); ship with the next version bump (0.3.3) alongside the F2 group-claim fix.

### 2026-11-16 — F2 security fix: deny-only group policy fail-closed on unusable claims
- **Task:** Fix a HIGH-severity bypass (reproduced in Docker): with `deny_groups` set and `allow_groups` empty, a groups claim that is missing, JSON `null`, of a wrong type (e.g. `123`), or a comma-delimited string >255 bytes (the fixed `char val_copy[256]` scratch buffer made `copy_checked` fail and the split silently skipped) all returned "allowed".
- **Changes:** `src/identity.c` `verify_group_membership()` is now fail-closed whenever any group policy is active: missing/invalid UserInfo JSON → 0; claim absent or JSON `null` (json-c returns a NULL pointer for null) → 0; claim neither array nor string → 0; array containing a non-string element → 0 when `deny_active` (allow-only still skips such elements — behavior preserved); comma-delimited strings are split in place on a `malloc(strlen+1)` heap copy instead of the 256-byte stack buffer, and `malloc`/copy failure → 0 (frees on all paths). New CMocka test `test_verify_group_membership_deny_only_fail_closed` (+ `group_claim_uinfo` helper) covers all five bypass shapes, a 300-byte claim with the denied token leading and at byte 260 (past the old cap), and a long clean claim (no spurious deny). Docs updated: `docs/access-control.md` §2 rule 5 (Fail-Closed on Unusable Claims) and `docs/threat-model.md` Figure 2 gate-4 reject column. `CHANGELOG.md` gained a new `## [Unreleased]` / `### Fixed` security entry (0.3.2 is already tagged).
- **Decisions & Rationale:** Fail-closed applies to *all* active policies, not just deny-only: if membership cannot be established, treat it as a non-match (deny for allow-only, deny for deny-only). The allow-list behavior for non-string array elements is deliberately unchanged to avoid a second behavior break. The whole-string fast-path (`group_value_denied(val)` before splitting) is untouched.
- **Gotchas & Lessons:** (1) json-c maps a JSON `null` value to a `NULL` pointer, so `json_object_object_get_ex(...) || !j_group` conflates "absent" and "null" — that conflation is now safe (both deny) but was the latent bypass. (2) `strtok_r` needs a mutable copy sized to the full input; the old 256-byte cap was invisible because `copy_checked` returns a code nobody treated as fatal. (3) Banned `strcpy`/`strcat` even in test code — build long claims with `memset`/`memcpy`. (4) A test that builds a `json_object` just to serialize it must `json_object_put()` the intermediate or LSan flags it.
- **Verification:** LOCAL (macOS) only — `clang-format --dry-run --Werror` clean on `src/identity.c` + `tests/test_suite.c`; `make check-scrub` green; `packaging/gen-changelog.py` still parses and emits a valid `0.3.2-1` RPM entry; an isolated harness with the post-fix split loop copied verbatim compiled zero-warning under the full strict flag set (gcc; clang binary built OK but macOS ASan runtime hung — environment) and all 10 behavior asserts passed, including under gcc ASan+UBSan. NOT RUN: `make`/`make test`/`test-sanitize`/clang-tidy/cppcheck/e2e-sandbox (no PAM headers on this host). STILL REQUIRED: Linux gates / CI.
- **Follow-ups / Open Items:** Linux CI confirmation of the new CMocka test; Docker e2e re-run of the original repro (`DENY_GROUPS=contractors` with the 371-byte string, `123`, and `null` claims — all must now deny); ship with the next version bump (0.3.3).

### 2026-11-16 — `make fuzz` container one-liner: preseed tzdata (Chicago) + noninteractive
- **Task:** The suggested `docker run` one-liners (Makefile `fuzz-preflight` guidance +
  `tests/fuzz/README.md`) hung on tzdata's interactive "Please select the time zone" prompt.
- **Changes:** Both now pass `-e DEBIAN_FRONTEND=noninteractive -e TZ=America/Chicago` and preseed
  debconf **before** `apt-get` (`tzdata tzdata/Areas select America` +
  `tzdata tzdata/Zones/America select Chicago` via `debconf-set-selections`). The Makefile now
  prints the command as a single `printf '%s\n' "…"` line (one-liner; no backslash-continuation
  echoes).
- **Gotchas & Lessons:** (1) In make recipe lines, `\$PWD` is corrupted — make expands the
  undefined variable `$P`, leaving a stray backslash (`\WD`). Use `\$$PWD` (→ shell `\$` →
  literal `$PWD`) or `$$PWD` inside single quotes. (2) Multi-line guidance via
  `echo '…\'' / \\` continuations is a quoting trap across dash vs bash-as-sh echo semantics —
  prefer `printf '%s\n'`. (3) `debconf-set-selections` ships in the base `ubuntu:24.04` image,
  so preseeding works before any `apt-get install`.
- **Verification:** Both the preflight-printed one-liner and the README block were executed verbatim
  in a fresh `ubuntu:24.04` container — no prompts, `Current default time zone: 'America/Chicago'`,
  all six fuzz harnesses PASS (`FUZZ_MAX_TIME=5`).

### 2026-11-15 — Added opt-in libFuzzer harnesses + `make fuzz` (tests/fuzz/)
- **Task:** Add "loose" crash/UB/leak fuzzing as an opt-in `make fuzz` target, without touching `make lint` or any CI workflow.
- **Changes:** New `tests/fuzz/` with six libFuzzer harnesses — `fuzz_config` (`parse_config_file` via `fmemopen`), `fuzz_jwt_extract` (`jwt_extract_claim_string`), `fuzz_token_meta` (`verify_token_metadata`), `fuzz_string_validators` (`is_valid_https_url`/`is_safe_terminal_string`/`is_safe_user_code`/`copy_checked`/`parse_loglevel`), `fuzz_verify_claim` (`verify_claim`; regex *subject* only, pattern held fixed), `fuzz_pkce` (`pkce_compute_s256_challenge`) — a hand-picked seed corpus under `tests/fuzz/seed/<target>/`, a `tests/fuzz/README.md`, and a Makefile `fuzz`/`fuzz-build` block plus a `fuzz-preflight` gate that fails fast with per-platform install guidance (clang missing / dev headers missing / non-Linux host → container one-liner).
- **Decisions & Rationale:** Kept it fully opt-in and out of lint: `make lint`/pre-commit globs are `src/*.c include/*.h tests/*.c` (non-recursive), so `tests/fuzz/*.c` is never lint-checked or CI-gated. Each harness re-instruments the full module source set under `-fsanitize=fuzzer,address,undefined,leak -fno-omit-frame-pointer` (the `test-sanitize` sanitizer set + libFuzzer) and drives one leaf function; the PAM handle is `NULL` (proven safe by the CMocka suite). Fuzzing the regex *subject* (not the *pattern*) keeps `verify_claim` deterministic and crash-focused. Seeds are **copied** (never mutated) into `build/fuzz/corpus_<t>/`; crash reproducers land in `build/fuzz/` (git-ignored).
- **Gotchas & Lessons:** (1) libFuzzer's duration flag is `-max_total_time=N`, **not** `-max_time` (the latter is silently ignored → unbounded run; caught when a pass kept climbing past the tool's 300 s window and had to be `docker kill`ed). (2) GNU `cp` needs `-R` to copy a directory's contents (`cp -fR tests/fuzz/seed/<t>/. build/fuzz/corpus_<t>/`); plain `cp -f .../.` fails silently on Linux, so seeds never loaded (libFuzzer reported "0 files found" until fixed, then "2 files found"). (3) On Linux the PAM headers live under `security/` (`security/pam_modules.h`/`security/pam_ext.h`), **not** `pam/pam.h` (the macOS/HP-UX layout) — so the `fuzz-preflight` probe includes the module's own `pam_oidc_device.h` + `openssl/evp.h` and links `$(LIBS)`, rather than guessing individual headers.
- **Verification:** In the `ubuntu:24.04` CI-mirror container (clang 18.1.3): `make fuzz-build` compiles all six with **zero warnings** (`-Wall -Wextra`); `make fuzz FUZZ_MAX_TIME=10` loads the seed corpus for every target and reports all six **PASS — crash/UB/leak-free** (up to ~1.8 M execs on the string/pkce targets). Baseline is clean. `make clean` wipes `build/fuzz/`; no C/packaging/CI behavior change.
- **Follow-up:** Optional longer runs (`make fuzz FUZZ_MAX_TIME=3600`); extend to `verify_group_membership` (json array/string claims) and the cURL callbacks if a PAM-independent harness is wanted; a standalone (non-CI-gating) `fuzz.yml` workflow if continuous fuzzing is desired.

### 2026-11-15 — Accessibility polish: plain-word symbols, link labels, TOC consistency
- **Task:** Second accessibility audit pass (WCAG 2.4.4/2.4.5 + plain-language prose).
- **Changes:** (1) `≠` → "does not match" (testing.md status table); all inline `→`
  arrows in *prose* replaced with explicit words ("results in", "maps to", "shows",
  "the result is") across `docs/testing.md`, `docs/threat-model.md` (Figure 2
  caption now reads "next, …; and finally, …"), `docs/access-control.md`, and
  `examples/README.md`. Arrows inside code fences / ASCII diagrams untouched.
  (2) Bare-URL link label fixed (README footer → "[NCSA website]").
  (3) Every repeated link label made context-unique (README ×2, getting-started ×5,
  threat-model ×4). (4) `## Table of Contents` added to the four long guides lacking
  one (`getting-started`, `testing`, `jwt-validation`, `access-control`) in the
  threat-model format; anchors verified against GitHub's slug algorithm with a
  Python check (all valid, incl. the tricky `#6-enterprise-linux--authselect`,
  `#1-local-account-filtering-allow_users--deny_users` double-hyphen slugs).
- **Standing invariants:** `.agents/context.md` §8 now requires TOC-on-long-guides,
  descriptive context-unique link labels, and words-not-symbols in prose; §10.4
  audit prompt extended accordingly. CHANGELOG `[Unreleased]` → Fixed.
- **Gotchas & Lessons:** macOS `security/pam_ext.h` declares `pam_prompt`'s handle
  **non-const** — a `const pam_handle_t *` helper signature breaks the clang build
  under `-Werror` (gcc/tests pass silently); keep helper signatures
  `pam_handle_t *`. The flaky terminal corrupts long multi-line heredocs — use the
  editor tool to create script files, not `cat > file <<EOF`.
- **Verification:** docs-only round (no C changes since the last green gate).
  Grep sweep: zero `≠`, zero prose `→` (fence-external), zero bare-URL labels,
  zero duplicate link labels; TOC-anchor checker passes on all five long guides.
- **Figures 1 & 2 → tables:** both fixed-width box diagrams in
  `threat-model.md` are now tables (Figure 1: zones + relationships;
  Figure 2: five pre-flight gates with reject/continue conditions, incl.
  the fail-closed UserInfo failure the old art omitted). Refined rule of
  thumb: *any diagram whose branches all exit to the same terminal state is
  a linear early-exit pipeline — table it*; keep ASCII art (with prose
  caption) only for branches that re-converge into *different* later steps.
  Mermaid was rejected: GitHub renders it, but as raw SVG with weak
  screen-reader semantics, and it's a GitHub-only extension in plain-MD docs.
  The old art also wrapped illegibly on GitHub mobile (~77 chars wide).
- **Post-review accuracy fix (code-verified vs `src/identity.c`):** the first
  table pass carried two factual slips: gate 4 said "local NSS group
  memberships" (the codebase contains zero NSS calls — `verify_group_membership()`
  matches UserInfo *claim* values against allow/deny lists), and gate 1
  omitted the default `root` denial (`allow_root = true` opt-in). Lesson: when
  converting or keeping figures, audit them against the implementation — do not
  transcribe from the old art or adjacent prose. Also de-duplicated Figure 1
  (security properties stated once, in the relationships table; zone rows list
  contents only; added `*Zones:*` / `*Trust relationships:*` lead-ins).

### 2026-11-15 — Full accessibility review (WCAG 2.1 AA): user-visible failure notices + docs fixes
- **Task:** Repo-wide accessibility review of terminal UI/UX + documentation. Confirmed
  earlier fixes hold: badge alt text, threat-model figure captions, every code fence
  language-tagged, ASCII art only in `docs/threat-model.md` (captioned), all tables have
  header rows, no color-only cues, no stray LaTeX.
- **Decisions & Rationale:** Core UI/UX gap found: *every* failure path in
  `pam_sm_authenticate()` was log-only — users saw an unexplained "permission denied"
  (WCAG 3.3.1 *Error Identification*). Added `notify_user_failure()` (static, best-effort
  `pam_prompt()`/`PAM_TEXT_INFO`) plus three static, deliberately-generic notices
  (`USER_NOTICE_SERVICE` / `USER_NOTICE_DENIED` / `USER_NOTICE_EXPIRED`) at 14 failure
  sites. No notice on `PAM_ABORT` (user-initiated Ctrl-C) or when the conversation
  itself fails. Wording never reveals *which* control denied the attempt — details
  stay in the syslog audit trail.
- **Gotchas & Lessons:** Ubuntu's `security/pam_ext.h` declares
  `pam_prompt(pam_handle_t *pamh, ...)` **non-const** — a `const pam_handle_t *` helper
  signature breaks the clang build under `-Werror`
  (`-Wincompatible-pointer-types-discards-qualifiers`); the gcc build/tests pass silently.
  OpenSSH keyboard-interactive buffers `PAM_TEXT_INFO` until a prompt round-trip, so
  post-Enter notices may not display on every SSH client — documented as best-effort
  (local console always shows them) in code comment, README `## Accessibility`, and
  getting-started §7.
- **Docs touched:** README (Accessibility bullet + new §7 link), getting-started §7
  (new *User-Visible Failure Notices* subsection), `examples/README.md` (literal
  `$\rightarrow$` → `→`), CHANGELOG `[Unreleased]`, `.agents/context.md` §8 + §10.4
  (standing invariant: "no failure path is log-only" + audit checklist item).
- **Verification:** `ubuntu:24.04` Docker gate (§3.3) **PASSED end-to-end**: gcc +
  clang builds (zero-warning), CMocka 57/57 under both compilers, `clang-tidy` gate
  clean, `make test-sanitize CC=clang` (ASan/UBSan/LSan) 57/57. (First run caught
  the const-qualifier bug on the clang build; fixed and re-verified.)
  `make check-scrub` + `make check-licenses` pass on macOS.
- **Follow-ups / Open Items:** Optional one-line "out of scope" note in README
  Accessibility section (IdP web pages where the code is approved are not this
  project's content).

### 2026-11-15 — Accessibility alignment: docs + terminal UX to WCAG 2.1 AA (§508 / IL + US federal policy)

- **Task:** Make repository documentation and the documented terminal UX
  conform to State of Illinois and US federal accessibility policy.
- **Decisions & Rationale:** Three overlapping mandates govern NCSA/UIUC
  public-facing docs and all converge on **WCAG 2.1 Level AA** — IITAA 2.1
  (30 ILCS 587), ADA Title II (28 CFR Part 35, effective April 2026), and
  Rehabilitation Act § 508 (29 U.S.C. § 794d, via 36 CFR Part 1194) — so no
  code change was needed — the terminal UX already satisfies the key criteria
  (verified in `src/pam_module.c`: text prompt always carries URL + code, QR
  is off-by-default and strictly supplemental, Enter/Ctrl-C keyboard control,
  no time-limited interaction the user cannot cancel). Changes: README gained
  an `## Accessibility` section (documentation conformance + terminal UX +
  supplemental-QR note + issue-reporting path); README badge alt text made
  meaningful (WCAG 1.1.1); `docs/getting-started.md` §4 gained an
  "Accessible by default" NOTE (text-first prompt, no color-only cues,
  `style = ascii` fallback, Enter/Ctrl-C).
- **Gotchas & Lessons:** prompt-template placeholders in docs are
  `{url}`/`{url_complete}`/`{code}` (NOT `{verification_uri}`/`{user_code}`)
  — same-session finding, same fix direction: docs must track
  `render_prompt_message()` in `src/pam_module.c`.
- **Verification:** docs-only; all claims spot-checked against source
  (`pam_module.c` Steps 4/4b/5, EINTR → `PAM_ABORT`). No build gates affected.
- **Follow-ups / Open Items:** independent review flagged the un-described
  ASCII art in `docs/threat-model.md` — fixed by adding "**Figure N — …**"
  prose descriptions (text alternatives, WCAG 1.1.1) before both figures;
  durable rule recorded in `.agents/context.md` (§5.2 WCAG 2.1 AA spec entry,
  §8 documentation quality bar, §10.4 audit checklist item).

### 2026-11-15 — Docs audit: polling-timing contradiction fixed repo-wide (README + getting-started)

- **Task:** User-driven review of `README.md` (polling-timing contradiction, dangling `If`
  clause, typos, line-wrap style) followed by a repo-wide sweep for the same
  polling-timing misrepresentation in other docs.
- **Decisions & Rationale:** Verified against `src/pam_module.c` Steps 4/4c/5: the module
  displays the sign-in prompt (Steps 4/4b), blocks on the mandatory `PAM_PROMPT_ECHO_ON`
  "Press [Enter] to begin..." (Step 4c), and only then polls — first poll immediate, no
  leading sleep. Docs corrected to that behavior:
  - `README.md`: "Standard RFC 8628 Flow" bullet no longer claims polling starts *before*
    Enter; the Enter step + OpenSSH `PAM_TEXT_INFO` flush rationale moved into "How It
    Works" step 2; two mini-paragraph bullets tightened; hard-wrapped sections unwrapped
    to the file's unwrapped majority style; Step-4 `required`-vs-`sufficient` warning
    rewritten with a main clause; sample config gained a commented `client_secret`.
  - `docs/getting-started.md` §4 NOTE: "pressing Enter does not start polling (that has
    already begun)" was the same wrong-side claim — rewritten: polling begins *after*
    Enter (first poll immediate); the true statement that the provider `expires_in`
    clock runs from device-code issuance (before Enter) is kept. Also fixed the
    misquoted prompt text ("Press ENTER to continue" → "Press [Enter] to begin...").
  - `docs/testing.md` §3.2: added the Enter pause to the flow summary.
- **Gotchas & Lessons:** The earlier note in this file ("polls immediately by default,
  best-effort Enter flush only when `require_keypress = true`") is **SUPERSEDED** — since
  v0.2.0 the confirmation is mandatory (CHANGELOG [0.2.0]) and polling begins only after
  Enter. `CHANGELOG.md` [0.1.0] "first poll immediate after prompt shown" is historical
  and was intentionally left as-is (standing invariant: never rewrite past releases); the
  [0.2.0] entry already supersedes it. `docs/threat-model.md`, `examples/README.md`,
  `SECURITY.md`, `CONTRIBUTING.md`, `.agents/context.md` checked clean — no
  when-polling-starts claims.
- **Verification:** Markdown-only changes (no build impact). Grep-verified: no residual
  "even before you press Enter" / "that has already begun" / "Press ENTER to continue"
  claims; README wrapping uniform; QR-fallback note appears exactly once. No code
  touched, so the Linux gates/CI status of the tree is unchanged.
- **Follow-ups / Open Items:** None.


### 2026-11-15 — Lower-level review findings (I-1…Q-2/T-2/B-1): dispositions recorded, no code change
- **Task:** Address the Info/Nit findings from the follow-up review: I-1 (claims-only local JWT),
  I-2 (unscrubbed `doc` release in `discovery_probe_pkce`), I-3 (`expires_in` fallback), Q-2
  (`discovery_probe_pkce` in the public header), T-2 (L-1-class gaps invisible to lint + sanitizers),
  B-1 (in-tree `.o` files).
- **Decisions & Rationale:** I-1/I-2/I-3 confirmed as documented-by-design / allowlisted
  (`JSON_PII_ALLOWLIST='doc'`, `check-memory-scrubbing.sh:117`) / defensive-with-clamp — accepted
  as-is, no change. B-1: objects are git-ignored; keep `make clean` habitual before packaging/audit.
  T-2's regex mitigation was already landed in the P2 S3 extension (verified: negative/positive
  self-tests + full ubuntu:24.04 gate green); the remaining mitigation — a standing code-review
  checklist item — was added to `.agents/context.md` §10.1 item 1 (enumerate every
  `free()`/`json_object_put()` release site and manually confirm the paired scrub; note the gate's
  bare-identifier/`*`/`&`-only scope). Q-2 is the only item with a real decision: `discovery_probe_pkce`
  is a genuine cross-TU internal helper (defined `src/http.c:208`, called from production
  `src/pam_module.c:1003` and by the test suite via the public header), not merely a testability export;
  moving it out of `include/pam_oidc_device.h` is an "ask first" boundary — deferred to user decision.
- **Gotchas & Lessons:** A "testability export" finding may understate the coupling — always grep
  for production call sites before treating a non-static symbol as test-only.
- **Verification:** docs-only delta; no build/test impact.
- **Follow-ups / Open Items:** None — Q-2 resolved by user decision: keep the declaration in the
  public header (consistent with the single-public-header pattern for all shared internal helpers;
  finding rated "awareness only").

### 2026-11-15 — Review remediation: L-1/L-2 scrub + S3 gate extension, T-1 backoff unit tests, Q-1 no-local-teardown markers
- **Task:** Implement the comprehensive-review recommendations (P2 L-1/L-2, P3 D-1/T-1/Q-1).
- **Decisions & Rationale:**
  - Both `poll_for_access_token()` re-parse sites now run `secure_zero_json_tree(*tok_json)`
    before `json_object_put(*tok_json)` (the prior tree is provably a 4xx
    `authorization_pending`/`slow_down` error tree — a 2xx always exits the loop — but
    scrub-before-release now holds on every release path), with a comment at each site making
    the (non-sensitive) nature of the prior tree auditable (D-1).
  - `scripts/check-memory-scrubbing.sh` S3 handle regex extended to
    `json_object_put\([*&]?handle\)` so pointer/dereference forms are gated; documented in the
    script header + known-limitations (out of scope: array indexing / temporaries).
  - Poll-interval backoff math extracted into exported helpers `poll_interval_after_slow_down()`
    / `poll_interval_after_transient()` (both call sites in the poll loop — HTTP 429/5xx AND
    transient cURL errors use the doubling helper). Prototypes live **only in
    `tests/test_suite.c`** (test-only externs, deliberately NOT added to
    `include/pam_oidc_device.h` to leave the public header untouched — the "ask first"
    boundary). New CMocka cases: `is_retryable_token_http_status()` matrix + backoff
    +5/double/clamp-at-120 math.
  - Q-1: doc blocks of `request_device_authorization()` / `poll_for_access_token()` now carry an
    explicit "NO local teardown — do not introduce function-local allocations" marker.
- **Gotchas & Lessons:** the poll loop has TWO doubling sites (HTTP 429/5xx branch and the
  transient-cURL-error branch), not one — grep before assuming; multi-line editor anchors in
  this file must match 16-space loop indentation exactly.
- **Verification:** `make check-scrub` clean locally (plus a negative/positive
  self-test of the new S3 dereference handling); ubuntu:24.04 container
  (§3.3 recipe): gcc + clang builds zero-warning, CMocka suite green
  (57 cases incl. the 2 new ones, run under gcc, clang, and ASan/UBSan/LSan),
  clang-tidy gate clean — all `GATES_ALL_GREEN`.
- **Follow-ups / Open Items:** none.

### 2026-11-15 — Restructured AI-agent docs: thin root `AGENTS.md` + canonical `.agents/` layout
- **Task:** Reorganize the AI-coding-agent instruction files to match the emerging cross-tool
  `AGENTS.md` standard: a thin, canonical root `AGENTS.md` (commands + hard boundaries up top)
  with thin symlinks for every tool, and deeper content under `.agents/`.
- **Decisions & Rationale:**
  - Root `AGENTS.md` was a *symlink* to the 651-line `.agents/context.md`; it is now a **real,
    thin (~150-line) file** leading with copy-paste build/verify commands and three-tier
    boundaries (Always / Ask first / Never). Deep architecture, protocol gotchas, reference, and
    audit-pass prompts stay in `.agents/context.md` (its § numbering is preserved so the `§X`
    references scattered across the repo remain valid).
  - Every tool entry point is now a **symlink** to the thin root `AGENTS.md` (more reliable than
    `@import` shims — the content is literally present at each path): `CLAUDE.md`, `.clinerules`,
    `.cursorrules`, `.roorules`, `.windsurfrules`, and `.github/copilot-instructions.md` (the
    latter was previously a 34 KB full *duplicate* of the doc — now a symlink, removing a
    maintenance trap).
  - Added `.agents/plans/` (feature plans / cross-tool handoffs) and `.agents/skills/`
    (agentskills.io-standard reusable workflows), each with a README.
  - Repointed the stale `AGENTS.md §X` external references (in `Makefile`, `CONTRIBUTING.md`,
    `docs/developer/review.md`, `scripts/check-memory-scrubbing.sh`, `.github/workflows/lint.yml`)
    to `.agents/context.md §X`.
  - Added `.agents/memory.local.md` to `.gitignore` (personal LLM scratchpad companion to
    `memory.md`).
- **Gotchas & Lessons:**
  - `AGENTS.md`'s `.gitattributes` already marks it `linguist-vendored` + `export-ignore`, so the
    new real file inherits the correct packaging/exclusion behavior — no `.gitattributes` change
    needed.
  - The `context.md` header previously claimed *it* was `AGENTS.md` and the symlink target;
    reworded so it self-describes as the deep companion the shims point readers to.
- **Verification:** All edits verified by re-grep — no stray `AGENTS.md §X` references remain in
  code/scripts/CI; `readlink` confirms every tool shim resolves to the root `AGENTS.md` (and
  `ai-instructions/*` to the `.agents/` docs). Docs- and config-only change: no C code touched, so
  the build/test/lint/sanitizer gates are unaffected. Still need to push + confirm in CI
  (docs-only; expect no job changes).
- **Follow-ups / Open Items:**
  - `.agents/skills/` now populated with 8 skills: `security-audit`, `protocol-compliance-audit`,
    `build-packaging-audit`, `code-quality-audit` (ported from `context.md` §10.1–10.4),
    `release-bump`, `sanitizer-audit`, `add-c-module`, and `run-e2e`.
  - If the repo grows, add nested `AGENTS.md` files under `src/`/`tests/` that *add* constraints
    (never contradict root).

### 2026-11-14 — Landed review fixes M1 + L1–L3 + I1–I3 (v0.3.1 tree, uncommitted)
- **Task:** Implement all seven findings from the 2026-11-14 comprehensive review — M1 (iss/aud silently skipped), L1 (provider-interval hard-fail), L2 (no JWT-`sub` vs UserInfo-`sub` check), L3 (unscrubbed `prompt_buf`), I1–I3 (informational) — code + tests + docs, then run the complete §3 gate matrix including the six-distro `distro-build` legs.
- **Decisions & Rationale:** **M1** — `parse_config_file()` (config.c) now *rejects* `verify_jwt_claims=true` with empty `issuer`/`audience` at load time (error log + `secure_memzero(cfg)` + `-1`), stronger than the review's "load-time warning": silently skipping iss/aud leaves claims-only inspection bound solely to "userinfo accepts this token". **L1** — provider `interval > MAX_SUPPORTED_POLL_INTERVAL` (120 s) now *clamps* with a warning instead of hard-failing (RFC 8628 §3.5 only forbids polling *faster*). **L2** — new `jwt_extract_claim_string()` (jwt.c, declared in the public header): same strict 3-segment / RFC 4648 §5 / object-payload validation as `verify_token_metadata()`, claims-only; `pam_sm_authenticate` extracts the access token's `sub` into stack `jwt_sub[JWT_SUB_CLAIM_MAX=256]` (local #define in pam_module.c) and compares with the UserInfo `sub`: missing `sub` on either side is skipped with a log (providers differ), present-but-mismatched or malformed fails closed (`PAM_AUTH_ERR`, "token substitution suspected"). **L3** — `prompt_buf` and `jwt_sub` scrubbed via `secure_memzero` on all exit paths; `scripts/check-memory-scrubbing.sh` `S2_ANCHORS` extended with `prompt_buf jwt_sub`. **I1** — pkce.c comment documents the 48-byte verifier draw as modulo-bias-free by construction (multiple of 3 → exact 6-bit Base64URL groups, full 384-bit entropy, no rejection sampling). **I2** — default `max_poll_seconds` 300 → 120 (PAM-safe ceiling) in `load_config()` + sample config with rationale. **I3** — VERBOSE full-UserInfo payload logging documented as by-design (docs/jwt-validation.md).
- **Gotchas & Lessons:** (1) cppcheck cannot model the `json_object_object_foreachC` macro loop — a `counter < N` comparison seeded to 0 is flagged "always false" (it folds the incremented counter to 0); fix by *decrementing* an opaque budget (`names_left`, seeded from `json_object_object_length()` with a range check, cap 32) instead of incrementing a counter. (2) `json_object_object_length()` returns `int` on EL8/EL9 json-c (0.13/0.14) but `size_t` on newer — seed via `const long claims_raw = (long)json_object_object_length(uinfo_json);` + explicit range check: exempt from `-Wconversion` *and* keeps the value opaque to cppcheck. (3) The EL8/EL9 distro gates are the only gates that catch (2) — the ubuntu:24.04 suite does not; any change touching json-c API usage needs the six-distro run. (4) clang-tidy required renaming the new `jwt_extract_claim_string` param `jwt_str` → `token` (header + source in lockstep); the pre-existing `jwt_str` in `verify_token_metadata` was never flagged. (5) First distro run failed EL8/EL9 on `-Wconversion` from (2) — fix → re-run the ubuntu:24.04 gate suite *and* sandbox before relaunching the distro matrix.
- **Verification:** ALL LOCAL, in Linux containers (macOS host), all green: ubuntu:24.04 suite — `make lint` (clang-format/clang-tidy/cppcheck/flawfinder/check-scrub), `make CC=gcc && make test CC=gcc`, `make CC=clang && make test CC=clang`, `make test-sanitize CC=clang`, `make check-licenses` → ALL_GATES_PASSED (re-run green after the final cast fix; `.gates.log` removed on success); `make -s sandbox` → SANDBOX_PASSED; six-distro matrix via a `distro-build.yml`-mirroring harness (`EXTRA_CFLAGS=-Werror` build + CMocka + rpm/deb build + package install + on-disk verification of `/lib64/security/pam_oidc_device.so` + `/etc/pam_oidc_device.conf`): **EL8 PASS, EL9 PASS, EL10 PASS, SUSE16 PASS, DEB13 PASS, UBU2604 PASS**. Nothing left for CI to prove beyond re-confirmation on push.
- **Follow-ups / Open Items:** Commit the 14-file working tree (src/{config,jwt,pam_module,pkce}.c, include/pam_oidc_device.h, tests/test_suite.c, scripts/check-memory-scrubbing.sh, config/pam_oidc_device.conf, CHANGELOG.md, README.md, docs/getting-started.md, docs/jwt-validation.md, docs/testing.md, .agents/memory.md); CI re-validates on push.

### 2026-11-14 — Comprehensive full-repo code review pass (read-only, v0.3.1 @ 597f618)
- **Task:** Deliver the comprehensive code-review report covering all of `src/`, `include/`, and the `Makefile` with file:line findings. Read-only — no code changes requested or made.
- **Decisions & Rationale (findings of record):** 1 **Medium** — `iss`/`aud` checks silently skipped when `issuer`/`audience` are unset (jwt.c:298, 312): with claims-only JWT inspection the default config binds identity solely to "IdP userinfo accepts this Bearer token", a real risk on multi-audience IdPs (token minted for another client); recommend a load-time warning when `verify_jwt_claims=true` and either is empty. 3 **Low** — provider `interval > MAX_SUPPORTED_POLL_INTERVAL` (120 s) hard-fails instead of clamping (RFC 8628 §3.5 only forbids polling *faster*; pam_module.c:503-509); no JWT-`sub` vs UserInfo-claim consistency check (pam_module.c:1090-1097); stack `prompt_buf` (holds user_code + URIs) not scrubbed at exit while every comparable buffer is (pam_module.c:979, cleanup 1122-1174). 3 **Info** — PKCE verifier `%66` mapping has modulo bias (immaterial at 64 chars, ≥387 bits); default `max_poll_seconds=300` exceeds AGENTS §5.3.4's own 60–120 s guidance; VERBOSE logs the full UserInfo payload by design (pam_module.c:1087-1088).
- **Gotchas & Lessons:** Verified NOT findings: `aud_cfg_copy[256]` cannot truncate (`cfg->audience` is `char[256]`, header line 190 — the jwt.c:318 failure branch is unreachable defensive code); CI *does* mechanically enforce `-Werror` (`EXTRA_CFLAGS=-Werror` in compile-matrix + sanitizer jobs, CHANGELOG "Mechanically enforced zero-warning bar"); redirects are disabled (`CURLOPT_FOLLOWLOCATION 0L`, http.c:401). `case_sensitive` defaults to 1 (exact match) and `allow_root` to 0 (deny) — both correct; do not "fix". The prompt is a *stack* buffer, so the scrub gate's free()-based lexical check cannot cover it.
- **Verification:** LOCAL (macOS): `make check-scrub`, `make check-licenses`, and `clang-format --dry-run --Werror src/*.c include/*.h tests/*.c` (exact CI scope) all green; working tree clean at 597f618 (v0.3.1). No code changed → Linux gates/CI unaffected.
- **Follow-ups / Open Items:** if any of M1/L1–L3 are adopted, they require the full §3.1 Linux gate loop (make lint, gcc+clang matrix, test-sanitize, sandbox, distro builds).

### 2026-11-12 — EL8/EL9 `make EXTRA_CFLAGS=-Werror` build fixes: `JSON_ARRAY_IDX` → `size_t`, qrcodegen per-TU flags, cppcheck `--enable` scope
- **Task:** Three CI jobs red: `Distro / EL8`, `Distro / EL9` (both failed in `make EXTRA_CFLAGS=-Werror` AND `make rpm`), and `Lint / cppcheck`. Root-caused each; applied minimal correct fixes. (Distinct from the earlier same-day 739d094 commit, which fixed `.clang-tidy`/`src/qr.c`/spec + the cppcheck `staticFunction` suppress.)
- **Decisions & Rationale:**
  - **`JSON_ARRAY_IDX` sign-conversion (EL8/EL9 `make -Werror`):** failed first at `src/http.c:184`. The header's version-conditional shim (`#if ... JSON_C_MINOR_VERSION >= 17 ... (i) #else ((int)(i)) #endif`) was wrong: it narrowed the index to `int` on pre-0.17, but json-c's `json_object_array_get_idx()` takes a `size_t` index on **every** supported release. Probed the real installed headers via Docker: EL8 json-c **0.13.1** → `size_t idx`, EL9 0.14 → `size_t`, Ubuntu 24.04/26.04 0.17/0.18 → `size_t`, EL10 0.18 → `size_t`. (The old `JSON_C_MAJOR_VERSION > 0 || MINOR >= 17` gate is also effectively dead on `0.x`.) Replaced the shim with a single `#define JSON_ARRAY_IDX(i) ((size_t)(i))` in `include/pam_oidc_device.h` — a no-op at all 4 call sites (each already `for (size_t i = ...)`) and correct on all platforms.
  - **qrcodegen `-Wconversion` under `-Werror` on EL8 GCC 8 (the *next* failure after the header fix):** `third_party/qrcodegen/qrcodegen.c:784` (`int ret` → `uint8_t` write in `setModuleBounded`) trips `-Wconversion`. Vendored code is SHA256-pinned by `scripts/check_qrcodegen_upstream.sh` (drift audit), so it must stay pristine. Fixed in `Makefile`: the `third_party/qrcodegen/%.o` rule now uses a dedicated `QR_CFLAGS = -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Wextra -fPIE -O2 -g` (hardening + basic warnings, but NOT `-Wconversion`/`-Wpedantic`/`-Wshadow`/`-Wformat=2`/`-Werror`/`$(EXTRA_CFLAGS)`). Project `src/*.c`/`include/*.h` unchanged and still held to the full strict bar.
  - **cppcheck `--enable=all` → 4 defect severities:** newer cppcheck (2.13) emits **information-level** report lines (`checkersReport`, `normalCheckLevelMaxBranches`) that `--error-exitcode=1` treats as hard failures (exit 1 despite "0 errors"). Changed all 5 `--enable=all` sites (`.github/workflows/lint.yml`; `scripts/lint.sh` note + invocation; `.agents/context.md` §3.1) to `--enable=warning --enable=style --enable=performance --enable=portability`. `error` severity is always checked regardless; only `information`/`debug` drop out.
- **Gotchas & Lessons:**
  - `-Werror` distro builds surface **sequential** failures — fix one, rebuild, find the next (EL8: `JSON_ARRAY_IDX` → then qrcodegen.c:784). Don't stop at the first.
  - "cppcheck reports 0 errors but exits 1" = information/debug report lines tripping `--error-exitcode=1`; scope `--enable`, don't disable the check.
  - When a json-c API's param type is version-sensitive, **probe the installed header** (`grep` the `json_object.h` after `dnf/rpm` install) rather than trusting a remembered version boundary — the old "int before 0.17" assumption was simply wrong.
  - Vendored code is drift-pinned: work *around* it (per-TU flags), never edit the file.
- **Verification (all in CI-mirror Docker containers; native macOS build is an environment limitation, §3.3):**
  - `make check-scrub` → OK (also ran natively on macOS).
  - **EL8** (`rockylinux:8`, GCC 8, json-c 0.13.1): `make EXTRA_CFLAGS=-Werror` BUILD_EXIT=0; `make test EXTRA_CFLAGS=-Werror` 52/52 PASSED TEST_EXIT=0; `make rpm` → `pam_oidc_device-0.3.0-1.el8.aarch64.rpm` RPM_EXIT=0; docker-exit=0.
  - **EL9** (`rockylinux:9`, GCC 11, json-c 0.14): same three steps exit 0, 52/52 PASSED, `.el9` RPM built.
  - **Full `make lint`** in `ubuntu:24.04` (clang 18.1.3, cppcheck 2.13): clang-format `--dry-run --Werror` clean; clang-tidy `Suppressed 53327 (53326 non-user, 1 NOLINT)` = 0 user-code diagnostics; cppcheck (new flags) 7/7 clean exit 0; flawfinder level-3+ = 0; scrub OK; `LINT_GATE_EXIT=0`.
  - Not yet run locally: `compile-matrix` clang leg + `test-sanitize CC=clang` on ubuntu (header/Makefile changes are C-standard, clang-tidy-verified, and gcc-proven on EL8/EL9). CI confirms.
- **Follow-ups / Open Items:** Commit (`include/pam_oidc_device.h`, `Makefile`, `.github/workflows/lint.yml`, `scripts/lint.sh`, `.agents/context.md` + this memory entry) and push to `wglick/more_improvements`; confirm `Distro / EL8`, `Distro / EL9`, and `Lint / cppcheck` turn green, and that `compile-matrix` (clang) + `sanitize-test` stay green.

### 2026-11-12 — Unblocked CI after EL consolidation: `_FORTIFY_SOURCE` 3→2, cppcheck `staticFunction`, clang-tidy pins
- **Task:** After the `distro-build` consolidation commit (64f7c08), several CI jobs went red: `Static Analysis (clang-tidy)`, `Static Analysis (cppcheck)`, and `EL8/EL9: Rocky Linux (RPM)`. Needed to separate failures caused by that commit from latent toolchain drift, and restore green.
- **Decisions & Rationale:** Root-caused and applied the minimal correct fix for each. (1) **EL8/9/10 build — genuinely caused by the consolidation:** the new distro-build step builds with `make EXTRA_CFLAGS=-Werror`, but the old `rpm-build` job only ran `make rpm` (bare, no `-Werror`). glibc on EL8/EL9 (2.28/2.34) does not support `_FORTIFY_SOURCE=3` and emits `#warning _FORTIFY_SOURCE > 2 is treated like 2`, which `-Werror` makes fatal. Fixed at the source: `Makefile` `-D_FORTIFY_SOURCE=3` → `=2` (maximum universally-supported level and the flag §10.3 already documents; warning-free on every distro), plus the matching comment in `packaging/pam_oidc_device.spec`. (2) **cppcheck `staticFunction` — toolchain-version drift:** newer cppcheck on `ubuntu-latest` now reports 5 functions (`parse_config_file`, `discovery_json_advertises_s256`, `render_prompt_message`, `qr_encode_uri`, `qr_render_matrix`) as "should be static". All are declared in `include/pam_oidc_device.h` and called by `tests/test_suite.c`, so they CANNOT be `static` (would break the header decl + test link). Added `--suppress=staticFunction` to all 3 cppcheck mirrors (`.github/workflows/lint.yml`, `scripts/lint.sh`, `.agents/context.md` §3.1 step 4) — same heuristic family as the already-suppressed `unusedFunction`. (3) **clang-tidy — all 4 errors on code untouched by recent commits, so also a runner clang-tidy version bump:** `readability-math-missing-parentheses` on `QR_MAX_SIZE` (fixed the code — parenthesized `((QR_MAX_VERSION * 4) + 17)` in both `QR_MAX_SIZE`/`QR_LINE_BUF_MAX`, semantics unchanged: 97/874); `readability-function-size` on the large `http_request` orchestrator and `clang-analyzer-security.ArrayBound` ×2 (false positives on the canonical `isspace((unsigned char)x)` in `trim_whitespace` and on `calloc(n+1)` NUL-termination in `base64url_decode` — both provably in bounds) are disabled in `.clang-tidy` with an explanatory comment, consistent with the existing `-readability-*` / `-clang-analyzer-security.insecureAPI.*` disable list.
- **Gotchas & Lessons:** The clang-tidy + cppcheck reds were NOT caused by the recent C/CI changes — the flagged lines (config.c:193, http.c:285, jwt.c:127, qr.c:166) predate them. Treat "CI suddenly red on unchanged code" as runner toolchain drift, not a regression in your diff. `clang-analyzer-security.ArrayBound` is a genuine false-positive source on glibc `ctype` (128-entry `__ctype_b` model) and on `calloc`; `readability-function-size` is a subjective style metric. Disabling a specific FP-prone/subjective check (or adding a `--suppress=` for a heuristic that cannot see header-declared/test-used functions) is the honest fix — do NOT rewrite correct, safe code to appease a buggy analyzer.
- **Verification status:** LOCAL + LINUX-CONTAINER (ubuntu:24.04 via Docker) — (a) all 4 touched YAML files re-parse (PyYAML); (b) `clang-format --dry-run --Werror src/*.c include/*.h tests/*.c` clean; (c) `make check-scrub` and `make check-licenses` green; (d) qr.c macro values verified unchanged (97/874); (e) **full CI-mirror gate run in `ubuntu:24.04` Docker: `clang-tidy src/*.c -- -Iinclude -D_GNU_SOURCE` (clang-tidy 18.1.3) → 0 user-code errors; `cppcheck` (2.13.0) → exit 0 (`Unmatched suppression: staticFunction` info-level only — the 5 CI findings did not reproduce because 2.13.0 is older than the CI runner's cppcheck); `make EXTRA_CFLAGS=-Werror` + `make test` under gcc AND clang → 52/52 tests pass both; `make test-sanitize CC=clang` (ASan+UBSan+LSan) → clean. So the 4 clang-tidy errors are DEFINITIVELY fixed.** STILL REQUIRED (CI only): `make EXTRA_CFLAGS=-Werror` on **EL8/EL9/EL10** (the Ubuntu 24.04 gate uses glibc 2.39 which silently honors `_FORTIFY_SOURCE=3`, so it does not exercise the EL8/9 glibc-2.28/2.34 path that triggered the regression — `=2` sidesteps it but only CI can confirm); the cppcheck `staticFunction` suppression against the CI runner's newer cppcheck; `distro-build` EL8/EL9/EL10 legs; `e2e-sandbox`; `make rpm` / `make deb`; `license-audit`.
- **Follow-ups / Open Items:** Confirm the `clang-tidy` + `cppcheck` jobs and the six `distro-build` legs all turn green on the next push/PR. If a future clang-tidy/cppcheck bump surfaces NEW checks on unchanged code, apply the same pattern (code fix for style; targeted disable/suppress for false positives) rather than widening the gates.

### 2026-11-12 — Consolidated all native-distro package builds into `distro-build.yml`
- **Task:** EL8/EL9/EL10 RPM builds lived in the `rpm-build` job of `.github/workflows/build.yml` while the SUSE/Debian/Ubuntu builds lived in `.github/workflows/distro-build.yml`. Operator wanted every distro package build co-located in one workflow (the distro-build one).
- **Decisions & Rationale:** Folded EL8/EL9/EL10 (Rocky Linux, `make rpm`) into the single `distro-build` matrix in `distro-build.yml`, alongside the existing SUSE (RPM) + Debian 13 / Ubuntu 26.04 (DEB) entries. Each entry carries `label`/`image`/`pkg`/`install`/`verify`; the EL `verify` mirrors the SUSE verify shape (`set -euo pipefail`, `find ... | head -1`, `[ -n ]` guard) but installs via `dnf install -y` (not `zypper --no-gpg-checks`). `dnf config-manager` needs `dnf-utils` (EL8) / `dnf-plugins-core` (EL9+) plus the extra-products repo enabled first: `powertools` on EL8, `crb` on EL9/EL10. Deleted the `rpm-build` job from `build.yml`, which now holds only the non-distro gates (compile-matrix, sanitize-test, qr-scan-audit, e2e-sandbox). Updated every doc that asserted the EL gate lives in `build.yml`: `.agents/context.md` (§3.1 step 10, §3.2, §3.3), this file's Standing Invariants, `docs/packaging.md`, and `CONTRIBUTING.md`. No C or packaging-content change — pure CI reorganization.
- **Gotchas & Lessons:** (1) Never run a `perl -i -pe` substitution through a shell whose script text contains backticks — bash treats them as command substitution and will actually execute the `make rpm`/`make deb`/`make clean` targets referenced in the docs (that ran in-repo `make clean`/`make rpm`/`make deb`, all gitignored/failed-harmless on macOS, but it is not safe against `/etc`). Use the editor tool, or a quoted `<<'PY'`/`<<'EOF'` heredoc, for anything containing backticks. (2) The `memory.md` bullets use a 2-space continuation indent, not 3 — the editor match failed twice on the wrong indent.
- **Verification status:** LOCAL (macOS) — both workflow files re-parsed cleanly with PyYAML (`build.yml` jobs = compile-matrix/sanitize-test/qr-scan-audit/e2e-sandbox; `distro-build.yml` jobs = distro-build); all doc cross-references updated. NOT RUN / STILL REQUIRED: the actual EL `make rpm` + install + on-disk checks on EL8/9/10 and the SUSE/Debian/Ubuntu legs via the CI `distro-build` jobs (no rpmbuild/dpkg toolchain locally). No source-code or packaging-content change, so this edit does not by itself require re-running the lint/compile/test/sanitize gates, but CI re-validates everything on push/PR.
- **Follow-ups / Open Items:** Confirm the six `distro-build` matrix legs (EL8/EL9/EL10, SUSE Leap 16.0, Debian 13, Ubuntu 26.04) turn green on the next push/PR to `main`.

### 2026-11-12 — Expanded `[access]` list fields 256→2048 (fixes "Failed to parse key 'deny_users'")
- **Task:** Operator hit `pam_oidc_device(sshd:auth): Failed to parse key 'deny_users' at line 28` followed by `error: PAM: Error in service module`. Their `deny_users` value was 574 chars but the fields are `char deny_users[256]`.
- **Decisions & Rationale:** Root cause: `copy_checked()` in `parse_config_kv` caps a value at `sizeof(cfg->deny_users)` = 255, so any list >255 chars fails load → `load_config()` returns `PAM_AUTH_ERR`. Expanded all four `[access]` list fields (`allow_users`/`deny_users`/`allow_groups`/`deny_groups`) to a new `ACCESS_LIST_LEN 2048` macro (`include/pam_oidc_device.h`). CRITICAL lockstep change: `identity.c list_contains()` scratch buffer went `char buf[256]` → `char buf[ACCESS_LIST_LEN]` — otherwise a longer list would parse but fail to match at runtime (fail-open on a *deny* list is worse than the parse error). Also `config.c parse_config_file()` line buffer `MAX_INIT_MSG_LEN+128` (1152) → `ACCESS_LIST_LEN+128` (2176) so a valid ~2 KB list line is not misreported as "Overlong line". Added CMocka regression test `test_parse_config_file_long_access_list` (589-char `deny_users` round-trips into the field) and registered it in the config suite.
- **Gotchas & Lessons:** The three bounds (struct field, `list_contains` scratch buffer, `fgets` line buffer) are the SAME logical cap and MUST be raised together — the struct field is the one the error message points at, but the scratch buffer is where a silent fail-open lurks. A ~574-char operator deny list ≈ most of `/etc/passwd` service accounts; 255 was too small for production. The 600-char `test_parse_config_file_overlong_line` still passes for a DIFFERENT reason (no `[section]`/`=` → key-before-section reject), not the buffer cap.
- **Verification status:** LOCAL (macOS) only — `clang-format --dry-run --Werror` clean at the exact CI scope; `make check-scrub` green; an isolated harness (verbatim `list_contains` + the new test's value-generation) compiled AND ran CLEAN under the full strict flags under BOTH clang and gcc, all behavior asserts pass (589-char parse + member match, non-member reject, over-long reject). NOT RUN: `make`/`make test`/clang-tidy/cppcheck/flawfinder/`test-sanitize` (no PAM headers / no docker on this host). STILL REQUIRED: Linux gates / CI (compile-matrix gcc+clang, sanitize, e2e-sandbox, rpm/deb, license-audit).
- **Follow-ups / Open Items:** Run the Linux container gate (AGENTS.md §3.3) or push for CI before merge. CHANGELOG note added under `[Unreleased]` / `### Fixed`.

### 2026-11-12 — Regression fix: remove `-pie` from `LDFLAGS` (shared-library link broke on modern binutils)
- **Task:** The `-pie` addition from the previous entry broke every link:
  CI `Debian 13 (DEB)` (and any job linking the module) failed with
  `/usr/lib/.../Scrt1.o: in function '_start': undefined reference to 'main'`.
- **Root cause:** `-pie` is an *executable* link flag. Even with `-shared`,
  modern gcc/binutils (Ubuntu gcc 14) pull in the executable CRT start file
  `Scrt1.o`, whose `_start` references `main` — absent in a shared library.
  A `-fPIC`/`-fPIE` object set plus `-shared` already yields a fully
  position-independent DSO; `-pie` at the `.so` link is redundant and
  actively harmful. (Audit `-fPIE/-pie` flags only make sense for the
  *executable* targets — e.g. `tests/e2e/pam_driver`, built with its own
  flags, untouched.)
- **Fix:** `LDFLAGS` back to `-Wl,-z,relro,-Wl,-z,now`; `-fPIE` kept in
  `CFLAGS` (compile-time, harmless, proven by the object-compilation
  steps that passed in CI). Makefile comment documents why no `-pie`.
- **Standing invariant:** never add link-time `-pie` to the module's
  `LDFLAGS`; the only link-time hardening flags are the `-z relro`/`-z now`
  pair.
- **Verification:** ubuntu:24.04 Docker container mirroring CI — all pass:
  gcc + clang builds with `EXTRA_CFLAGS=-Werror`, CMocka suite under both
  compilers, `clang-tidy` gate, `make test-sanitize CC=clang`, and `make deb`
  (the previously failing link/packaging step). The first container run
  (before this fix landed in the mounted Makefile) reproduced the CI error
  verbatim, confirming the root cause. EL rpm jobs still confirmed via CI.

### 2026-11-12 — Post-review fixes: 0.3.0 version sync, `-fPIE/-pie`, `token_type` + silent-2xx observability, DEB `Homepage`, device-lifetime docs
- **Task:** Implement the recommendations from the comprehensive §10 audit:
  (1) fix the post-0.3.0-bump version drift at three sync points;
  (2) add `-fPIE`/`-pie` to the Makefile; (3) optional polish — silent-2xx
  token-branch log, `token_type` handling, DEB `Homepage:` field,
  getting-started note on device-code lifetime.
- **Changes:** `packaging/pam_oidc_device.spec` fallback `mod_version`
  0.2.0 → 0.3.0 (the `make rpm` path always passes `--define mod_version`;
  this only affects bare `rpmbuild` invocations);
  `packaging/gen-changelog.py` `default_ver` → 0.3.0; `.agents/context.md`
  §1 → v0.3.0. Makefile: `-fPIE` appended to `CFLAGS`, `-pie` to `LDFLAGS`
  (compile-time intent; the `-pie` link flag turned out to be wrong for a
  shared-library link — see the regression-fix entry above). `src/pam_module.c`
  `poll_for_access_token`: (a) RFC 6749 s5.1 — a present-but-foreign
  `token_type` (anything other than `"Bearer"`) now fails closed with
  `PAM_AUTH_ERR`; a missing field is DEBUG-logged and tolerated (some
  providers omit it; the e2e mock already emits `"token_type": "Bearer"`,
  so no e2e expectation changed); (b) new LOG_DEBUG line when a 2xx token
  response carries no usable `access_token` (non-object body, non-string
  `access_token`, or empty string), replacing the previously silent loop
  `break`. `packaging/build-deb.sh`: `Homepage:` field added to the DEB
  control stanza. `docs/getting-started.md` §4: NOTE that the provider's
  `expires_in` clock starts at the code request — before the ENTER prompt —
  and that `max_poll_seconds` caps the polling window.
- **Verification status:** local (macOS) only: no sensitive-buffer or
  `Requires:` surface touched, so the memory-scrub and license gates are
  unaffected. **NOT run — requires the Linux gates:** clang-format /
  clang-tidy / cppcheck (the `src/pam_module.c` edit), gcc+clang builds +
  tests, `make test-sanitize CC=clang`, e2e sandbox, rpm/deb — the CI
  compile-matrix / sanitize / e2e-sandbox / distro-build jobs are the
  confirmation.

### 2026-11-12 — Documentation restructure: end-user journey organization
- **Task:** Rebase root-level `*.md`, `docs/`, and `examples/` so the initial
  focus is an end user implementing from scratch (why → getting started →
  early testing → advanced configuration → security → contributing), while
  keeping deeper technical content available but not up front; keep using
  standard GitHub-expected file placement.
- **Decisions & Rationale:**
  - `README.md` rewritten as a hub: pre-release warning now links to
    `docs/developer/review.md`; new "How It Works" plain-English 4-step
    section added after the intro; quickstart trimmed and points to the new
    `docs/getting-started.md` and `docs/packaging.md`; "Detailed
    Documentation & Deep Dives" table replaced with an "I want to…" journey
    table; the ~60-line "Building & Binary Packaging (RPM & DEB)" section
    removed (moved verbatim to `docs/packaging.md`).
  - New `docs/getting-started.md` absorbs the deleted `docs/pam-ssh-setup.md`
    (sshd directives, stack order, required-vs-sufficient warning, uid>=1000
    guard, authselect options, loglevel table) plus prerequisites, per-distro
    source install, and the full sample config (config section → reference
    table). `docs/pam-ssh-setup.md` deleted.
  - New `docs/packaging.md` = README packaging section (unchanged content;
    user confirmed packaging artifacts/scope stay untouched — RPM spec, DEB
    script, sdist list NOT modified).
  - `REVIEW.md` → `docs/developer/review.md`; its §4 stale CMake/ctest
    instructions corrected to `make` / `make test` (project is Make-only, no
    CMakeLists.txt), `test_suite.c` → `tests/test_suite.c`.
  - `docs/testing.md` §6 roadmap extracted to `docs/developer/roadmap.md`;
    all `docs/pam-ssh-setup.md` references updated to `docs/getting-started.md`
    with new section numbers (§1–2→§2–3, §1→§4, §2→§5); See-also updated.
  - `docs/threat-model.md`: two `pam-ssh-setup.md` links → `getting-started.md`.
  - `.agents/context.md`: repo-layout + "Root docs" + §9 project-documents
    lists updated; §10.3 audit prompt no longer references CMake/CMakeLists;
    §10.4 doc-accuracy prompt references `docs/` instead of `REVIEW.md`.
  - `CHANGELOG.md` [Unreleased] Changed entry added for the restructure.
- **Gotchas & Lessons:**
  - Shell heredocs in this environment can silently fail to execute (observed
    a python heredoc "run" that never ran and a `cat -A` macOS failure);
    prefer the editor tool for file surgery, and re-grep to confirm each edit
    landed before moving on.
  - `THIRD_PARTY_NOTICES.md` must stay at repo root (CI `check-licenses.sh`
    check L1 enforces it); `README.md` "Third-Party Components & Licenses"
    section heading kept verbatim so its anchor link from the notices file
    stays valid.
- **Verification:** All edits verified by re-grep — no remaining references to
  `REVIEW.md`, `docs/pam-ssh-setup.md`, `CMakeLists`, or the removed README
  anchor `#building--binary-packaging-rpm--deb` anywhere in the repo; all
  markdown links in `README.md`, `docs/`, `examples/`, `SECURITY.md` resolve
  to existing files; `git status` shows only the intended
  add/delete/modify set. No C code touched, so no build/test/lint gates are
  affected; CI gates unaffected by docs-only changes.
- **Follow-ups / Open Items:**
  - `CODE_OF_CONDUCT.md` intentionally not created (needs an organizational
    policy decision, out of scope here).
  - Packages currently ship only root docs (spec `%doc README.md
    CHANGELOG.md SECURITY.md`, same for DEB docdir); user opted to leave
    packaging untouched — revisit if we want `docs/`/`examples/` shipped.
  - Push + verify in CI (docs-only; expect no job changes).

### 2026-11-12 — Fixed `e2e-sandbox` CI job: run_e2e.sh non-root privilege bugs
- **Task:** The `e2e-sandbox` job in `build.yml` (new in ba9568d, never previously green)
  aborted with `/etc/pam_oidc_device.conf exists but does not point at the sandbox mock;
  refusing to overwrite` even though the job had pre-staged the e2e fixture.
- **Root cause (two bugs, both only outside the Docker sandbox):** the CI job runs the
  harness as the unprivileged `runner` user; `make sandbox` runs it as root, so neither
  bug ever showed there.
  1. The config-reuse check ran `grep` on `/etc/pam_oidc_device.conf` **without** `$SUDO`,
     but the file is `root:root 0600` — permission-denied, masked by `2>/dev/null`,
     misreported as "does not point at the sandbox mock".
  2. `WORKDIR` was created `root:root 0700` (`$SUDO install -d`), yet the scenario file,
     TLS key/cert, driver binary, mock log, and per-case `.out` files are all written
     later **without** root — every one of them would have been the next failure.
- **Fix (commit 5368a6b):** `tests/e2e/run_e2e.sh` — (a) `$SUDO grep` for the mock-URL
  check; (b) workdir is now created owned by the invoking user (`install -d -m 0700`
  without sudo), with `$SUDO chown -R "$(id -u):$(id -g)"` takeover of any pre-existing
  root-owned workdir (idempotent across root/non-root reruns). Root-mode (Docker)
  behavior is byte-for-byte unchanged (no-ops).
- **Gotchas & Lessons:**
  - Any script that mixes `$SUDO` system writes with plain-user I/O must keep the
    user-I/O area (workdir) user-owned; audit every `>` redirection and `openssl`/`cc`
    output path for ownership, not just the obviously-root operations.
  - `2>/dev/null` on a check grep converts "cannot read" into "content mismatch" —
    distinguish the two when the file has restrictive permissions.
- **Verification:** `bash -n` clean; `grep -q "127.0.0.1:8443"` confirmed to match the
  fixture; root-mode paths re-audited (no-op `chown 0:0`, `SUDO=""`). **Still requires
  CI:** the full 7-scenario run can only happen on the Linux `e2e-sandbox` job.

### 2026-11-11 — Fixed `make deb` CI failure: dpkg-shlibdeps output format (Debian 13 + Ubuntu 26.04 jobs)
- **Task:** Both DEB jobs in `distro-build.yml` failed at `make deb` with
  "dpkg-shlibdeps produced no dependencies" even though the module .so built fine.
- **Root cause:** On dpkg >= 1.17 (trixie/resolute ship 1.22) `dpkg-shlibdeps` prints
  **nothing** to stdout without `-O` (it writes a `debian/substvars` file in the cwd —
  confirmed in the 1.22.22 source: `scripts/dpkg-shlibdeps.pl`,
  `my $varlistfile = 'debian/substvars'`). With `-O` the stdout lines are substvars-formatted
  (`shlibs:Depends: ...`), and `libc6` lands in `shlibs:Pre-Depends` (Essential:yes). The
  original `grep -v '^dpkg-shlibdeps'` filter matched a non-existent bare-list format;
  `2>/dev/null` also hid all diagnostics.
- **Fix:** `build-deb.sh` now uses `dpkg-shlibdeps -O`, `sed -nE` prefix strip, merges
  Pre-Depends+Depends, and keeps stderr for failure diagnostics.
- **Gotchas & Lessons:**
  - Verify dpkg tooling behavior against the actual distro's source (downloaded
    `dpkg_1.22.22.tar.xz` from deb.debian.org; git.dpkg.org and salsa are bot-walled).
  - macOS BSD sed lacks `\?` in BRE — use `sed -E` in repo scripts for portability.
  - The SUSE RPM job was unaffected (rpmbuild has its own shlibdeps handling).
- **Verification:** Local: `bash -n` clean; sed pipeline validated against simulated
  dpkg 1.22 output (merged Pre-Depends+Depends, single-field, and no-match cases);
  `make check-scrub` + `make check-licenses` pass. Still requires CI: the real
  `make deb` on Debian 13 / Ubuntu 26.04 in `distro-build.yml`.
- **Follow-up (second CI round):** the `-O` fix was not enough — CI then failed with
  `dpkg-shlibdeps: error: cannot read debian/control: No such file or directory`. Second
  source check (`Dpkg::Control::Info` in the 1.22.22 tarball,
  `scripts/Dpkg/Control/Info.pm` + `dpkg-shlibdeps.pl` line 168):
  `Dpkg::Control::Info->new()` is called **unconditionally** and with no args it loads
  `debian/control` from the cwd, and lines 212–216 require a parseable
  `Build-Depends`/`Build-Depends-Arch` in the source stanza. Fix: `build-deb.sh` now
  creates a scratch source tree (`mktemp -d` + minimal `debian/control` with
  `Source:` + `Build-Depends: dpkg-dev`, EXIT-trap cleanup) and runs
  `dpkg-shlibdeps -O <abs .so path>` from that cwd. Validated against a fake
  1.22-behavior `dpkg-shlibdeps` on macOS (old cwd → reproduces the exact CI error;
  new scratch tree → clean merged `SHLIB`).
- **Follow-up (third CI round, same day):** scratch tree alone was still not enough —
  CI then failed `dpkg-shlibdeps produced no dependencies` with **exit 0, empty stdout
  AND empty stderr** (contradicts a 1.22.22 source walk that says deps must be
  generated). New root-cause clue found in 1.22.22/1.23.7 source:
  `Dpkg::Path::get_pkg_root_dir()` walks the **analyzed binary's ancestor dirs** for a
  `DEBIAN/` subdir, and `dpkg-shlibdeps.pl my_find_library()` searches those package
  trees first. The .so lived under `build/deb/...`, whose sibling `build/deb/DEBIAN/`
  (our hand-rolled control) made the **staging dir** the "package root" — an
  unsupported non-source-tree invocation (also explains why CI showed none of the
  usual stderr warnings). Note: dpkg 1.23.7 (Ubuntu 26.04 "resolute") is
  behaviorally identical to 1.22.22 for this code path (diffed `dpkg-shlibdeps.pl`,
  `Dpkg/Path.pm`, `SymbolFile.pm` — only style changes); trixie symbols files DO
  populate the `deps` list from the section header (`libcurl.so.4 libcurl4t64
  #MINVER#`), so the symbols-branch empty-deps theory was disproven with a real
  trixie `libcurl4t64` .deb.
  - **Fix attempt 2:** stage the .so at its final install path *inside* FAKESRC
    (`$FAKESRC/lib/<multiarch>/security/<name>.so`, copied via `install`), run
    `dpkg-shlibdeps -O` against that copy — canonical `dh_shlibdeps`-style usage
    (binary under the package build root; `guess_pkg_root_dir` then resolves
    cleanly and the bogus package-tree search disappears).
  - A `deb_debug_dump()` (**TEMP-DEBUG**, must be removed) was added to both
    failure branches: dpkg version, raw stdout/stderr of `dpkg-shlibdeps -O`,
    `-v -v` re-run, `objdump -p` NEEDED lines, FAKESRC tree. Keep until a green
    round, then delete the function + its two call sites.
- **Resolution (fourth CI round, same day):** the TEMP-DEBUG dump proved the
  FAKESRC staging fix works — dpkg 1.22.22 resolved every NEEDED library and
  printed `shlibs:Depends=libc6 (>= 2.38), libcurl4t64 (>= 7.16.2),
  libjson-c5 (>= 0.15), libpam0g (>= 0.99.7.1), libssl3t64 (>= 3.0.0)`.
  The real last bug: dpkg-shlibdeps `-O` emits the **substvars file format
  `name=value`** (equals sign), not the man-page-style `shlibs:Depends: `
  colon form the sed filter expected — so the filter matched nothing on a
  perfectly good run. Fixed with `sed -nE
  's/^shlibs:(Pre-)?Depends[:=][[:space:]]*//p'` (accepts both separators)
  and the TEMP-DEBUG block was removed (commit 06813b5). The full causal
  chain, for posterity: (1) no `-O` flag → nothing on stdout (and the
  original filter expected a bare list) — fixed with `dpkg-shlibdeps -O` +
  sed prefix strip; (2) unconditional `debian/control` load from the cwd —
  fixed by the FAKESRC scratch source tree; (3) `get_pkg_root_dir`
  ancestor walk + staging-dir `DEBIAN/` — fixed by staging the .so inside
  FAKESRC; (4) `=` vs `:` substvars separator — fixed by the `[:=]` filter.
  Note: on trixie dpkg 1.22.22, `libc6` lands in `shlibs:Depends`, not
  `shlibs:Pre-Depends` (the merge still handles both).
- **Verification:** `bash -n` clean; capture pipeline validated locally
  against a fake `dpkg-shlibdeps` reproducing the exact observed 1.22.22
  output; `make check-scrub` + `make check-licenses` pass. The remaining
  proof is the next `distro-build` CI round on Debian 13 + Ubuntu 26.04
  (Ubuntu's dpkg 1.23.7 emits the same substvars format — diffed
  `dpkg-shlibdeps.pl`; the dual-separator filter hedges either way). Local
  Linux hosts are unavailable on this Mac — CI is the only live test bed.
- **Follow-up (fifth CI round, same day):** the shlibdeps fix worked and
  `make deb` then reached `dpkg-deb --build`, which failed with
  `package name has characters that aren't lowercase alphanums or '-+.'`
  — Debian package names **cannot contain underscores** (this was simply
  the next pre-existing bug masked by the earlier failure). Fixed
  (commit 8a6125e): `build-deb.sh` now derives `DEBNAME="${NAME//_/-}"`
  (`pam-oidc-device`) and uses it for the `Package:` field, the
  `/usr/share/doc/` dir, and the output filename
  (`build/pam-oidc-device_<ver>_<arch>.deb`); in-package files keep the
  underscore module name (`pam_oidc_device.so`, `/etc/pam_oidc_device.conf`).
  `.github/workflows/distro-build.yml` find-globs and the README install
  examples updated to the new filename. Divergence from the RPM name
  (`pam_oidc_device`) is intentional and documented — RPM allows
  underscores. Remaining proof: next `distro-build` round; any later
  failure will come from `dpkg-deb --build` staging or `dpkg -i`
  verification, not from dependency derivation.
- **Follow-up (SUSE rpm, same day):** the `SUSE: openSUSE Leap 16.0`
  job failed in `%build` with `ld: cannot find %{build_ldflags}`. The
  spec's long-standing `%build` line
  `make CFLAGS="%{build_cflags}" LDFLAGS="%{build_ldflags} ..."` mixes
  distro macros with project flags: on Leap 16.0 `build_cflags` IS
  defined (expanded to SUSE optflags + fortify/protector/unwind) but
  `build_ldflags` is UNDEFINED, and rpmbuild leaves undefined `%{...}`
  as literal text — the literal reached the link line. Fixed
  (commit d4a2c4c): `%build` is now a bare `make` using the Makefile's
  own default flag bar (`-fstack-protector-strong -D_FORTIFY_SOURCE=3
  -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wformat=2
  -Wformat-security -fPIE -O2 -g`, `LDFLAGS=-Wl,-z,relro,-z,now`; no
  `-pie` — see the 2026-11-12 `-pie` regression entry below) —
  distro-independent, stronger than SUSE's `build_cflags`, and
  identical to what the DEB path builds with. The strict warning set
  was already proven on Leap's gcc 15 by the workflow's earlier
  zero-warning build step. Also eliminates any macro-availability risk
  on EL8/9/10 `rpm-build` (same spec). Verify-step consistency
  re-checked: `_libdir=/lib64` on SUSE x86_64 matches
  `ls /lib64/security/...`; RPM name glob unaffected.
- **Follow-up (SUSE verify step, same day):** the bare-`make` `%build`
  fix worked — the RPM built AND `%check` (make test) passed; the job
  then failed at verify: `zypper install` rejected the locally-built
  RPM with `Signature verification failed [6-File is unsigned]` —
  zypper enforces GPG checks by default and CI builds unsigned packages
  (no signing key in the container). Fixed (commit 86dc766): the SUSE
  verify step now runs
  `zypper --non-interactive --no-gpg-checks install "$MAIN_RPM"`. The
  EL rpm-build job (`dnf install -y <local .rpm>`) is unaffected — dnf
  does not block unsigned local installs. YAML re-validated locally.
  Remaining proof: next SUSE round — if it passes verify's
  `ls /lib64/security/... /etc/pam_oidc_device.conf`, the whole
  distro-build matrix (SUSE + Debian 13 + Ubuntu 26.04) is done.

### 2026-11-11 — SUSE / Debian / Ubuntu packaging support + `distro-build.yml` CI workflow
- **Task:** Make Makefile/packaging support SUSE (RPM), Debian, and Ubuntu (DEB); add CI jobs
  building on the latest LTS of each family.
- **Decisions & Rationale:**
  - Spec gained an `%if 0%{?suse_version}` branch in
    `packaging/pam_oidc_device.spec`. **Verified SUSE binary names via rpmfind.net
    (`system=opensuse`), filtered to 15.6/16.0-era release tags (`150600.*`, `160000.*`):**
    build-time `pam-devel`, `libcurl-devel`, `libjson-c-devel`, `libopenssl-devel`,
    `libcmocka-devel` (SUSE uses `libcmocka-devel`, *not* `cmocka-devel`; `json-c-devel` is an
    old Tumbleweed name — modern SUSE is `libjson-c-devel`; openssl devel is
    `libopenssl-devel`); runtime `pam`, `libcurl4`, `libjson-c5`, `openssl`.
  - **No new C code** — packaging/CI/docs only, so the §4 security guardrails and all C gates
    are unaffected.
  - `make deb` = `packaging/build-deb.sh`: hand-crafted `.deb` via `dpkg-deb`
    (`--root-owner-group`, no fakeroot needed) + `dpkg-shlibdeps` for distro-correct
    `Depends` (handles `libcurl4t64`/`libssl3t64`-style t64 renames without hardcoding);
    module staged to `/lib/$(dpkg-architecture -qDEB_HOST_MULTIARCH)/security` (same path the
    e2e harness uses — Debian/Ubuntu libpam's module dir); `/etc/pam_oidc_device.conf` is a
    `0600` conffile; Maintainer matches `MODULE_MAINTAINER` in `include/metadata.h`.
  - New `.github/workflows/distro-build.yml` (push/PR to `main`, `contents: read`,
    concurrency-cancel, SHA-pinned checkout): matrix of **opensuse/leap:16.0** (SUSE RPM),
    **debian:13**, **ubuntu:26.04** (both DEB); each job = install deps →
    `make EXTRA_CFLAGS=-Werror` → `make test EXTRA_CFLAGS=-Werror` → `make rpm|deb` →
    install the artifact → `ls` the installed layout.
  - `scripts/check-licenses.sh` L4 now collects **all** `Requires:` lines (EL + SUSE branches,
    `awk 'tolower($1)=="requires:"'` + `sort -u`) instead of the first one;
    `THIRD_PARTY_NOTICES.md` declares the per-distro names so L4 passes for `libcurl4` /
    `libjson-c5` / `openssl` etc.
  - Distro "latest LTS" pins (as of 2026-11): openSUSE Leap **16.0** (SUSE family), Debian
    **13** (trixie), Ubuntu **26.04** LTS ("resolute"). Verified tag existence: Docker Hub
    registry manifest API (Hub's `tags/` API returns 404 even for valid tags — a known quirk;
    query `registry-1.docker.io/v2/<repo>/manifests/<tag>` with a bearer token instead).
    `libcmocka-dev` on Ubuntu 26.04 lives in **universe** (enabled by default in ubuntu images;
    verified via `archive.ubuntu.com/dists/resolute/universe/.../Packages.xz`).
- **Gotchas & Lessons:** SUSE naming traps — cmocka devel is `libcmocka-devel` on SUSE too;
  json-c devel is `libjson-c-devel` (not EL's `json-c-devel`) on 15.6/16.0; openssl devel is
  `libopenssl-devel`; runtime libs are `libcurl4`/`libjson-c5`/`openssl` (no `-libs` suffix).
  From this dev host, SUSE/OBS endpoints are unreachable (api.opensuse.org wants auth,
  build.opensuse.org 403, ftp.opensuse.org times out) — rpmfind.net search (`system=opensuse`)
  is a working fallback for SUSE package-name verification.
- **Verification:** local (macOS): `bash -n packaging/build-deb.sh`, YAML parse of
  `distro-build.yml` + `build-deb.sh` control-file heredoc logic, `make -n deb` recipe
  expansion, `make check-scrub`, `make check-licenses` (L4 now exercises the SUSE branch
  names), README/CONTRIBUTING/context/memory docs updated. **NOT yet verified:** actual
  `make rpm` on openSUSE 16.0, `make deb` on Debian 13 / Ubuntu 26.04, and the CI install
  steps — these first run in the pushed `distro-build` jobs (docker pull is broken on this
  host, so no local container verification was possible).
- **Follow-ups / Open Items:** If the first `distro-build` run shows a zypper "package not
  found" for a SUSE name (the workflow probes candidates on failure), fix the name in the
  spec's SUSE branch + the README quickstart. Consider adding `make deb` to a release
  automation / multi-arch (arm64) matrix later.

### 2026-11-11 — Fixed license-audit `dependency-graph-audit` CI hard-fail (feature-gated GraphQL field)
- **Task:** The `dependency-graph-audit` job in `license-audit.yml` failed with
  `gh: Field 'dependencyGraph' doesn't exist on type 'Repository'`.
- **Root cause:** `Repository.dependencyGraph` is a per-account **feature-gated** GraphQL
  field. On accounts without the supply-chain dependency-graph feature the field is simply
  absent from the served schema, so `gh api graphql` fails at *validation time* (schema-level
  error, before execution). Not fixable by token, permissions, or retries.
- **Decisions & Rationale:**
  - Workflow: tolerate **only** that exact schema error (grep on stderr) and try the REST
    `GET /repos/{owner}/{repo}/dependencies`; a REST **404** (the initial fix assumed a
    deterministic `[]` — wrong: the first CI run failed with `gh: Not Found (HTTP 404)`).
    Investigation: the repo is **private** (repo metadata 404 unauthenticated), and *every*
    dependency-graph REST shape (`/dependencies`, `/dependency-graph/{packages,dependencies,
    license-summary,package-ecosystem-summary,services}` ± beta media types) also 404s for
    **public** repos (torvalds/linux) — these endpoints are not publicly served today. So:
    REST 404 = "no dependency-graph data available" → record `[]` for a clean INFO no-op
    (safe: `GITHUB_REPOSITORY` is always a real repo in CI, so 404 can't mean
    misconfiguration); every other query failure still hard-fails the job. `set -e` dropped
    from that step in favor of the explicit if/elif/else.
  - `scripts/audit-dependency-graph.py` now classifies payloads: GraphQL
    `data.repository.dependencyGraph.packagesV2.nodes` → full license-allowlist audit
    (unchanged semantics); REST top-level array → names cross-checked against
    `THIRD_PARTY_NOTICES.md`, licenses reported `unknown` with an explicit NOTE (no failure
    invented from missing data); feature-gated `errors[]` payload → INFO no-op; REST error
    objects (`{"message": ...}`), malformed JSON, and other GraphQL errors still fail.
  - Docs synced: `THIRD_PARTY_NOTICES.md` gate table, `.agents/context.md` §3.1 step 11,
    `CHANGELOG.md` [Unreleased] Fixes.
- **Verification status:** locally verified on macOS with Python fixtures — 10 payload
  scenarios pass (feature-gated error, empty graph, allowed package, off-allowlist GPL
  package, unknown GraphQL error, REST empty, REST populated with undeclared-name WARN,
  REST error object, malformed JSON, missing file); the workflow's *exact* run block
  (extracted from the YAML, so it can't drift) was simulated with a fake `gh` across all
  five branches (ok / gated→REST-ok / gated→REST-404→no-op / gated→REST-500→hard fail /
  unexpected GraphQL error → hard fail) and the workflow YAML re-parsed. Live API probes:
  repo metadata 404 unauthenticated (private repo); all dependency-graph REST shapes 404
  even for public repos. **Still requires CI:** the `license-audit` jobs have not run
  remotely with the 404-handling fix.
- **Follow-ups / Open Items:** confirm `dependency-graph-audit` is green on the next push
  (expect two INFO lines + "no indexed packages"); if GitHub ever serves the dependency-graph
  data for this account/repo (feature enabled / repo made public / manifest indexed), the
  audit activates automatically — GraphQL with license data if the schema field appears,
  otherwise the REST name cross-check.

### 2026-11-11 — Pre-production testing guide + one-command e2e sandbox (tests/e2e)
- **Task:** Document how users test/audit the module before production (pamtester usage,
  optional one-command Docker sandbox with mock OIDC, "what else" recommendations), and
  integrate the sandbox into the automated test framework.
- **Decisions & Rationale:**
  - New `tests/e2e/`: `mock_oidc.py` (Python 3 stdlib, HTTPS via self-signed cert trusted via
    the system CA store; scenario file selects per device-code request; **enforces PKCE S256
    for real** — stores code_challenge, rejects token polls whose code_verifier does not
    re-derive to it; issues alg=none JWTs so `verify_jwt_claims` runs), `pam_driver.c`
    (deterministic PAM driver: classical `pam_conv` multi-message conv, prints
    PAM_TEXT_INFO/PAM_ERROR_MSG, auto-answers the module's "Press [Enter]" prompt, exits with
    the PAM retval), `pam_oidc_device.e2e.conf` (use_pkce=true, verify_jwt_claims=true,
    issuer/audience pinned to https://127.0.0.1:8443), `pam.d-e2e` (`auth requisite
    pam_oidc_device.so` under throwaway service `e2e`), `run_e2e.sh` (7 asserted scenarios:
    success / claim-mismatch / provider-denied / slow_down-backoff / root-denied / code-expired
    / fail-closed 0644 config), `Dockerfile` (ubuntu:24.04, production-style install).
  - `Makefile`: `make sandbox` (build+run, headless) and `make sandbox-shell`; CI: new
    `e2e-sandbox` job in `build.yml` (same harness, no docker-in-docker; PAM module dir
    computed architecture-aware via `dpkg-architecture` — **/lib64/security on EL,
    /lib/<multiarch>/security on Debian/Ubuntu**).
  - `docs/testing.md` — full guide: test layers, sandbox, `pamtester` setup + PAM
    return-code table + 7-case negative matrix + real-ssh gold standard, real-IdP trial
    checklist, pre-production audit/rollback checklist, roadmap (config-check CLI, sshd e2e,
    authselect template, provider matrix, more scenarios, fuzzing).
  - **Why not drive automation with `pamtester` itself:** its source could not be located in
    the linux-pam trees (it ships as its own tiny distro package, e.g. Debian `pamtester
    0.1.2`), so its conversation handling of the module's Enter prompt is unverifiable;
    `pam_driver.c` is the deterministic substitute (pamtester remains the documented manual
    tool, with a NOTE about the prompt caveat).
- **Gotchas & Lessons:**
  - Debian/Ubuntu `libpam0g-dev` provides `security/pam_appl.h` + `pam_ext/pam_modules.h` but
    **no `pam_ap.h`** — app-side PAM code must include `pam_appl.h` (EL has both).
  - `pam_start()` takes `const struct pam_conv *` (a struct whose `.conv` is the classical
    `(int num_messages, const struct pam_message **, struct pam_response **, void *)` fn) —
    not a bare conv pointer; `pam_response` field is `resp` (not `resp_msg`).
  - **Linux-PAM status numbers are NOT classic PAM v1 numbering**: on Linux-PAM
    `PAM_SERVICE_ERR=3, PAM_PERM_DENIED=6, PAM_AUTH_ERR=7, PAM_AUTHINFO_UNAVAIL=9,
    PAM_ABORT=26, PAM_MODULE_UNKNOWN=28` (classic PAM has AUTH_ERR=1, PERM_DENIED=7,
    SERVICE_ERR=12, ...). Verify against `/usr/include/security/_pam_types.h` before
    hardcoding expectations; `pam_strerror` prints the name either way.
  - Docker images on Apple Silicon are arm64: a module installed to
    `/lib/x86_64-linux-gnu/security` is **PAM_MODULE_UNKNOWN** to an arm64 PAM — compute the
    PAM dir, don't hardcode it.
  - When the e2e run fell back to `/etc/pam.d/other` → `common-auth` (pam_unix hidden
    "Password:" prompt, every case PAM_AUTH_ERR), the cause was a missing
    `/etc/pam.d/e2e` install line lost during a split editor write — always grep the script
    after multi-chunk file creation.
  - `run_e2e.sh` refuses to overwrite an existing `/etc/pam_oidc_device.conf` that doesn't
    point at the sandbox mock; `make install` installs the stock sample config if absent — so
    both the Dockerfile and the CI job pre-stage the e2e fixture *before* `make install`.
- **Verification:** `make sandbox` green end-to-end on this host (Docker 29.9.3, arm64
  Ubuntu 24.04 container): all 7 scenarios pass, mock log shows full device→token→userinfo
  flow with `pkce=yes` on every issue; manual in-container runs confirmed root→6 and
  0644-config→3 with the expected log lines. `bash -n`, `python3 -m py_compile` clean.
  **Still requires CI:** the new `e2e-sandbox` job has not run remotely; C code in `src/`
  unchanged so the existing gcc/clang/lint/sanitize gates are unaffected.
- **Follow-ups / Open Items:** push and confirm `e2e-sandbox` is green in CI; watch
  `pamtester` behavior on hosts (doc NOTE covers the Enter-prompt caveat); roadmap items in
  docs/testing.md §6 (config-check CLI, sshd-in-container e2e, authselect template, provider
  matrix, PAM_ABORT/group/PKCE-auto scenarios, config-parser fuzzing).

### 2026-11-11 — Third-party notices + license-compliance automation (license-audit)
- **Task:** Add root `THIRD_PARTY_NOTICES.md` (detailed) + compact README section, and automate
  license compliance in CI (local mechanical gate + GitHub dependency-graph audit).
- **Decisions & Rationale:**
  - Licenses verified against upstream before writing: Nayuki qrcodegen MIT (in-source header);
    Linux-PAM = 3-clause BSD-style notice, "ALTERNATIVELY ... GNU GPL" per upstream COPYING;
    cURL = the "curl license" (MIT-style permission notice); json-c = MIT (COPYING: Haszlakiewicz
    + Metaparadigm); OpenSSL = Apache-2.0 (3.x, repo badge + README; historical: dual); CMocka =
    Apache-2.0 per cmocka.org (1.x distro releases: 3-clause BSD) — build-only, never shipped.
  - `scripts/check-licenses.sh` layers: L1 notices present; L2 per-component license text +
    attribution + provenance; L3 copyleft rejection; L4 spec `Requires:` cross-declaration.
    L2's license-text patterns *include* copyleft headers, so a GPL component fails at L3
    (the correct layer), not L2.
  - `scripts/audit-dependency-graph.py` audits `gh api graphql` `packagesV2` output against a
    permissive allowlist: empty graph → INFO + exit 0; undeclared package → WARN only;
    off-allowlist license or GraphQL `errors[]` → exit 1. Auto-activates when a manifest
    (CMakeLists.txt, package.json, ...) is ever added.
  - New `license-audit.yml` (push/PR main + monthly 08:00 UTC + dispatch; `contents: read`;
    SHA-pinned checkout v7.0.1; concurrency group); `make check-licenses` target; RPM source
    tarball now includes `THIRD_PARTY_NOTICES.md`.
- **Gotchas & Lessons:** spec `Requires:` values are comma-separated — first L4 attempt parsed
  `pam,` and failed; normalize with `tr ',' ' '`. macOS `cat -A` doesn't exist (use `cat -v`).
  Editor `new_text` > ~6000 chars is rejected — write the notices file in 3 inserts.
- **Verification:** `make check-licenses` green locally; negative tests all reverted cleanly —
  L1 (file moved away) / L2 (bare component) / L3 (GPL header now fails at L3, not L2) / L4
  (json-c scrubbed from notices) each fail with exit 1; python audit exercised on mock
  empty/GPL/GraphQL-error payloads (exits 0/1/1). No C code changed, so build/lint/test gates
  are unaffected. **Still requires CI:** the new `license-audit.yml` jobs have not run remotely.
- **Follow-ups / Open Items:** push the branch and confirm both `license-audit` jobs are green
  in CI (the GraphQL field shape — `dependencyGraph.packagesV2` — was written from the current
  schema; watch the first remote run).

### 2026-11-11 — Memory-scrub inspection gate + jwt.c ID-token payload PII scrub fix
- **Task:** User asked to set up Makefile + GitHub Actions to run on every push: (1) static analysis (cppcheck/flawfinder/clang-tidy), (2) ASan/UBSan test builds, (3) memory-management inspection verifying secrets/buffers/state are explicitly zeroed before free/return.
- **Decisions & Rationale:**
  - Items (1) and (2) already existed and were left untouched: `make lint` (clang-format/clang-tidy/cppcheck/flawfinder, all CI-mirrored in `lint.yml`) and the `sanitize-test` job (`make test-sanitize CC=clang`, ASan+UBSan+LSan, builds AND runs the CMocka suite). Do not duplicate these gates.
  - Item (3) was new: `scripts/check-memory-scrubbing.sh` — pure bash/grep (no PAM headers, no toolchain; runs identically on macOS and CI). S1: every `free()` of a sensitive heap buffer (`postfields`, `token_postfields`, `access_token`, `payload_b64`, `payload_json_str`, `resp->body`) requires a same-file `secure_memzero()`/`explicit_bzero()` scrub with first-scrub ordered before first-free. S2: plain `memset()` of a sensitive anchor (incl. `code_verifier`, `code_challenge`, `client_secret`, `device_code`, `cfg`, `dev`) is only tolerated when a secure scrub of the same anchor also exists in the file (top-of-function init-zeroing is kept; memset-as-only-zeroing fails). S3: every `json_object_put(X)` requires same-file `secure_zero_json_tree(X)`; only allowlisted handle is `doc` (http.c discovery metadata, no secrets/PII).
  - Wiring: `Makefile` `check-scrub` target (+ `.PHONY`); `lint.sh` step 5 (so `make lint` and `.githooks/pre-commit` run it — no hook change needed, only a comment fix); new `memory-scrub` job appended to `lint.yml` (runs on `push: [main]` + `pull_request`, `permissions: contents: read` inherited); context.md §3.1 renumbered (new step 6, loop now 1–10; `make lint` shortcut now "steps 1–5"); §3.2 + §4.1 + §3.3 updated.
  - **Real §4.1 gap the gate caught:** `src/jwt.c` released the provider-parsed ID-token payload via `json_object_put(payload_json)` at 9 sites without scrubbing json-c's private PII string copies (only app-owned `payload_b64`/`payload_json_str` were scrubbed). Fix: `secure_zero_json_tree()` de-staticed (pam_module.c) and exported via `include/pam_oidc_device.h` (documented); all 9 `jwt.c` sites now scrub before put (bulk perl insertion, verified by grep).
- **Gotchas & Lessons:** ERE gotcha: in `grep -E` an escaped `\(` matches a literal OPEN paren — a stray trailing `\(` in the scrub pattern demanded `secure_memzero(id(` and silently broke S1/S3 detection (every real scrub "missing"). Negative-testing the script requires copying it INTO the fixture tree (`cd "$(dirname "$0")/.."` resolves to the script's own repo, so running it from the real repo by absolute path against a /tmp fixture silently checks the real tree).
- **Verification (all on Linux, ubuntu:24.04 container mirroring CI):** `make check-scrub` ✓; `make lint` ✓ (clang-format + clang-tidy + cppcheck + flawfinder 2.0.19 + memory-scrub); `make CC=gcc EXTRA_CFLAGS=-Werror` + `make test CC=gcc` 51/51 ✓; same for clang ✓; standalone `clang-tidy src/*.c` ✓; `make test-sanitize CC=clang EXTRA_CFLAGS=-Werror` 51/51 ✓ (ALL_GATES_PASSED). Locally (macOS): `make check-scrub` ✓ plus S1/S2/S3 negative tests in a /tmp fixture each fail the gate. NOT run: `make rpm` (EL container only — leave to CI `rpm-build`; the change adds no files to the rpm tarball, and no new packaging surface).
- **Follow-ups / Open Items:** None (S1/S2/S3 are lexical; coarse-path blind spot documented in the script header — sanitizer run + §10.1 audit pass remain the backstop).

### 2026-11-10 — Condensed default text prompt (removed leading blank line + internal blank line)
- **Task:** User reported residual extra whitespace between the rendered QR block and "Complete authentication in your browser:" and wanted the whole SSH session prompt as concise as possible.
- **Decisions & Rationale:** Root cause: the built-in default template in `render_prompt_message()` (src/pam_module.c) began with a leading `\n` AND contained `\n\n` before the "Waiting for your approval..." line; stacked on the QR bottom vertical quiet zone (default 4 modules = 2 blank utf8 lines) that gave ~3 blank lines of gap (0.3.0 had removed only the QR block's *trailing* blank line). Removed the leading `\n` and the internal blank line from BOTH default branches (with/without `url_complete`) — the QR bottom quiet zone still separates art from prompt when the QR is shown. Condensed the shipped `init_message` templates identically in `config/pam_oidc_device.conf` + all three `examples/*.conf`. `test_prompt_rendering` now pins the exact default-template output for both branches (previously only the return code was asserted, so this string change broke nothing).
- **Gotchas & Lessons:** Deployments that SET `init_message` (the shipped config does) do not get the built-in default — the host must adopt the updated template or clear `init_message`; the user's test host was already falling through to the built-in default. `vertical_quiet_zone = 2` remains the config knob to cut the QR blank lines from 2 to 1.
- **Verification:** Docker CI-mirror gate (ubuntu:24.04): `make CC=gcc EXTRA_CFLAGS=-Werror` + 51-test CMocka suite, `make CC=clang EXTRA_CFLAGS=-Werror` + 51-test suite, `clang-tidy src/*.c -- -Iinclude -D_GNU_SOURCE` (clean), `make test-sanitize CC=clang EXTRA_CFLAGS=-Werror` (51/51) — ALL-PASS (`CI_MIRROR_GATE_ALL_PASS`; zbar roundtrip skipped in-container, runs in CI's `qr-scan-audit`). Local: `clang-format --dry-run --Werror src/*.c include/*.h tests/*.c` clean. `make rpm` (EL8/9/10) still requires CI.
- **Follow-ups / Open Items:** Commit on `wglick/review2` stacked after d946d7d; the two blank QR quiet-zone lines are now the only gap between art and prompt (ISO-minimum default, intentional).


### 2026-11-10 — §10.4 follow-up review fixes: -Werror CI enforcement, SHA-pin/permissions/concurrency, `rpm: clean`, dnf install, pam_sm_authenticate phase extraction

- **Task:** Address the follow-up review findings on `wglick/review2`: (1) the zero-warning bar is
  documented but not mechanically enforced; (2) CI workflows lack SHA pinning, `permissions:`, and
  `concurrency:`; (3) `make rpm` packages the working tree (stale-`.o` hazard); (4) `dnf localinstall`
  deprecated, `zbar-tools` unused in compile-matrix/sanitize jobs; (5) `pam_sm_authenticate()` ~600
  lines (extract device-auth-request and poll-loop phases).
- **Decisions & Rationale:**
  - **`EXTRA_CFLAGS` (Makefile):** new appendable variable added to every compile recipe
    (`src/%.o`, `third_party` rule, `sanitize`, `test`, `test-sanitize`); CI passes
    `EXTRA_CFLAGS=-Werror` so any warning fails the build (works because `CFLAGS ?=` can't be
    command-line-extended — command-line assignment replaces it wholesale).
  - **SHA pinning:** resolved `actions/checkout@v7.0.1` → commit
    `3d3c42e5aac5ba805825da76410c181273ba90b1` via the GitHub API (`/repos/actions/checkout/commits/v7.0.1`)
    and pinned all 9 `uses:` (4 build.yml, 4 lint.yml, 1 vendor-audit.yml) with a trailing `# v7.0.1` comment.
  - **Least privilege / cancel groups:** top-level `permissions: contents: read` +
    `concurrency: {group: "${{ github.workflow }}-${{ github.ref }}", cancel-in-progress: true}`
    on all three workflows (no job needs anything beyond content reads; no artifacts are published).
  - **`rpm: clean`:** chosen over `git archive` (which would silently package HEAD instead of the
    working tree a local dev intends to package, and breaks non-git tarball builds).
  - **Phase extraction (pam_module.c):** new static helpers `request_device_authorization()`
    (RFC 8628 §3.1/§3.2 form build → POST → parse/validate → deadline) and `poll_for_access_token()`
    (§3.4/§3.5 form build → poll loop → access token); new `device_auth_t` result struct
    (`DEVICE_CODE_MAX_LEN 2048`) whose URI/user-code members are BORROWED from the caller-owned
    `*dev_json` tree. Pure code motion: identical log messages, return codes, clamping, backoff,
    and the single caller-owned `cleanup` path (helpers never own resources — they write into
    caller storage and return the PAM code). `pam_sm_authenticate()` dropped ~690 → 334 lines.
  - rpm-build `dnf localinstall` → `dnf install`; dropped `zbar-tools` from compile-matrix and
    sanitize-test (kept in `qr-scan-audit`, the only zbarimg consumer).
- **Gotchas & Lessons:**
  - Editor chunking of a large extraction: the helper copy and the original in-function copy are
    textually identical until the `loglevel` vs `active_loglevel` / `->` vs `.` substitutions —
    anchors must include those lines or the edit matches twice.
  - `pam_oauth_log(..., LOGLEVEL_DEBUG, LOG_DEBUG, ...)` has two similar-looking enum args; a
    typo in one silently fails the old_text match — re-read the region instead of retyping.
  - Backgrounded `docker run` subshells from `run_commands` get killed when the call times out —
    relaunch with `nohup ... & disown` and poll the log file.
  - Local clang-format (19.1.7) reflowed 6 spots in the new helper code (comment-column alignment,
    line wrapping) — always re-run `clang-format --dry-run --Werror` after C edits.
- **Verification:** local: `clang-format --dry-run --Werror src/pam_module.c` clean;
  `make -n rpm` runs `clean` first; all 3 workflow YAMLs parse. Docker CI-mirror gate
  (ubuntu:24.04): gcc+clang `make EXTRA_CFLAGS=-Werror`, `make test EXTRA_CFLAGS=-Werror`
  (both compilers), `make test-sanitize CC=clang EXTRA_CFLAGS=-Werror`, `qr_render_check` +
  zbar decode roundtrip — ALL-PASS.
- **Follow-ups / Open Items:** commit on `wglick/review2` (stacked with QR-quiet-zone + §10 fixes,
  awaiting user sign-off); CI EL8/9/10 `rpm-build` matrix + `qr-scan-audit` must stay green on push.

### 2026-11-10 — Configurable QR vertical quiet zone + removed trailing separator blank line

- **Task:** User reported excess vertical whitespace around the terminal QR code (2 blank lines above,
  2 below, plus 1 trailing separator line). User chose a **configurable** vertical quiet zone over a
  hard reduction or a docs-only answer.
- **Decisions & Rationale:**
  - The blank lines are the ISO/IEC 18004 4-module quiet zone (2 text lines/side in the utf8 half-block
    style) — required for reliable scanning, so the default stays 4. New `[qr]` key
    `vertical_quiet_zone` (0–4, `parse_int_range`, default `QR_QUIET_ZONE`) lets operators trade
    scanner robustness for compactness; the **horizontal** quiet zone stays fixed at 4 (it separates
    the symbol from adjacent terminal text).
  - The trailing separator blank line appended by `qr_render_verification_code()` was pure redundancy
    (the bottom quiet zone already separates art from the following prompt) — removed unconditionally;
    the undersized-buffer guard tightened from `strlen(header)+3` to `+2` (only the NUL is reserved now).
  - `qr_render_matrix()` gained a `vquiet` parameter (public-API change; `qr_render_check.c` harness
    updated to pass `QR_QUIET_ZONE` so the CI `qr-scan-audit` art stays ISO-compliant).
  - `art2png.py`: optional `VQUIET` arg; ASCII scale detection switched from the top light border to
    the leading-space run of the first non-blank line (the horizontal quiet zone is always 4×scale at
    any vertical zone — the top-left finder pattern guarantees a dark module right after it); quiet-zone
    guard checks outer `vquiet` rows vertically; shape check is now
    `mod_cols - mod_rows == 2*(QUIET_ZONE - vquiet)` instead of squareness.
  - Roundtrip unit test now decodes BOTH styles at vquiet 4 **and** 2 through zbarimg; matrix test pins
    compact-vquiet expectations for both styles; guard test re-pinned to the new bound.
- **Gotchas & Lessons:**
  - `art2png.py` `main()` argv off-by-one: `python3 art2png.py ART OUT PX VQ` is **5** argv entries
    (len 6 would be a phantom 6th). The old code also silently ignored `argv[3]` unless len==5 — a
    latent bug fixed by `px = int(argv[3]) if len(argv) >= 4 else 3`; len 3 (px defaulted) is now
    accepted, matching the documented usage. Caught only by a synthetic-art functional check —
    the in-repo callers always pass all args, so the unit tests alone missed it.
  - ubuntu:24.04 docker images don't ship `make` — add it to the gate's apt install list.
- **Verification:** CI-mirror docker gate (ubuntu:24.04): gcc/clang builds + 51-test CMocka suites
  (now including the zbar roundtrip at both quiet zones, since zbar-tools is installed in the gate),
  `make test-sanitize CC=clang`, `qr_render_check` harness + zbar decode — see entry follow-up for
  results. Local: `clang-format --dry-run --Werror` clean; `art2png.py` functional check on synthetic
  art (vquiet accept/reject/shape-guard) all PASS.
- **Follow-ups / Open Items:** commit alongside the §10 review fixes on `wglick/review2`; CI
  `qr-scan-audit` and EL8/9/10 rpm matrix must stay green on push.

### 2026-11-10 — Implemented all four §10 audit fixes (PII log, QR underflow, NUL scrub, json-c 0.17 warnings)

- **Task:** Implemented and validated the four findings from the prior §10 audit (see entry below).
- **Decisions & Rationale:**
  - **json-c index compat (fixes the 4 `-Wsign-conversion` warnings):** added a single
    `JSON_ARRAY_IDX()` macro to `include/pam_oidc_device.h` (with `#include
    <json-c/json_c_version.h>`) that expands to the bare index on json-c >= 0.17 (`size_t`
    parameter since 0.17) and to `(int)(i)` on older releases (e.g. EL8's 0.13). Replaced the
    `(int)i` casts at `src/http.c`, `src/identity.c`, `src/jwt.c`, `src/pam_module.c`
    (`json_object_array_get_idx` call sites). Version-detection via `JSON_C_MAJOR/MINOR_VERSION`
    (defined since json-c 0.10; guarded with `defined()` checks for ancient headers).
  - **PII logging:** `verify_claim()` (`src/identity.c`) raw-claim log demoted
    LOGLEVEL_DEBUG → LOGLEVEL_VERBOSE, with a comment referencing the redacted DEBUG receipt in
    `pam_sm_authenticate()`. Chosen over logging lengths/hashes to preserve verbose-level
    debuggability while matching the documented redaction policy.
  - **QR underflow:** `qr_render_verification_code()` (`src/qr.c`) guard now rejects
    `out_len < strlen(QR_HEADER_LINE) + 3` before any `out_len - 2` arithmetic (out_len == 1
    previously underflowed to SIZE_MAX → unbounded snprintf). Test extended with undersized-buffer
    cases (0, 1, 2, header+2, header+3) including a no-write check (`out[0] == 'X'` sentinel).
  - **NUL scrub:** `free_http_response()` (`src/http.c`) now scrubs `resp->size + 1` bytes
    (write_callback guarantees `body[size] == '\0'`), matching the strlen+1 convention.
  - CHANGELOG gained an `[Unreleased]` → `### Fixed` section with all four entries.
- **Gotchas & Lessons:**
  - Background `docker run` via `nohup ... &` from the tool shell gets killed when the command
    exits; use **detached mode** (`docker run -d --name ... bash /ci_gate.sh`) and poll
    `docker logs` instead.
  - clang-format wraps long `#if` conditions (the version-check line exceeded the column limit
    and needed `clang-format -i` before the format gate passed).
  - When grepping gate logs for warnings, exclude make's echoed compile commands — they contain
    `-Wconversion` and false-positive; grep for `warning:` / `sign-conversion` instead.
- **Verification:** Full CI-mirror container gate (ubuntu:24.04) passed end-to-end: gcc and clang
  builds under the full CFLAGS **with zero compiler warnings** (previously 4
  `-Wsign-conversion`), 51/51 CMocka tests both compilers (extended QR test included),
  clang-tidy (`WarningsAsErrors: '*'`), cppcheck, flawfinder, clang-format dry-run, and
  `make test-sanitize CC=clang`. Local clang-format leg passed after reformatting the header.
  RPM gate not re-run locally (CI covers EL8/9/10; the `(int)` path for EL8's json-c 0.13 is
  compile-time-selected by the macro but not natively compiled here).
- **Follow-ups / Open Items:** none for these fixes; changes are uncommitted on `wglick/review2`
  alongside the audit memory entry — commit (and PR-scope decision: docs-only PR now carries code
  fixes) is left to the maintainer.


### 2026-11-10 — Comprehensive §10 four-pass PR audit (wglick/review2, e6d56c8)

- **Task:** Full §10 audit-pass review (security §10.1 / RFC protocol §10.2 / build-automation §10.3 /
  quality §10.4) of the PR delta (docs-only `context.md` refactor) plus the full codebase snapshot,
  and execution of the CI-mirrored verification gates.
- **Verification:** Full Linux CI-mirror (ubuntu:24.04 container) passed end-to-end: gcc and clang
  builds, 51/51 CMocka tests under both compilers, clang-tidy, cppcheck, flawfinder, clang-format
  18.1.x dry-run, and `make test-sanitize CC=clang` (ASan/UBSan/LSan, executed). RPM gate not re-run
  locally (docs-only delta; `.agents/` is excluded from the rpm tarball) — CI covers it. The TOC
  anchor check (pending from the prior entry) is now done: GitHub-style slugger → 0 broken links;
  structure checks re-confirmed (11 `##` / 15 `###`, no sentinels, no double blanks, single trailing
  newline, symlinks intact).
- **Findings (all pre-existing on main; none introduced by this PR):**
  - **MEDIUM — zero-warning bar violated:** gcc and clang builds under the full CFLAGS emit 4
    `-Wsign-conversion` warnings: `src/http.c:183`, `src/identity.c:359`, `src/jwt.c:333`,
    `src/pam_module.c:193` — all `json_object_array_get_idx(x, (int)i)`. json-c >= 0.17 takes a
    `size_t` index, so the `(int)` cast now *causes* the warning (and removing it would warn on
    EL8's json-c 0.13 `int` parameter) — needs a version-conditional compat cast. CI passes anyway
    because `make` has no `-Werror`, i.e. §3.1 step 8's zero-warning bar is not mechanically
    enforced.
  - **MEDIUM-LOW — PII at debug level:** `verify_claim` (`src/identity.c:114-116`) logs the raw
    claim value at LOGLEVEL_DEBUG, contradicting `pam_module.c` step-8 comment (line 355: full
    payload "only at verbose").
  - **LOW — unsigned underflow:** `qr_render_verification_code` (`src/qr.c:229-231`) computes
    `out_len - 2` after only rejecting `out_len == 0`; `out_len == 1` underflows to SIZE_MAX →
    unbounded snprintf. Unreachable via the production caller (32 KiB `qr_buf`), but the function
    is exported in the public header.
  - **LOW — CI hardening gap vs §10.3's own bar:** all 8 `actions/checkout` uses are tag-pinned
    (`@v7.0.1`), not SHA-pinned; no `permissions:` blocks in any workflow.
  - **Informational:** `base64url_decode` does not pre-reject length ≡ 1 (mod 4) (relies on BIO
    failure); `make rpm` packages the working tree (known invariant — consider a `clean`
    prerequisite); `dnf localinstall` is deprecated in favor of `dnf install`; `zbar-tools` is
    installed but unused in the compile-matrix and sanitize jobs; no `concurrency:` cancel group.
- **Follow-ups / Open Items:** the two MEDIUM findings are the only candidates worth fixing before
  the next release; the rest are optional hardening.


### 2026-11-10 — Restructured `.agents/context.md` (10 numbered sections, deduplicated, tool-agnostic)

- **Task:** Full rebase/refactor of `.agents/context.md` (the canonical file behind the
  `AGENTS.md` and `CLAUDE.md` symlinks) for consistency and cross-tool usefulness.
- **Decisions & Rationale:**
  - Re-numbered to a clean 1–10 scheme with a Contents table (§/title/"read it when") up top;
    the previously un-numbered "Code Audit & Specialized Review Workflows" addendum became §10
    with passes §10.1–§10.4.
  - Deduplicated overlapping content: old §9 (Core Security Best Practices) folded into §4 as
    §4.5 (auth-flow hardening); old §8 clang-tidy/compiler-flag duplicates now cross-reference
    §3.1; old §11 reference links consolidated into §9; output-discipline rules moved from
    contributor guidelines into §6 (Agent Operational Safety Rules).
  - Documented the symlink wiring (`.agents/context.md` ← `AGENTS.md` ← `CLAUDE.md`) in the
    header and added the missing subsystems `src/pkce.c` and `src/qr.c` plus a repository-layout
    map (verified against the actual tree).
  - Unified formatting: `-` bullets only, consistent ~95-col wrapping, single-blank-line
    separation, cleaned stray `>` blanks inside audit blockquotes, exactly one trailing newline.
  - All CI gate commands preserved **verbatim** (clang-format/clang-tidy/cppcheck/flawfinder,
    `make test-sanitize CC=clang`, docker CI-mirror command, Python fixture snippet).
  - Cross-reference audit: this file's historical references to "AGENTS.md §3" (verification
    gates / non-Linux hosts) remain valid — verification is still §3 (§3.3 = non-Linux hosts).
- **Gotchas & Lessons:** large file rewrites must be chunked through the editor tool (<6 KB per
  call) with a `<!-- CONTINUE -->` sentinel; the editor appends extra trailing newlines that
  need a final normalize pass.
- **Verification:** docs-only change — no C code touched, so no build/test gates apply. Verified
  locally on macOS: heading structure (11 `##`, 15 `###`), no leftover sentinels, no double
  blank lines, all verbatim gate commands present (grep spot-check), symlinks resolve to the new
  content, exactly one trailing newline. Rendering/rendered-anchor check pending CI/preview.
- **Follow-ups / Open Items:** none.

### 2026-11-09 — Full re-review (post-0.2.0): no new code defects; fixed one stale "countdown" comment

- **Task:** Thorough code/security/documentation re-review after the 0.2.0 changelog rebase and
  the `require_keypress`-mandatory + on-screen-countdown-removal work.
- **Decisions & Rationale:**
  - Confirmed the `[0.2.0]` CHANGELOG entry is clean (no residual "countdown" references). The
    `.agents/memory.md` historical entries intentionally retain their original "countdown" wording
    (they are the machine log, not user docs — do not rewrite them).
  - Fixed the LAST code-side reference to the removed on-screen expiry countdown: a stale comment
    in `src/pam_module.c` (the `PAM_TEXT_INFO` prompt block, ~line 671) still said "the same
    primitive used for the QR code and the expiry countdown", quoted the old
    `PAM_PROMPT_ECHO_ON "Press Enter to continue"` text, and cited a non-existent "(Step 4d)".
    Rewrote it to describe the mandatory "Press [Enter] to begin..." confirmation (Step 4c).
    Comment-only; no behavior change.
- **Gotchas & Lessons:**
  - When a feature is removed, grep the *entire* tree (not just CHANGELOG) for the old term — the
    countdown wording lived on in a code comment that documented the OpenSSH flush mechanism.
  - Re-verified the standing hardening invariants: `form_field_append()` bounds the 5-field
    device/token tables; PKCE verifier/challenge + `postfields`/`token_postfields` +
    `access_token` + all json-c trees are scrubbed via `secure_memzero`/`secure_zero_json_tree`;
    config load enforces `O_NOFOLLOW|O_CLOEXEC` + `S_ISREG` + uid 0 + 0600/0640(gid 0); TLS 1.2+
    with `SSL_VERIFYPEER`/`SSL_VERIFYHOST`; monotonic-clock polling that aborts on `EINTR`; root
    default-deny. All present and correct.
- **Verification:** LOCAL (macOS): a comment-only edit cannot alter compiler output;
  `clang-format --dry-run --Werror src/*.c include/*.h tests/*.c` green; grep confirms zero
  residual "countdown"/"Step 4d"/"Press Enter to continue" in `src/`/`include/`. NOT RUN (no Linux
  PAM host): gcc+clang build/test matrix, `make test-sanitize CC=clang`, `make rpm` — a comment-only
  edit cannot regress these, but CI still formally gates the branch.
- **Follow-ups / Open Items:**
  - Push `wglick/review` to run the full Linux/CI gate loop (compile-matrix, sanitize-test,
    rpm-build, lint).


### 2026-11-12 — `require_keypress` made mandatory; option removed from config

- **Task:** Remove the `[prompt] require_keypress` config option; the "Press [Enter] to begin..."
  prompt is now always issued before polling starts.
- **Decisions & Rationale:**
  - The OpenSSH keyboard-interactive buffering issue makes `PAM_TEXT_INFO` invisible until a
    subsequent `PAM_PROMPT_*` round-trip. Since the Enter prompt is the *only* reliable flush
    mechanism, it is now unconditional rather than opt-in.
  - Removed the `require_keypress` field from `oidc_device_config_t`, the config parser,
    `init_config_defaults`, the shipped `.conf`, README, CHANGELOG, and all test fixtures.
  - The conditional in `pam_sm_authenticate` is now simply `if (pamh)` — the prompt is issued
    whenever a PAM handle is available.
- **Gotchas & Lessons:**
  - `config/pam_oidc_device.conf` previously had a commented-out `# require_keypress = false`
    line; it has been removed entirely so operators don't see it in `grep`.
  - The CHANGELOG entry for "Unreleased" now reads "Mandatory sign-in confirmation" instead of
    the two previous bullet points.
- **Verification:** No local compilation possible on macOS (PAM headers absent). The changes are
  mechanical: struct field removal, parser branch removal, conditional simplification, and test
  deletion. CI (gcc+clang build, lint, sanitizer) must confirm.
- **Follow-ups / Open Items:**
  - If a future change ever makes `PAM_TEXT_INFO` reliably flush on OpenSSH (e.g., SSH config
    `SendEnv` trick or PAM module re-entry), the keypress could be made optional again.

### 2026-11-09 — Non-blocking polling by default; new `[prompt] require_keypress`; removed on-screen countdown
- **Task:** Make the device-flow prompt non-blocking by default: show the URL/code, then start
  polling immediately (no Enter keypress). Add an optional config to require a keypress before
  polling. Remove the on-screen `show_countdown` timer entirely.
- **Decisions & Rationale:**
  - **Default = poll immediately.** `pam_sm_authenticate()` no longer issues a flush prompt after
    showing the sign-in URL/QR/user-code; it builds the token request and polls at once
    (`first_poll` skips the leading sleep). This replaces the previous "Option C hybrid flush"
    which always issued a best-effort `PAM_PROMPT_ECHO_ON` "Press Enter" prompt.
  - **New `[prompt] require_keypress` boolean (default `false`)** replaces the removed `show_countdown`
    in the config struct/bitfield/parse branch and in `init_config_defaults()`. When `true`, a single
    best-effort `PAM_PROMPT_ECHO_ON` "Press [Enter] to begin..." prompt is issued *before* polling;
    the keystroke is ignored, but the round-trip flushes the buffered PAM_TEXT_INFO to OpenSSH
    keyboard-interactive clients and acts as a sync barrier. A `PAM_ABORT` still cancels; other
    non-success results log and continue.
  - **Removed `show_countdown` everywhere:** `format_time_remaining()` + `render_countdown_line()`
    (and their `pam_sm_authenticate` Step-4c start + inter-poll repaint + trailing `PAM_TEXT_INFO "\n"`
    cleanup), the `COUNTDOWN_TICK_SECONDS` macro, the `countdown_buf/width/shown` locals, and the
    CMocka tests `test_format_time_remaining` / `test_render_countdown_line` /
    `test_parse_config_file_show_countdown`. `expires_in` is KEPT (it still bounds `device_deadline`,
    the monotonic poll deadline, capped by `max_poll_seconds`) — only the on-screen timer was dropped.
    The inter-poll sleep is now a single `clock_nanosleep` of the full `interval` (no slicing).
  - Updated shipped `config/pam_oidc_device.conf`, `README.md` (feature bullet + Quickstart), and
    `CHANGELOG.md` [Unreleased] to match.
- **Gotchas & Lessons:**
  - **CHANGELOG drift:** the [Unreleased] bullets described a "non-blocking" state the actual
    working tree (HEAD `b9de98c`) did NOT have — the blocking flush prompt was still present. Always
    diff against the *actual* source, not the changelog narrative, when planning a change.
  - `test_parse_config_file_full_sections` now asserts `require_keypress = yes` +
    `assert_int_equal(cfg.require_keypress, 1)`; the dedicated
    `test_parse_config_file_require_keypress` mirrors the old countdown test (accepted forms / absent
    default / invalid value / duplicate key).
  - The two removed helpers were PUBLIC (declared in `include/pam_oidc_device.h`, reachable by the
    test TU), so their tests were the only external references; grep `render_countdown_line` /
    `format_time_remaining` / `show_countdown` to confirm no stragglers.
- **Verification:** LOCAL (macOS) only — edits applied to `src/`, `include/`, `tests/`, config + docs.
  Native PAM build not possible on macOS. STILL REQUIRED: Linux gates / CI — `make lint`,
  `make CC=gcc && make test CC=gcc`, `make CC=clang && make test CC=clang`,
  `make test-sanitize CC=clang`, and `make rpm` (EL8/EL9/EL10). Not yet run in a Linux container here.

### 2026-11-08 — Hybrid flush strategy for reliable OpenSSH URL display; removed PAM-API-conflicting `pam_prompt` helper

- **Task:** Make the sign-in URL / QR / user code reliably appear on the terminal over OpenSSH's
  keyboard-interactive PAM (which can buffer `PAM_TEXT_INFO` until a subsequent prompt forces a
  round-trip), and remove a static helper that shadowed the real PAM API.
- **Decisions & Rationale:**
  - Added a single **best-effort `PAM_PROMPT_ECHO_ON` flush prompt** ("Press Enter to continue...")
    in `pam_sm_authenticate()` *after* the QR/URL/user-code (+ optional `[prompt] show_countdown`
    line) and *before* the token-poll loop — `src/pam_module.c` "Step 4d (hybrid flush, Option C)".
    The keystroke is intentionally ignored (the device-code flow is already in progress); polling
    proceeds on any non-`PAM_SUCCESS` result, and only a user `PAM_ABORT` cancels (returns
    `PAM_ABORT`).
  - **Removed the static `pam_prompt()` helper** defined in `pam_module.c`; it shadowed PAM's own
    `pam_prompt` from `security/pam_ap.h`. All call sites now use the native PAM function directly.
- **Gotchas & Lessons:**
  - A local function named after a PAM API symbol (`pam_prompt`, …) **collides with / silently
    shadows the real libpam API** — the "helper" never actually called PAM. Never define local
    functions with PAM API names (see the new Standing Invariant).
  - **clang-format version skew:** CI runs `clang-format` **18.1.3** (apt, `ubuntu:24.04`); a local
    Homebrew `clang-format` (19.x) formats the multi-line `pam_oauth_log(...)` continuation
    differently, so `clang-format --dry-run --Werror` fails on a logically-correct line. Re-format
    with clang-format 18 (see the existing "pinned 18.x" invariant) so the local result predicts CI.
    Only `src/pam_module.c` needed re-flowing (`git diff --stat`).
- **Verification:** Verified in an `ubuntu:24.04` Docker container mirroring CI: `make CC=gcc` and
  `make CC=clang` build clean (zero warnings) with all 54 CMocka tests passing; `make test-sanitize
  CC=clang` passes 54 tests under ASan/UBSan/LSan; `make lint` passes (clang-format 18 clean,
  clang-tidy clean on `src/*.c`, cppcheck clean; flawfinder skipped — not installed). **Still
  requires CI / live:** `make rpm` on EL8/EL9/EL10 (not runnable in the Ubuntu container),
  flawfinder on a host that has it, and a live OpenSSH keyboard-interactive login to confirm the
  flush prompt actually surfaces the URL.
- **Follow-ups:** Live OpenSSH end-to-end test (URL visible for the whole polling window);
  `CHANGELOG.md` [Unreleased] updated this session to document the hybrid flush and reconcile the
  "Non-blocking sign-in prompt" wording.

### 2026-11-08 — Root-caused the persistent "Press [Enter]" prompt; updated shipped config templates

- **Task:** Live SSH logins still showed a "Press [Enter]" prompt and still blocked on the Enter key,
  even though the `src/pam_module.c` Enter-gate had been removed in a prior session.
- **Decisions & Rationale:** The C code was already correct/non-blocking (prompt delivered via
  non-blocking `PAM_TEXT_INFO`; no `PAM_PROMPT_ECHO_ON`/`user_resp`/`pam_get_authtok` remain), so the
  stale prompt was NOT in the source. Two root causes: (1) `render_prompt_message()` only uses the
  built-in default when `cfg.init_message` is empty — every shipped config SETS `init_message`, and
  its templates (`config/pam_oidc_device.conf` + the three `examples/*.conf`) still ended with a
  "Press [Enter] …" line; (2) the deployed host ran a STALE `.so` (old blocking build) — the observed
  text "Press [Enter] after authenticating in your browser…" matched `config/pam_oidc_device.conf`
  line-for-line. Updated all four `init_message` templates to "Waiting for your approval; this session
  completes automatically once you sign in." and noted it in `CHANGELOG.md`.
- **Gotchas & Lessons:** The RPM ships the config as `%config(noreplace)` (spec) and `make install`
  writes the config ONLY when absent (`if [ ! -f … ]` in the Makefile install target). So updating the
  package never clobbers an existing `/etc/pam_oidc_device.conf` (new one lands as `…conf.rpmnew`).
  Any prompt-text change must land in BOTH the `src/pam_module.c` default AND the shipped config
  templates, and on the host requires a `.so` rebuild + manual config replacement.
- **Verification:** Verified locally via `grep` — no `Press [Enter]` in any `.conf`; new wording present
  in all four templates; source free of blocking prompt APIs. Config/doc-only change this session (no
  `src/*.c` touched), so the previously-verified lint/gcc+clang/test-sanitize/RPM gates for the C code
  are unaffected. The on-host fix (rebuild `.so` from current source + replace `/etc/pam_oidc_device.conf`)
  must be done on a Linux/EL host and cannot be verified from this macOS host.
- **Follow-ups / Open Items:** If blocking persists after a `.so` rebuild, the running `.so` is not the
  new build; confirm the host actually picked up the rebuilt module and the updated config.

### 2026-11-09 — v0.2.0 release finalization: version consistency, README/changelog alignment
### 2026-11-09 — v0.2.0 release finalization: version consistency, README/changelog alignment

- **Task:** Finalize the 0.2.0 release: bring every version source to `0.2.0`, align the README
  with the shipped `[prompt]`/`[qr]` features, and close out the changelog.
- **Decisions & Rationale:** Set `Makefile` (`VERSION`), `packaging/pam_oidc_device.spec`
  (`%global mod_version`), `packaging/gen-changelog.py` (`default_ver`), and `.agents/context.md`
  to `0.2.0` to match `include/metadata.h` (already `0.2.0` at `de058fb`), so no two source files
  disagree on the version. Promoted the `CHANGELOG.md` `[unreleased - targeted for 0.2.0]` header to
  `## [0.2.0] - 2026-11-09` (the accumulated unreleased Features/Security/Misc *are* the 0.2.0
  release; the historical `0.1.0` entries were left untouched). README: added Key-Features bullets
  for the QR sign-in and on-screen expiry countdown, added `[prompt]`/`[qr]` to the Quickstart
  config example, and bumped the example RPM filename to `0.2.0`.
- **Gotchas & Lessons:** `AGENTS.md` is a *symlink* to `.agents/context.md`, so a "missing" AGENTS.md
  version line was really already updated via `context.md`. In this environment the file-reader
  tool served **stale pre-`de058fb` snapshots** (it showed `metadata.h` at `0.1.0` and an older
  README/memory.md); ground truth had to come from `git show HEAD:<file>` / `grep` / `sed`. When a
  read and `git` disagree, trust `git`.
- **Verification:** Version-string consistency confirmed by `grep` across all source files and
  `git diff` (each version file is a clean single-line bump). README/config content cross-checked
  against `src/config.c` (`[prompt]`: `init_message`, `show_countdown`; `[qr]`: `enabled`, `style`,
  `block_char`). These are doc/packaging-only changes (no `src/` code touched), so they do not
  themselves require the Linux build/test gates; CI's `lint.yml`/`build.yml` still run on push.
- **Follow-ups / Open Items:** No dedicated `docs/` pages exist yet for QR rendering or the expiry
  countdown (the README documents them in Quickstart `Key Features` + config example instead);
  consider adding `docs/qr-terminal.md` / `docs/prompt-countdown.md` deep-dives and wiring them into
  the "Detailed Documentation" table. Confirm the release date/tag with maintainers.

### 2026-11-08 — RFC 8628 on-screen expiry countdown (`[prompt] show_countdown`)
- **Task:** Feature request: visually show remaining device-code expiry on the SSH
  terminal, optionally configured, updating every few seconds IN PLACE (no new line per
  update) — RFC 8628 encourages client-side countdowns from `expires_in`.
- **Decisions & Rationale:**
  - New `[prompt]` boolean key `show_countdown` (default `false`), parsed via `parse_bool`
    with duplicate-key tracking like every other key.
  - Line format `\rCode expires in MM:SS` (`H:MM:SS` ≥ 1 h), rendered by new public helpers
    `format_time_remaining()` / `render_countdown_line()` in `src/pam_module.c` (public so
    CMocka can reach them — the test TU links the .o's, not the .c). Module-static template
    + local time only → no provider/user data, so no `is_safe_terminal_string` needed.
  - In-place repaint: `\r` prefix + space padding to the first render's width (fixed for the
    session because remaining only decreases and MM:SS↔H:MM:SS can't widen).
  - Refresh cadence: the inter-poll sleep is sliced into `COUNTDOWN_TICK_SECONDS` (5 s)
    `clock_nanosleep` chunks that repaint after each wake; the HTTP poll still happens once
    per provider `interval`, so no extra load. When disabled, it's a single sleep exactly as
    before (chunk == interval).
  - Initial paint right after the main prompt (Step 4c); `PAM_ABORT` on interrupted
    conversation aborts; other display failures are non-fatal (informational line).
  - A single terminating `\n` (PAM_TEXT_INFO) is emitted after the poll loop when the
    countdown was shown, so later PAM messages start on a fresh line.
  - Remaining time is recomputed from the monotonic `device_deadline` (never wall clock);
    clamped to [0, 359999].
- **Gotchas & Lessons:**
  - Trailing-space assertions are a footgun: the test literal must have exactly 2 spaces to
    match width 24 ("\rCode expires in 00:45  ") — first container run failed
    `test_render_countdown_line` because the literal had 3 spaces; verify such lines with
    `od -c`, not by eyeballing.
  - Stale `src/*.o` in the tree were packaged into the local RPM tarball → `%check` linked
    Ubuntu-clang objects under EL9 gcc (`__isoc23_strtol` undefined). `make clean` +
    `rm -rf rpmbuild` before the rpm gate; base-commit worktree proved it environmental.
  - macOS ASan binaries built with the local toolchain hang at startup (ld dylib-version
    mismatch warning) — don't use ASan for local macOS smoke checks; the Linux sanitizer
    gate is authoritative.
- **Verification (all in `ubuntu:24.04` / `rockylinux/rockylinux:9` aarch64 containers
  mirroring CI; native macOS PAM build is not possible):**
  - `make CC=gcc` + `make test CC=gcc` → 54/54 PASS (3 new tests:
    `test_parse_config_file_show_countdown`, `test_format_time_remaining`,
    `test_render_countdown_line`; `test_parse_config_file_full_sections` extended).
  - `make CC=clang` + `make test CC=clang` → 54/54 PASS.
  - `clang-tidy src/*.c -- -Iinclude -D_GNU_SOURCE` clean; `clang-format --dry-run
    --Werror src/*.c include/*.h tests/*.c` clean; cppcheck + flawfinder clean.
  - `make test-sanitize CC=clang` → 54/54 PASS under ASan/UBSan/LSan.
  - EL9 `make rpm` (incl. `%check`) + `dnf localinstall` → `.so` + `.conf` verified.
  - **Still CI-only:** EL8 + EL10 rpm matrix, ubuntu-latest (x86_64) lint/build jobs,
    and real-terminal behavior of the `\r` repaint under an actual sshd session (byte-level
    behavior is unit-tested; PTY rendering itself is not).
- **Follow-ups / Open Items:** nothing blocking. Possible future work: configurable
  countdown refresh period, alternate wording, or a progress-bar style — keep any change
  to the line format in sync with `test_render_countdown_line`.

### 2026-11-08 — CI `zbarimg` PNG rejection → PGM switch; found & fixed vertical-raster truncation bug

### 2026-11-08 — CI `zbarimg` PNG rejection → PGM switch; found & fixed vertical-raster truncation bug
- **Task:** CI (ubuntu-latest, `zbar-tools`) failed `test_qr_scan_roundtrip`:
  `ERROR: Not enough image data … @ error/png.c/MagickPNGErrorHandler` — CI's
  zbarimg reads images through ImageMagick, whose strict PNG decoder rejected
  the hand-rolled PNG. The local macOS "zbarimg" (a zxing-cpp/PIL shim) had
  passed, because **PIL silently zero-pads truncated images** — masking the
  real bug.
- **Decisions & Rationale:** Root cause was NOT the PNG format:
  `tests/qr_scan/art2png.py` expanded pixel columns by `px_per_module` but
  appended **one** pixel row per module row, so the raster carried only
  1/px_per_module of the declared scanline bytes (e.g. 41 of 123 rows at
  scale 3). Fixed by repeating each expanded row `px_per_module` times
  vertically (`pixel_rows.extend([bytes(pixel)] * px_per_module)`). The
  machine-scanned leg now writes **P5 PGM** (`.pgm` out-extension in
  `art2png.py`; trivial header+raw-bytes writer, no zlib/chunk/CRC) instead of
  PNG: it decodes under any zbarimg image backend (ImageMagick's native PGM
  coder or libzbar's built-in PPM/PGM reader). PNG output remains available
  for the human/phone-camera leg. Updated `test_qr_scan_roundtrip`
  (`pgm_path`, `.pgm`) and the `qr-scan-audit` job (PGM decode) to match.
- **Gotchas & Lessons:** A test shim that is *more lenient* than the real
  tool can certify broken output — PIL's zero-padding made a structurally
  truncated image decode "successfully" locally while every strict decoder
  (ImageMagick/libpng, PIL's own strict PPM path) rejects it. When validating
  image rasters, check the full decoded data (size + corner pixels + warnings),
  not just that the payload decodes.
- **Verification:** Locally (macOS): regenerated scale-3 art from the
  non-PAM harness dumps; `art2png.py` now emits byte-exact rasters — PIL
  strict-verify of PGM/PNG with 0 warnings and correct 123×123 dims;
  independent zxing-cpp decode of PGM (UTF-8 + ASCII art) and PNG all return
  the exact URI; clang-format clean (CI scope); workflow YAML parses; py
  syntax OK. The C edits are mechanical (param rename, `.pgm` extension).
  **Still requires Linux/CI:** `make test CC=gcc` / `CC=clang` with
  `zbar-tools` (compile-matrix), `make test-sanitize CC=clang`, and the
  `qr-scan-audit` zbarimg decode — pushed for CI verification.
- **Follow-ups:** Watch `wglick/qr-terminal` CI: `qr-scan-audit` must show
  zbarimg recovering the URI from PGM; manual phone-camera scan of the
  published scale-1 art in the job summary.

### 2026-11-08 — QR vendor provenance + upstream drift audit; independent-scanner decode gate
- **Task:** Implement two follow-up recommendations on `wglick/qr-terminal`: (1) record
  provenance for the vendored Nayuki qrcodegen and add a periodic check against upstream
  so "frozen" never becomes "abandoned"; (2) verify the rendered terminal QR through
  independent scanners (zbarimg in CI; phone camera manually).
- **Decisions & Rationale:**
  - Provenance is triple-locked in `third_party/qrcodegen/`: `vendor-provenance.txt`
    (machine-readable: upstream pins — qrcodegen.c @ 8329a7108fc2… (2024-09-01),
    qrcodegen.h @ f3705873ab6c… (2022-01-08), pinned_at, local SHA-256s, patch name),
    `AUTHORS` (human attribution, MIT, deviation list, re-vendoring procedure), and
    `local-deviations.patch` (the only semantic deviations: `#pragma once`→include
    guard, `QRCODEGEN_TEST` block→`#define testable static`, include order). Verified
    token-equivalence of (pinned upstream + patch) == tree.
  - `scripts/check_qrcodegen_upstream.sh` (gated by new `.github/workflows/vendor-audit.yml`:
    monthly cron 1st 06:00 UTC, workflow_dispatch, PRs touching `third_party/**`):
    (a) local SHA-256 integrity vs. provenance file; (b) fetch upstream AT THE PINS,
    `git apply -p3` the deviation patch (git init in mktemp dir), compare
    token-normalized content; (c) GitHub API freshness — newest commit touching each
    upstream path vs. pin; exit 2 (job failure) when upstream advanced, with the
    since-pin commit list; 403/429 API responses degrade to a warning only.
  - The vendored copy is NOT byte-identical to upstream (clang-formatted at vendor
    time); the earlier "unmodified" commit framing is superseded by the patch +
    token-equivalence mechanism.
  - Scanner gate: `tests/qr_scan/art2png.py` (stdlib-only PNG writer; UTF-8 half-block
    lines each cover 2 module rows with NO vertical repetition, ASCII art lines are
    repeated `scale` times vertically; output pixel scale is a separate
    PX_PER_MODULE arg) and `tests/qr_scan/qr_render_check.c` (production-path harness,
    also prints scale-1 ASCII art to stdout for phone scans). New CMocka
    `test_qr_scan_roundtrip`: renders BOTH styles via qr_render_verification_code at
    scale 3, rasterizes, requires `zbarimg --quiet --raw` to return the exact complete
    URI; skips cleanly when zbarimg/python3 are absent (rpm %check container).
  - `build.yml`: `zbar-tools` added to compile-matrix + sanitize-test apt lines (the
    round trip now runs under gcc, clang, and ASan/UBSan/LSan); new `qr-scan-audit`
    job (gcc + zbar-tools + PAM/curl/json-c headers for the harness build) decodes
    both styles and appends the scale-1 ASCII art to the job step summary for
    phone-camera verification.
  - `packaging/pam_oidc_device.spec` now installs `third_party/qrcodegen/AUTHORS` to
    `%{_docdir}/%{name}/third_party/` and lists it under `%license`.
- **Gotchas & Lessons:**
  - In terminal QR art the TRAILING all-space lines are the bottom quiet zone — do not
    strip trailing blank lines when rasterizing (first attempt dropped the bottom 4
    modules; the quiet-zone guard caught it).
  - art2png detects the renderer's art scale from the quiet-zone width: 4*scale light
    lines (ASCII, vertical repetition) or 4*scale leading spaces on the first glyph
    line (UTF-8, horizontal-only repetition) — then downsamples and enforces a clean
    4-module quiet zone + square grid at module resolution.
  - zbarimg is unavailable on this macOS box (no Homebrew): validate the pipeline with
    zxing-cpp in a throwaway venv (/tmp/qrvenv + PIL + numpy), and exercise the REAL C
    test path (popen/exit-code contract, temp files, header stripping) with a
    `/tmp/fakebin/zbarimg` shim that emulates zbarimg's stdout/exit-code semantics over
    ZXing.
  - Stub-cmocka local builds additionally need `-Wno-string-conversion` (string-literal
    quirk in the stub assert macros) and `-include build/verify/linux_shims.h`
    (clock_nanosleep/TIMER_ABSTIME absent on macOS); both are local-only artifacts.
- **Verification:** LOCAL (macOS, stub-based): drift script passes end-to-end
  (integrity, pinned fetch, token equivalence, freshness) and correctly fails on a
  tampered sandbox copy; both terminal arts rasterize to 123x123 px (41x41 modules)
  and decode to the exact URI under ZXing; all 6 QR CMocka tests pass —
  test_qr_scan_roundtrip SKIPS without zbarimg and PASSES under the ZXing shim;
  `clang-format --dry-run --Werror src/*.c include/*.h tests/*.c` clean; harness +
  test_suite.c compile clean under the full strict warning set; both workflow YAMLs
  parse. STILL REQUIRED on Linux/CI: `make lint`, gcc+clang `make test` (round trip now
  live), `make test-sanitize CC=clang`, EL8/9/10 `make rpm`, plus the new
  `qr-scan-audit` and `vendor-audit` jobs.
- **Follow-ups / Open Items:** push the two new commits to `wglick/qr-terminal`; watch
  the first `qr-scan-audit` + `vendor-audit` runs; optionally scan the published
  scale-1 art with a phone camera for the real-conditions leg.

### 2026-11-08 — Terminal QR rendering wrap-up: stub fidelity, vendored-code placement, gate warnings
- **Task:** Final pass on the QR terminal-rendering branch (`wglick/qr-terminal`): make the
  macOS verification stubs faithful to the real libraries, resolve every remaining
  `-Wconversion`/clang-tidy gate failure in project code, and get the vendored QR encoder
  out of the CI clang-tidy scope.
- **Decisions & Rationale:**
  - Verified real json-c signatures against upstream `json_object.h`/`json_tokener.h`/
    `json_types.h`: read accessors take `const struct json_object *`, **but**
    `json_object_put(struct json_object *)` (returns `int`) and
    `json_object_get_string(struct json_object *)` take **non-const**;
    `json_object_array_get_idx` takes `int`; `get_int`→`int32_t`, `get_int64`→`int64_t`.
    `build/verify/stubs/json-c/json.h` + `stub_runtime.c` now mirror this exactly; all
    module call sites already pass non-const locals, so no const-removal was needed in `src/`.
  - Verified real libcurl: the slist API is `struct curl_slist *` (there is **no**
    `curl_slist` typedef) — the old stub invented one; fixed the stub, module code was right.
  - Moved the vendored Nayuki encoder to `third_party/qrcodegen/{qrcodegen.c,qrcodegen.h}`
    with a local `.clang-tidy` (`Checks: ''`), a new Makefile pattern rule, updated
    `OBJS`/sanitize/test-sanitize source lists, `clean`, and the rpm tarball file list
    (added `third_party`). Reason: CI clang-tidy gates `src/*.c` with
    `WarningsAsErrors: '*'` and the unmodified third-party file produced ~100 findings.
  - `pkce.c`: `B64URL_ALPHABET[64]` → `[65]` (64 chars + NUL) — unterminated-string
    initializer warning.
  - Four `json_object_array_get_idx()` call sites (http.c discovery probe,
    `secure_zero_json_tree`, identity group loop, jwt aud loop) now cast the `size_t`
    loop index to `int` to match the real json-c parameter type under `-Wconversion`.
  - Fixed clang-tidy gate failures in project code: `readability-math-missing-parentheses`
    in `QR_MATRIX_BYTES_MAX` (`include/pam_oidc_device.h`), `QR_LINE_BUF_MAX` and
    `size + 2 * QR_QUIET_ZONE` (`src/qr.c`); `readability-uppercase-literal-suffix`
    (`0x21U`/`0x7EU`) in `src/config.c` + `src/qr.c`.
  - Stub `json_object_object_foreachC` now assigns `iter.key/iter.val` up front (the real
    macro assigns them each iteration) to kill a clang-analyzer uninitialized-value
    false positive on `secure_zero_json_tree`.
  - Stub `cmocka.h` assert macros use a `_cm_norm()` helper (string literals in boolean
    context triggered `-Wstring-conversion`); stub `EVP_DigestInit_ex`/`RAND_bytes`
    signatures match the vendored OpenSSL 1.1-era headers in `build/verify/inc`.
- **Gotchas & Lessons:**
  - `build/verify` stubs are only as good as their fidelity to the *actual* library
    headers — a stub typedef/const mismatch creates phantom warnings (or hides real ones).
    Always diff against upstream headers before trusting a clean stub build.
  - Vendor third-party C under `third_party/`, never in `src/`: the clang-tidy/cpplint
    gates are scoped to `src/*.c` precisely so project code stays strictly linted.
- **Verification:** LOCAL (macOS, stub-based — NOT the Linux gates): all 8 project TUs +
  vendored qrcodegen compile clean under
  `-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wformat=2 -Wformat-security -O2 -Werror`;
  `clang-format --dry-run --Werror src/*.c include/*.h tests/*.c` clean; local clang-tidy
  proxy over `src/*.c` (stub includes) reports zero errors; QR-filtered CMocka run passes
  5/5 (config parsing, matrix render, URI encode, verification-code render, UTF-8 golden).
  STILL REQUIRED on Linux: `make lint`, `make CC=gcc`/`make CC=clang` + `make test` for
  both compilers, `make test-sanitize CC=clang`, and the EL8/EL9/EL10 `make rpm` job.
- **Follow-ups / Open Items:** push `wglick/qr-terminal` so the authoritative CI gates run;
  no open code items.

### 2026-11-07 — CI clang-format gate: anonymous fnptr type-id in `va_arg` (version skew fix)
- **Task:** CI `formatting` job failed `clang-format --dry-run --Werror` at `tests/test_suite.c:93`
  (`va_arg(args, size_t (*)(void *, size_t, size_t, void *))` — the C1 fake-transport capture).
- **Decisions & Rationale:** Local clang-format 19.1.7 (MacPorts) *accepts* that line, but CI
  (Ubuntu 24.04 `apt-get install clang-format`) runs **clang-format 18.1.x**, which *rejects* it —
  and the two versions **disagree in opposite directions** on spacing: 18 wants `size_t(*)(`,
  19 wants `size_t (*(`. Reformatting to satisfy one would fail the other, so the code was made
  version-neutral instead: a named typedef `typedef size_t (*test_write_cb)(void *ptr,
  size_t size, size_t nmemb, void *userdata);` (libcurl's `curl_write_callback` signature),
  `g_fake_write_cb` redeclared as `static test_write_cb`, and the capture reduced to
  `va_arg(args, test_write_cb)`. No anonymous function-pointer type-id remains in the CI scope,
  so neither clang-format version has anything to reformat.
- **Gotchas & Lessons:**
  - The local 19.1.7 green check was *false assurance* — local and CI clang-format differ by a
    major version and can disagree on the same line. To reproduce CI exactly, install
    `clang-format==18.1.8` in a throwaway venv (`python3 -m venv /tmp/cf18 && /tmp/cf18/bin/pip
    install clang-format==18.1.8`) and gate with **both** binaries before pushing.
  - Avoid anonymous function-pointer type-ids (in `va_arg`, casts, or declarations) inside the
    clang-format CI scope (`src/*.c include/*.h tests/*.c`); prefer named typedefs.
- **Verification:**
  - LOCAL (macOS): `clang-format --dry-run --Werror src/*.c include/*.h tests/*.c` green under
    **both** 18.1.8 (CI parity) and 19.1.7; `make -s lint` green; isolated strict-flag harness
    (`cc` + `clang`, `-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wformat=2
    -Wformat-security -O2 -g`, zero warnings) replicating the `va_arg` capture/invoke round-trip —
    PASS on both.
  - NOT RUN: full CMocka suite / `make test-sanitize CC=clang` / `make rpm` (no libpam/cmocka
    here). The pushed branch must still pass the entire Linux/CI gate loop.
- **Follow-ups / Open Items:**
  - Push `wglick/review` → confirm `lint.yml` `formatting` now passes; remaining gates
    (compile-matrix, sanitize-test, rpm-build) still pending in CI.

### 2026-11-07 — Review remediation: A1–A5 + B1–B4 + C1 (discovery_probe_pkce tests)
- **Task:** Implement the follow-up fixes from the code/docs review: A1 (`http_request` left `resp` uninitialized on early-exit paths), A2 (`req_timeout_ms` could be 0/negative at the deadline boundary; cURL treats `CURLOPT_TIMEOUT_MS=0` as "no timeout"), A3 (locale-dependent `isalnum()` in `is_safe_user_code`), A4 (`user_resp` scrub omitted the terminating NUL), A5 (device/token form-field key/value arrays sized exactly at capacity; a sixth parameter would silently overflow the stack arrays), B1–B4 (README missing `openssl-devel`; CHANGELOG self-contradiction on `is_safe_terminal_string`; CONTRIBUTING gate loop drifted from `AGENTS.md` §3; README missing PKCE feature bullet), C1 (no tests for `discovery_probe_pkce`).
- **Decisions & Rationale:**
  - **A1:** moved `memset(resp, 0, sizeof(http_response_t))` to the TOP of `http_request()` (right after arg validation, before global-init/handle/setopt failure paths) and documented the zero-init contract on the `resp` `@param`; also zero-init `resp` locally in `discovery_probe_pkce` (`http_response_t resp = {0};`) as belt-and-suspenders. This closes the UB on the fail-safe path itself (probe read/freed a garbage `body`).
  - **A2:** at the poll-loop deadline math, `if (remain_ms <= 0L) break;` — the loop-top monotonic check is ns-precise but the whole-second difference can be 0 at the boundary; breaking is stricter than clamping and never fires a request past the RFC 8628 deadline.
  - **C1 fake transport:** extended the test binary's weak-override seam — new weak `curl_easy_getinfo` (returns `g_fake_curl_status_code` for `CURLINFO_RESPONSE_CODE`), `curl_easy_perform` now returns `g_fake_curl_perform_rc` and invokes the WRITEFUNCTION/WRITEDATA pair captured by the weak `curl_easy_setopt` with `g_fake_curl_body`. No real transfers ever occur; `reset_fake_curl_transport()` isolates state. 5 new tests: non-200/no-status fail-safe, cURL-error fail-safe, non-JSON/scalar-document fail-safe, three-way support matrix (S256+dev-ep → 1; S256-only → 0; no-S256 → 0), NULL-arg rejection.
  - **A3:** byte-wise ASCII ranges replace `isalnum()` in `is_safe_user_code()` (matches the other terminal-safety helpers; locale can no longer widen the accepted set).
  - **A5:** added `DEVICE_FORM_MAX_FIELDS`/`TOKEN_FORM_MAX_FIELDS` (both 5, with a comment documenting exactly which params fill each table) and a `static int form_field_append(keys, vals, *count, capacity, key, val)` helper in `pam_module.c` that returns -1 when the table is full. All `d_keys/d_vals` and `t_keys/t_vals` appends in `pam_sm_authenticate()` now go through it; a non-zero accumulated append rc logs an error and returns `PAM_BUF_ERR` at `goto cleanup` instead of silently overflowing. The `static` helper is unreachable from `tests/test_suite.c` (linked against module objects), so it was verified with an isolated strict-flag harness rather than a CMocka test.
- **Gotchas & Lessons:**
  - `tests/test_suite.c` previously had only two curl overrides (setopt/perform); `resp.status_code` in tests came from the REAL `curl_easy_getinfo` on a no-transfer handle (i.e. 0). Any test asserting 200 behavior now needs the new `g_fake_curl_status_code` seam. `CURL_DISABLE_TYPECHECK` at the top of that TU must stay (typecheck-gcc.h macro collision under real GCC) and the TU must still never *call* `curl_easy_setopt`/`curl_easy_getinfo` directly.
  - Context summaries from prior sessions can carry stale/hallucinated code quotes (this session's summary quoted a `pkce_code_verifier[5]` array that does not exist; current code already uses `PKCE_VERIFIER_LEN + 1`). Always re-verify against the tree before editing.
- **Verification:**
  - LOCAL (macOS): `make lint` green (clang-format `--dry-run --Werror` at exact CI scope; clang-tidy/cppcheck/flawfinder skipped with notices — no PAM headers/tools); isolated strict-flag harnesses (gcc + clang, `-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wformat=2 -Wformat-security -O2 -g`, zero warnings) compiled the verbatim new fake-transport section, the new `is_safe_user_code`, and the new `form_field_append()` (fill-to-capacity, overflow rejection, repeat-overflow, and empty-table cases — all passing). No base64url fixtures were added (plain JSON strings only).
  - NOT RUN: `make CC=gcc/clang` + `make test`, `make test-sanitize CC=clang`, `make rpm` (no libpam/cmocka or container runtime on this host). STILL REQUIRED: full Linux/CI gate loop before merge.
- **Follow-ups / Open Items:**
  - Push `wglick/review` (or open a PR) to run `lint.yml` + `build.yml` (compile-matrix, sanitize-test, rpm-build) in CI.

### 2026-11-07 — PKCE auto-detection via provider discovery metadata + provider-support docs
- **Task:** Document how to determine device-flow PKCE support per provider; set `use_pkce` in the example configs; add a live discovery check that gates/enables PKCE and logs a suggestion.
- **Decisions & Rationale:**
  - **Research (verified live 2026-11):** No standard OIDC/OAuth discovery parameter advertises
    device-flow PKCE. `code_challenge_methods_supported` (present on CILogon, ABSENT from
    Microsoft's v2.0 `/.well-known/openid-configuration`) describes the auth-code flow only →
    treated as a heuristic hint, documented as such. Keycloak's device flow supports PKCE
    (issue keycloak/keycloak#13244, mid-2022). Entra ID's device-code reference does not
    document `code_challenge`. Unregistered-client probes against MS/CILogon are inconclusive
    (client validated before parameters) — the definitive test needs a *registered* test
    client; documented that gotcha in examples/README.md.
  - **`use_pkce` is now tri-state:** 0 off (default), 1 on, 2 "auto" (parsed by new
    `parse_pkce_mode()` in `src/config.c` next to `parse_bool`). New optional `[oauth]` key
    `discovery_endpoint[512]` (HTTPS-validated like the other endpoints; `seen`-flag
    duplicate detection). Load-time validation: `use_pkce = auto` without
    `discovery_endpoint` → config load fails (fail fast). Load-time advisories: explicit
    `true` logs a one-time "confirm provider support" INFO; `discovery_endpoint` set with
    non-auto `use_pkce` logs "has no effect" INFO.
  - **Probe:** `discovery_probe_pkce()` in `src/http.c` (kept the Makefile `OBJS` untouched
    by reusing http.c rather than a new TU): GET, 5000 ms cap, via the existing
    `http_request()` (TLS-verified, HTTPS-only); decision = enable PKCE iff
    `discovery_json_advertises_s256()` (pure helper, exported for tests; exact case-sensitive
    "S256" string match inside a string array) AND a `device_authorization_endpoint` string
    exists. Any transport/HTTP/JSON failure → -1, fail-safe off; discovery outage can never
    block logins. Every decision logged with rationale (failures at LOGLEVEL_ERROR threshold /
    LOG_WARNING; decisions at LOGLEVEL_INFO).
  - **Flow wiring (`src/pam_module.c`):** `int pkce_active = cfg.use_pkce;` resolved after
    `verify_user_access()` (denied accounts never trigger a probe) and before PKCE material
    generation; the three former `if (cfg.use_pkce)` sites now use `pkce_active`. Also fixed
    the macOS-flagged sign-conversion at the token-length read:
    `(size_t)json_object_get_string_len(j_acc)`.
  - **Examples/docs:** `keycloak.conf` sets `use_pkce = true`; `entra_id.conf` and
    `cilogon.conf` keep `#use_pkce = false` with verify-first comments; `examples/README.md`
    gained "Does Your Provider Support PKCE with the Device Flow?" (why discovery can't
    answer it, vendor-docs + live test-client curl probe procedure, `auto` semantics,
    per-archetype recommendation table) plus a new metadata-mapping table row. Threat-model
    §7 and the shipped `config/pam_oidc_device.conf` comments updated; CHANGELOG [Unreleased]
    gained a Features entry.
- **Gotchas & Lessons:** `json_object_get_string_len()` returns `int` — cast explicitly when
  assigning to `size_t` under `-Wconversion`. Discovery probes must be fail-safe-off: an
  IdP metadata outage mid-login must degrade to plain device flow, never `PAM_AUTH_ERR`.
  Web research here: duckduckgo/bing scrape endpoints are bot-gated; direct vendor doc URLs +
  live `curl` of real discovery documents + GitHub API searches are the reliable path.
- **Verification:** clang-format clean locally; all 6 modules compile warning-free under the
  strict flag set + `-fsanitize=undefined` via the /tmp/pam_san PAM-stub harness; full CMocka
  suite passes under UBSan, **40/40 (5 new tests: pkce_auto, auto_requires_discovery,
  invalid_discovery_endpoint, duplicate_discovery_endpoint, discovery_json_advertises_s256)**,
  zero diagnostics. NOT yet verified: Linux CI gates (make lint incl. clang-tidy/cppcheck/
  flawfinder, gcc+clang build/test matrix, `make test-sanitize CC=clang`, `make rpm` EL8/9/10)
  — macOS can't run them; push and let CI run.
- **Follow-ups / Open Items:** none for this feature; consider a discovery fetch
  timeout/latency knob if 5 s ever proves too aggressive for air-gapped-ish networks.

### 2026-11-07 — F-3: PKCE (RFC 7636) device-flow extension (config-gated)
- **Task:** Implement F-3 from the threat-model review: extend the RFC 8628 device flow with
  PKCE S256 — config-gated, CSPRNG verifier, scrub on cleanup.
- **Decisions & Rationale:**
  - **Opt-in config gate:** `use_pkce` boolean in the `[oauth]` section (default `false`,
    `parse_bool` + `seen.use_pkce` duplicate detection; `load_config` default block sets 0).
    Opt-in (not opt-out) because providers without device-flow PKCE support will reject the
    device-authorization request, so flipping the default would break existing deployments.
  - **New translation unit `src/pkce.c`:** `pkce_generate_code_verifier()` (48 bytes from
    OpenSSL `RAND_bytes()` -> 64-char unpadded Base64URL, within RFC 7636 s4.2's 43-128 bound;
    raw CSPRNG stack buffer `secure_memzero`'d before return) and
    `pkce_compute_s256_challenge()` (EVP SHA-256 -> 43-char unpadded Base64URL). Shared static
    `base64url_encode_nopad()` helper (standard 3-octet grouping, URL-safe alphabet, no `=`
    padding). Both exported via the public header so the test binary can drive them.
  - **Flow integration (`pam_module.c`):** when `cfg.use_pkce`, step 3a generates the pair
    before the device-authorization POST; `code_challenge` + `code_challenge_method=S256`
    appended to the device POST (`d_keys[5]`), `code_verifier` appended to the token POST
    (`t_keys[5]`). Verifier is never displayed, not in the verification URI, never logged.
    Failure to generate -> `PAM_SERVICE_ERR` + `goto cleanup`.
  - **Secret disposal:** `code_verifier[65]` / `code_challenge[44]` zeroed at declaration and
    `secure_memzero`'d unconditionally at `cleanup` (next to `device_code`); their encoded
    copies die with the already-scrubbed `postfields`/`token_postfields`.
  - **Makefile:** `src/pkce.o` added to `OBJS`; `src/pkce.c` added to the `sanitize` and
    `test-sanitize` source lists (three hardcoded lists — keep them in sync when adding files).
- **Gotchas & Lessons:**
  - RFC 7636 Appendix B known vector now anchors `test_pkce_s256_challenge` (verifier
    `dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk` ->
    challenge `E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM`); cross-checked with Python
    `hashlib`/`base64.urlsafe_b64encode` before trusting it.
  - `tests/test_suite.c` `init_config_defaults()` mirrors `load_config()`'s default block —
    add new int defaults to *both* when they are non-zero.
- **Verification:** clang-format gate clean (exact CI scope). PAM-independent PKCE logic
  compile-checked + executed in an isolated harness under the project's strict warning flags
  (verifier length/alphabet/uniqueness, RFC vector, fail-closed paths all pass). NOT yet run:
  full Linux gates (lint, gcc+clang build/test matrix, `make test-sanitize CC=clang`, rpm)
  — no Docker/PAM headers locally; CI is required.
- **Follow-ups / Open Items:** push the branch and monitor `compile-matrix` +
  `sanitize-test`; on CI green, mark F-3 closed in `docs/threat-model.md` if the review
  process tracks per-finding status there.

### 2026-11-07 — Fix gcc CI parse error in test_suite.c weak curl override
- **Task:** `make test CC=gcc` failed on ubuntu-latest with `error: expected identifier or '('
  before '__extension__'` at `tests/test_suite.c:45` (the weak `curl_easy_setopt` override).
- **Root cause:** libcurl's `<curl/curl.h>` (8.x) includes `typecheck-gcc.h` when compiled
  with a *real* GCC >= 4.3, which `#define`s `curl_easy_setopt`/`curl_easy_getinfo`/
  `curl_multi_setopt`/`curl_share_setopt` as variadic argument type-checking macros built
  from `__extension__` statement-expressions. Naming our weak override therefore expands
  the macro → parse error. Clang masquerades as GCC 4.2 (`__GNUC_MINOR__ < 3`), so the guard
  is false and only the gcc CI job hit it. The stubs predate F-2 (added in `38dcb2f`), so the
  gcc compile-matrix job had been failing since that commit.
- **Fix:** `#define CURL_DISABLE_TYPECHECK` at the top of `tests/test_suite.c` (before the
  project header that pulls in `curl.h`) — the explicit opt-out in curl.h's own guard.
  Safe: the macros are a compile-time argument check only, and the test TU never calls
  `curl_easy_setopt()` directly (only *names* the weak stubs). No `#undef` juggling needed;
  the real function declarations from `<curl/easy.h>` are untouched.
- **Verification:** (local, macOS — no PAM headers, no Docker): clang-format gate clean on the
  CI scope; isolated harness compiled against the *real* curl 8.5.0 headers (Ubuntu 24.04's
  libcurl) under the project's strict warning flags — with and without the define — and
  executed: weak interposition still captures the TLS setopt values, exit 0. Negative control
  reproduced the exact `expected identifier or '('` parse error when the typecheck-style macro
  is active. Still requires: full Linux gates in CI (`make lint`, gcc+clang build/test matrix,
  `make test-sanitize CC=clang`, `make rpm` EL8/9/10).
- **Follow-ups:** push the branch and watch the `compile-matrix` gcc job.

### 2026-11-07 — Security remediations F-2, F-6, F-7, F-8
- **Task:** Implement four security remediations from the threat-model review: F-2 (root
  default-deny), F-6 (EINTR during poll no longer silently resumes), F-7 (documented no-op
  `pam_sm_setcred` rationale), F-8 (full `timeval` deadline comparison).
- **Decisions & Rationale:**
  - F-2: `int allow_root` (0 default) added to `oauth_config_t` next to `enforce_groups`;
    parsed in the `[access]` section of `config.c` via `parse_bool` (accepts true/false,
    yes/no, on/off, 1/0, case-insensitive) with duplicate-key detection (`seen.allow_root`).
    The root gate in `verify_user_access()` runs after the `deny_users` check and *before*
    the `allow_users` check, so listing "root" in `allow_users` alone never grants access —
    root requires explicit `allow_root = true`. Uses `strcmp(pam_user, "root") == 0` rather
    than uid lookup because PAM passes the account name string. `load_config` zeroes the
    struct with `memset`, so the default-deny needs no extra initialization.
  - F-8: `timespec_before()` helper (sec-then-nsec lexicographic compare) replaced both
    `now.tv_sec >= deadline.tv_sec` comparisons in the poll loop.
  - F-6: `clock_nanosleep` `EINTR` now logs at ERROR, cleans up, and returns `PAM_ABORT`
    (`goto cleanup`) — a signal during auth means the caller was interrupted; silently
    resuming could keep blocking longer than the PAM/SSH grace window.
- **Gotchas & Lessons:**
  - `docs/threat-model.md` lists the same four findings (F-2/F-6/F-7/F-8) — keep
    `CHANGELOG.md`/docs in sync when closing them.
  - In `test_verify_user_access`, each block mutates a shared `cfg`; always `memset` a block
    to a clean state before asserting — the new root-allowed block left `allow_root=1` set
    for the subsequent deny_users block and had to be fixed.
- **Verification:** `clang-format -i` + `clang-format --dry-run --Werror src/*.c include/*.h
  tests/*.c` pass locally on macOS (clean, exit 0). Full C gates (lint, gcc+clang build/test
  matrix, `make test-sanitize CC=clang`, rpm) still required on a Linux host/CI.
- **Follow-ups / Open Items:** Run the Linux container gate (AGENTS.md §3) or push for CI
  before merge; confirm no existing deployments relied on root via `allow_users`
  (behavior change, documented under `[Unreleased]` in `CHANGELOG.md`).

### 2026-11-07 — Security-review remediations F-1/F-4/F-5 (TLS enforcement, strict Base64URL, PII log redaction)
- **Task:** Implement three security-review remediations: F-1 add explicit TLS options to
  `http_request()`; F-4 strictly validate the Base64URL alphabet in `base64url_decode()`;
  F-5 redact PII from the DEBUG-level UserInfo log in `pam_sm_authenticate()`.
- **Decisions & Rationale:**
  - **F-1:** `CHECK_SETOPT(CURLOPT_SSL_VERIFYPEER, 1L)`, `CHECK_SETOPT(CURLOPT_SSL_VERIFYHOST, 2L)`,
    and `CHECK_SETOPT(CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2)` (guarded by
    `LIBCURL_VERSION_NUM >= 0x072000`) — defense in depth on top of the HTTPS-only
    `CURLOPT_PROTOCOLS(_STR)` restriction.
  - **F-4:** `base64url_decode()` now rejects any byte outside `[A-Za-z0-9_-]` and any `'='`
    that is not part of a contiguous 1–2 char trailing pad (trailing-pad start is scanned
    first, then a single pass validates the rest). Fail-closed before OpenSSL BIO, which
    historically tolerated such input.
  - **F-5:** DEBUG now logs only the payload byte size and the configured claim-field name;
    the raw UserInfo body is emitted only at `LOGLEVEL_VERBOSE` (troubleshooting level).
  - **F-1 test without a real transfer:** weak definitions of `curl_easy_setopt` /
    `curl_easy_perform` in `tests/test_suite.c` — the executable's own symbols shadow
    libcurl's at dynamic-link time. All setopt calls no-op with `CURLE_OK`; the mock
    captures only the three TLS options, which the new
    `test_http_request_enforces_tls_options` asserts.
- **Gotchas & Lessons:** base64 *of* '+' or '/' is not a literal '+'/'/' in the encoded
  output (`"b/c"` encodes to `Yi9j`); negative test fixtures must use synthetic segments
  containing the literal chars (e.g. `"AAA+AAA"`). cmocka `mock_function` was avoided for
  external-library symbols (uncertain mechanism); a plain `__attribute__((weak))` override
  is deterministic and works on Mach-O (verified locally) — expected to hold on ELF/CI,
  unverified.
- **Verification:** clang-format clean (exact CI scope); `make lint` passed on macOS
  (clang-tidy/cppcheck/flawfinder skipped — headers/tools unavailable on this host);
  isolated strict-flags compile-check + functional run of the new `jwt.c` validation loop
  (all accept/reject cases OK); weak-override shadowing demonstrated against a fake
  dylib. **NOT yet run: full Linux gates (gcc+clang build+test matrix,
  `make test-sanitize CC=clang`, rpm) — no Docker/PAM headers locally; CI is required.**
- **Follow-ups / Open Items:** resolved since — F-2 and F-6/F-8 landed in
  "Security remediations F-2, F-6, F-7, F-8" (same day), F-3 (PKCE, opt-in `use_pkce`)
  landed in "F-3: PKCE (RFC 7636) device-flow extension (config-gated)". No F-items open.

### 2026-11-05 — D2: align AGENTS.md §3 "required gates" with what CI actually runs
- **Task:** AGENTS.md §3 listed gates CI does not run (`make sanitize` presented as a mandatory
  "complementary gate") and under-stated enforced ones (gcc+clang build/test matrix,
  `make test-sanitize CC=clang` specifically, `make rpm` on EL8/9/10 on *every* push/PR). Rewrote
  §3 steps 6–9, both quality-bar paragraphs, and the "mirror CI" container block to name the
  CI-enforced set verbatim; `make sanitize` is now explicitly documented as optional/not-a-CI-gate.
  Also fixed the stale `build.yml` comment claiming "the compile-only `make sanitize` used in the
  matrix" (no such matrix usage exists).
- **Decisions & Rationale:** §3 must list only gates CI enforces, so agents never report a
  non-gate as passed (or a real gate as skipped). The container block now mirrors
  `compile-matrix` (gcc+clang build+test), the `clang-tidy` gate from `lint.yml`, and
  `sanitize-test` (`make test-sanitize CC=clang`); a note states `rpm-build` needs an EL image.
- **Gotchas & Lessons:** `.agents/context.md` is a byte-identical mirror of `AGENTS.md` — after any
  AGENTS.md edit, re-sync it with `cp AGENTS.md .agents/context.md`.
- **Verification:** docs-only change; no C sources touched, so no Linux build/test gates required.
  Verified §3 line-by-line against `.github/workflows/lint.yml`, `.github/workflows/build.yml`, and
  the `Makefile` targets (`CC ?= gcc`, `test`/`test-sanitize` honor `$(CC)`), and confirmed
  `.agents/context.md` was re-synced byte-identical to `AGENTS.md`.
- **Follow-ups / Open Items:** none.

### 2026-11-05 — S2: wire `is_safe_terminal_string` into rendered-prompt check; S3: document `client_secret_basic` limitation
- **Task:** Close the documented gap that `is_safe_terminal_string` was not applied to the rendered prompt (S2, chosen over "mark reserved"); document the supported OAuth client-authentication method and the `client_secret_basic` limitation (S3).
- **Decisions & Rationale:** A naive whole-string `is_safe_terminal_string` check would fail legitimate prompts: rendered prompts contain real `'\n'` bytes, and that function rejects anything `< 32`. So a static `is_safe_rendered_prompt()` (src/pam_module.c) splits on newlines and requires every NUL-terminated line to pass `is_safe_terminal_string` (empty lines OK; lines longer than `MAX_INIT_MSG_LEN` fail closed). It is applied to the final output of BOTH `render_prompt_message()` branches (default template and custom template), failing with -1. Behavior change: C0/C1 bytes in `init_message` templates, provider URLs, or user codes now abort authentication; tabs in templates no longer render. S3: documented that `client_id`/`client_secret` are form-body only (RFC 6749 s2.3.1 `client_secret_post`) — `client_secret_basic`/`client_secret_jwt`/`private_key_jwt` unsupported — in the `client_secret` header doc, both form-field build sites in `pam_sm_authenticate`, README Security section, and CHANGELOG [Unreleased].
- **Gotchas & Lessons:** `.agents/context.md` is a mirror of root `AGENTS.md` and gets auto-synced after editing AGENTS.md (mtime changed without an explicit edit) — don't double-edit it. `read_files` intermittently returns `[outdated]` for `.agents/memory.md`; extract ranges via `sed > /tmp/file` and read that instead. Multi-line editor anchors on memory.md failed even when od-verified — prefer single-line anchors there.
- **Verification:** LOCAL (macOS) only — isolated harness: awk-extracted the REAL `is_safe_terminal_string` (config.c) + `is_safe_rendered_prompt`/`render_prompt_message` (pam_module.c) and compiled with the project's exact strict flags (`-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wformat=2 -Wformat-security -O2 -g`), zero warnings; all 10 assertion groups PASSED (regression rendering, truncation, default template, ESC-in-template/url/code, tab, C1 byte, NULLs, `is_safe_terminal_string` semantics preserved). `clang-format -i` + `clang-format --dry-run --Werror` clean at the exact CI scope. NOT RUN: `make`, `clang-tidy`, `cppcheck`, `flawfinder`, `make test`, `make test-sanitize` (no libpam/cmocka on this host). STILL REQUIRED: Linux gates / CI.
- **Follow-ups / Open Items:** none.

### 2026-11-05 — Extract `parse_config_file()` from `load_config()` + 15 CMocka config-parsing tests
- **Task:** Make config-file parsing unit-testable without a root-owned on-disk file: extract the stream-parsing logic out of `load_config()` into a new public `parse_config_file(FILE *fp, config_t *cfg, pam_handle_t *pamh)` (declared in `include/pam_oidc_device.h`), and add 15 CMocka tests in `tests/test_suite.c` that drive it via `fmemopen`.
- **Decisions & Rationale:** `parse_config_file` owns everything from `fdopen` onward: the `fgets` loop (overlong-line rejection + drain, `trim_whitespace`, blank/`#` skip, `[section]` header handling, key-before-section and malformed-entry rejection), `parse_config_kv` dispatch, the `regcomp` check on `claim_regex`, and the mandatory-field check (`client_id` + 3 endpoints). `load_config` keeps steps 1–5 (defaults, `O_NOFOLLOW|O_CLOEXEC` open, `S_ISREG`, root uid, 0600/0640 + root gid) plus `fdopen`/`fclose` and the path-inclusive success log. The parse function does NOT `fclose` (caller owns the stream) and still securely zeroes `cfg` on failure, matching prior behavior. A `FILE*` seam (not a string) lets tests use `fmemopen` (available on Linux under the Makefile's `-D_GNU_SOURCE`). Defaults are NOT applied inside `parse_config_file` — tests seed them via the `init_config_defaults()` helper, mirroring `load_config`'s step 1.
- **Gotchas & Lessons:** config keys are section-strict: `verify_jwt_claims`/`clock_skew_leeway`/`require_exp_claim` live in `[oauth]` (NOT `[runtime]`), and `case_sensitive` lives in `[claim]` (NOT `[access]`) — both misplacements were caught by the running harness, not the compiler. `is_valid_https_url` rejects `#` and whitespace, so a URL value with a fragment is invalid, while non-URL values (e.g. `client_id`) keep `#` as data. All `pam_oauth_log` calls are `if (pamh)`-guarded, so a NULL handle produces zero output; to debug parse failures locally, pass a non-NULL fake handle plus a printing `pam_oauth_log` stub.
- **Verification:** LOCAL (macOS) only — `src/config.c` compiles with ZERO warnings under the full strict flags against stub PAM/json-c headers; all 15 new tests compiled against the real `config.c` in an isolated harness and PASSED (rc=0); `clang-format --dry-run --Werror` clean at the exact CI scope. NOT RUN: `make`, `clang-tidy`, `cppcheck`, `flawfinder`, `make test`, `make test-sanitize` (no libpam/cmocka on this host, no docker). STILL REQUIRED: Linux gates / CI for the full CMocka suite and lint pipeline.
- **Follow-ups / Open Items:** none; the `FILE*` seam is reusable for future tests (e.g. the `ferror` path, which `fmemopen` cannot easily trigger).

### 2026-11-05 — L1: poll token endpoint immediately on first iteration (remove leading interval latency)
- **Task:** Remove the one-interval of latency before the first token poll. Previously the `while (1)` loop slept for `interval` seconds on the *first* iteration before issuing any token request; now the first poll is issued immediately, and only subsequent polls wait the (possibly adjusted) interval.
- **Decisions & Rationale:** RFC 8628 §3.4 `interval` bounds the spacing *between* polling requests ("MUST NOT poll more frequently than the configured interval"); it does not mandate a leading delay before the first request — so polling immediately is compliant and saves ~5s (default interval) of time-to-first-token. Implemented with a `first_poll` flag gating the leading `next_poll`/deadline/`clock_nanosleep` block; the post-sleep `now >= device_deadline` guard (every iteration) and the pre-sleep `next_poll >= device_deadline` guard (subsequent iterations only) are preserved. Side benefit: when `expires_in < interval` the old code made *zero* polls; now the first poll is always attempted. Backoff (`429`/`5xx`/transient cURL) and `slow_down` still adjust the interval, which only affects subsequent polls.
- **Gotchas & Lessons:** a dedicated timing regression test would require extracting the monolithic polling loop out of `pam_sm_authenticate` with an injectable monotonic clock + `http_request` stub; out of scope for this change, so no new CMocka test was added.
- **Verification:** LOCAL (macOS) only — `clang-format --dry-run --Werror` clean; loop logic reviewed by hand. NOT run: `make`/`clang-tidy`/`cppcheck`/`flawfinder`/`make test`/`make test-sanitize` (no `libpam` on macOS). STILL REQUIRED: Linux gates / CI (`ubuntu:24.04` container or GitHub Actions) to confirm compile-clean under the full `CFLAGS` and all static-analysis gates.
- **Follow-ups / Open Items:** optional future refactor to extract the polling loop into a testable helper (injectable monotonic clock + `http_request`) to add a regression test asserting the first poll has no leading sleep.

### 2026-11-05 — Fix EL8 RPM `%check` failure: link `-lpthread` explicitly
- **Task:** After folding EL8 into the `build.yml` RPM matrix (replacing `rpm-el8.yml`), the
  `rpm-build (Rocky 8)` job failed in `%check`: `make test` could not link `tests/runner` —
  `src/http.o: undefined reference to symbol 'pthread_once@@GLIBC_2.2.5'` (`DSO missing from
  command line`).
- **Decisions & Rationale:** Added `-lpthread` to the shared `LIBS` variable in the Makefile so
  every link target (`.so`, `test`, `test-sanitize`) records the pthread dependency. EL8 (glibc
  2.28) still ships libpthread separately; pthread merged into libc at glibc 2.34 (EL9+), which is
  why the EL9/EL10 matrix entries passed. Spec file left untouched — with the `.so` NEEDED
  entry, rpm auto-detects the `libpthread` requirement on EL8 only, which is correct.
- **Gotchas & Lessons:** cross-distro matrix entries can expose glibc-version-dependent link
  requirements that newer distros hide; prefer explicit `-lpthread` over conditional logic.
- **Verification:** local macOS only — `make -n test` shows `-lpthread` in the link line,
  `./scripts/lint.sh` OK (clang-tidy/cppcheck/flawfinder skipped on macOS, covered by CI).
  **Not yet verified on Linux**; committed `c10114f` and pushed to
  `origin/wglick/initial_working_version` — awaiting the GitHub Actions `rpm-build (Rocky 8)`
  job plus the EL9/EL10 jobs (regression check that `-lpthread` is a no-op there).
- **Follow-ups / Open Items:** monitor CI; if green, merge the branch into `main`.

### 2026-11-05 — Add `make test-sanitize` (run CMocka under ASan/UBSan/LSan) + CI `sanitize-test` job
- **Task:** Make the "no memory bugs" claim real and CI-enforced: add a `make test-sanitize` target
  that builds AND runs the CMocka suite under ASan/UBSan/LSan, a dedicated `sanitize-test` CI job,
  and a documented LSan suppression for intentional libcurl global-state retention.
- **Decisions & Rationale:** `test-sanitize` recompiles the 5 `src/*.c` + `tests/test_suite.c` fresh
  under `SAN_FLAGS` (does NOT reuse `$(OBJS)`) so the module code itself is instrumented; it uses the
  strict CFLAGS subset the plain `test` target already proves warning-clean (`-Wall -Wextra -g`) plus
  sanitizer flags to avoid `-Wconversion`/`-Wformat` noise from sanitizer intrinsics. Runtime uses
  `ASAN_OPTIONS=detect_leaks=1` + `LSAN_OPTIONS=suppressions=tests/lsan.supp` + `UBSAN_OPTIONS=halt_on_error=1`
  (default is print-and-continue, which would not fail the build). CI runs it with `clang` for
  first-class ASan/UBSan/LSan support. `tests/lsan.supp` suppresses libcurl global state: `src/http.c`
  calls `curl_global_init` once via `pthread_once` and intentionally NEVER calls
  `curl_global_cleanup` (correct for a long-lived PAM host inside sshd); the suppression is anchored
  on real symbols (`init_curl_global_impl`, `oauth_http_global_init`, `curl_global_init`, `Curl_init`).
- **Gotchas & Lessons:** the pre-existing `sanitize` target is compile-only; `test-sanitize` is the
  complementary *execution* gate — both coexist. `$(TEST_SRC)` is NOT defined in this Makefile (the
  `test` target hardcodes `tests/test_suite.c`); using `$(TEST_SRC)` expanded to empty and was caught
  via `make -n`. libcurl global state is a well-known LSan false positive in any executable that
  calls `curl_global_init` without cleanup — document + suppress, do NOT "fix" the code (adding
  `curl_global_cleanup` would break the production PAM host). **CI-confirmed gotcha:** leak
  suppressions MUST go in `LSAN_OPTIONS=suppressions=...`, NOT `ASAN_OPTIONS` — ASan's parser only
  accepts `interceptor_*` / `odr_violation` types and hard-fails with "failed to parse suppressions"
  on any `leak:` line; the first CI `sanitize-test` run failed exactly this way and was fixed by
  moving the file to `LSAN_OPTIONS`.
- **Verification:** LOCAL (macOS) only — `make test-sanitize --dry-run` confirms the target parses and
  emits the correct cc → run → cleanup sequence; `build.yml` YAML validated (jobs: compile-matrix,
  sanitize-test, rpm-build); suppression anchors confirmed against the real `src/http.c` symbols; no
  `curl_global_cleanup` exists. NOT run: no docker/podman available and no `libpam` on macOS, so the
  actual gate could not be executed locally. First CI `sanitize-test` run FAILED on the ASan/LSan
  suppressions parse error (see Gotchas) — now fixed by moving to `LSAN_OPTIONS`; the corrected
  command shape was re-confirmed locally via `make test-sanitize --dry-run`. STILL REQUIRED: re-run
  `make test-sanitize` in CI / the `ubuntu:24.04` container to confirm green and catch any residual
  OpenSSL global-state leak (see Follow-ups).
- **Follow-ups / Open Items:** run the gate in CI / Linux container; if OpenSSL reports process-lifetime
  global state on the first run, add a documented `leak:OPENSSL`/`leak:CRYPTO` line to
  `tests/lsan.supp`; confirm the CI `sanitize-test` job is green before merging.

### 2026-11-04 — Local lint gate + pre-commit hook to catch clang-format/clang-tidy before commit
- **Task:** Stop clang-format/clang-tidy (and cppcheck/flawfinder) findings reaching CI.
- **Decisions & Rationale:** The rules' local loop did not mirror CI: clang-format used
  `clang-format -i src/*.c include/*.h` (auto-fix, never fails, and omits `tests/*.c`), while CI
  runs `clang-format --dry-run --Werror src/*.c include/*.h tests/*.c`; clang-tidy ran on
  `src/*.c include/*.h tests/*.c` but CI runs only `src/*.c` (headers via `HeaderFilterRegex`, tests
  not clang-tidy-gated); cppcheck/flawfinder were absent from the rules; and no pre-commit hook
  existed. Added `scripts/lint.sh` (single source of truth: runs the 4 CI lint commands verbatim,
  each guarded so missing tools / non-compiling hosts skip with a notice), a `make lint` target, and
  `.githooks/pre-commit` (enable via `git config core.hooksPath .githooks`). Rewrote `.airules` §2 to
  mirror CI exactly; synced `system-context.md` §6 and `CONTRIBUTING.md`.
- **Gotchas & Lessons:** macOS ships a *stub* `security/pam_appl.h`, so a trivial `#include` probe
  false-positives; the clang-tidy gate must instead syntax-check a real TU (`src/config.c`), which
  fails on macOS (no `json-c`) and so correctly skips clang-tidy there instead of flooding with
  false errors and blocking every commit.
- **Verification:** `scripts/lint.sh` / `make lint` run clean on macOS (clang-format passes;
  clang-tidy/cppcheck/flawfinder skip). The real clang-tidy/cppcheck/flawfinder runs plus
  `make test` / `make sanitize` still require the Linux container / CI.
- **Follow-ups / Open Items:** Optionally point `lint.yml` at `scripts/lint.sh` so CI and local share
  one source of truth; enable the hook on any fresh clone.

### 2026-11-04 — Consolidate config schema into a single `[access]` section
- **Task:** Add user & group allow/deny access-control rules, then consolidate the whole access
  schema into one `[access]` section and delete legacy/duplicate keys & sections across source,
  headers, tests, examples, and docs.
- **Decisions & Rationale:** `[access]` now owns `allow_users`/`deny_users`/`allow_groups`/
  `deny_groups`/`enforce_groups`/`group_claim_field`. Removed `[group]`/`[groups]`/`[roles]` and
  `[accounts]`; dropped `verify_group`/`group_field`/`required_group` and the `verify_jwt` alias
  (→ `verify_jwt_claims`). Renamed `verify_group`→`enforce_groups`, `group_field`→`group_claim_field`.
  Deny-over-allow precedence; local user lists are checked before contacting the IdP (limits blast
  radius of a loose `claim_regex`); recommended OpenSSH stack adds `pam_succeed_if.so uid >= 1000`.
- **Gotchas & Lessons:** macOS native gates can't run (no `libpam`). Worked around by building PAM /
  curl / json-c / cmocka **stub headers under `/tmp/stub`** and doing isolated per-TU compile checks
  under the exact CI warning flags, plus validating base64url fixtures with Python — a *local*
  signal, **not** a CI substitute. Also fixed 2 pre-existing dead stores in `src/identity.c` that
  clang-tidy surfaced.
- **Verification:** Isolated compile of all 6 TUs (`src/*.c` + `tests/test_suite.c`), 0 warnings
  under the strict CI flags; `clang-format` + `clang-tidy` clean on the touched files. Full link +
  `make test`/`make sanitize` **still pending** on Linux.
- **Follow-ups / Open Items:** Push the branch → confirm GitHub Actions `build.yml` + `lint.yml`
  pass on `ubuntu-latest` against real `libpam`. (Status: **blocked on Linux CI**.)

### 2026-11-04 — Memory safety & device_code hardening
- **Task:** Zero sensitive json-c-parsed string trees before cleanup; require `user_code` in the
  device-authorization response (remove fallback); satisfy clang-tidy on the scrub helper.
- **Decisions & Rationale:** `secure_zero_json_tree()` recursively zeroes every string leaf that may
  hold credentials/PII before `json_object_put()`. Device-authorization responses must contain
  `user_code` — no silent fallback.
- **Gotchas & Lessons:** clang-tidy `misc-no-recursion` flags the intentionally-recursive scrubber —
  the one justified NOLINT in the codebase.
- **Verification:** clang-tidy clean; full gate loop via CI.
- **Follow-ups / Open Items:** none.

### 2026-11-04 — RFC 8628 polling compliance, JWT numeric dates, honest docs
- **Task:** Handle fractional `exp`/`nbf` NumericDates + add `require_exp_claim`; retry transient
  HTTP errors during polling; warn on unused endpoints; correct overclaimed security docs; document
  macOS/Windows dev workarounds + Docker.
- **Decisions & Rationale:** `429`/`5xx` (incl. empty / `{}` / HTML proxy bodies) are transient →
  retry with backoff within the device-authorization deadline; well-formed `4xx` OAuth `error` still
  aborts per RFC 8628 §3.5. `jwks_url`/`introspection_endpoint` are parsed/validated but unused →
  load-time notice. Documented that JWT checks are claims-only.
- **Gotchas & Lessons:** proxies / load balancers can return `5xx` with empty/HTML bodies during
  polling — do not abort the auth loop on them.
- **Verification:** CI.
- **Follow-ups / Open Items:** actual JWKS signature verification and RFC 7662 introspection remain
  unimplemented (accepted-but-unused keys).

### 2026-11-04 — AI context/rules + PAM & Makefile portability fixes
- **Task:** Add AI instructions/rules/context; fix `pam_user` lifecycle; correct access-token length
  cap; fix `verify_jwt` naming/semantics; make Makefile metadata includes portable; address a
  federated-namespace/"domain not pinned" example issue; point the Entra example `claim_field` at
  `email`.
- **Decisions & Rationale:** `pam_user` buffer is PAM-owned (module must not free it); access-token
  length cap must account for the `Bearer ` prefix; Makefile include paths made portable (early
  macOS-build workaround).
- **Gotchas & Lessons:** a leak↔double-free back-and-forth on `pam_user` settled on "PAM owns these
  buffers"; early native macOS builds were blocked by missing `libpam`.
- **Verification:** portability bits locally; rest via CI.
- **Follow-ups / Open Items:** establish a reliable local verification path on macOS (later solved
  via stub headers + CI).

### 2026-10-30 — Initial implementation of the PAM module (RFC 8628)
- **Task:** Bootstrap `pam_oidc_device` — OAuth 2.0 Device Authorization Grant via RFC 8628.
- **Decisions & Rationale:** section-based config parser (`/etc/pam_oidc_device.conf`) with
  `[oauth]`/`[claim]`/`[group]`/`[prompt]`/`[runtime]` + duplicate-key detection; POSIX ERE claim
  extraction with capture-group support; optional group/role authz; optional local claims-only JWT
  inspection; thread-safe cURL init (`pthread_once`); cmocka tests; RPM packaging (Rocky 9/10);
  GitHub Actions CI; example IdP configs (Keycloak, Microsoft Entra ID, CILogon).
- **Verification:** CI (GCC/Clang matrix; clang-tidy/cppcheck/flawfinder/clang-format; Rocky 9/10 RPM).
- **Follow-ups / Open Items:** none recorded.

---

*New entries go at the top of the Interaction Log. When an entry surfaces a durable, reusable
takeaway, promote it into **Standing Invariants** above.*


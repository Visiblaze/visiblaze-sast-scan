#!/usr/bin/env bash
# The SAST action's logic. action.yml runs this file, so the job log shows one line for it, not
# the whole script.
set -uo pipefail

# shellcheck disable=SC2034  # read by scripts/common.sh
VBZ_NAME=visiblaze-sast
# shellcheck source=common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh" || {
  echo "::error::visiblaze-sast: scripts/common.sh is missing from the action"
  echo "status=failed" >> "$GITHUB_OUTPUT"; echo "delivery-status=failed" >> "$GITHUB_OUTPUT"; exit 1
}
# One pull-request annotation budget for every writer in this step (the scanner binaries read it),
# started empty on every run.
vbz_annotation_budget_reset sast

# ── Booleans, validated ──
#
# Ported from the secret-scan action, which grew this helper after the defect was found
# there first. This file had the identical bug: `dry-run` and `fail-on-error` were exact
# compares against lowercase `true` with no else-branch, so `dry-run: 'True'` — a plausible
# YAML capital, and `yes` and `1` behave the same way — fell through to the REPORTING path
# and performed a REAL UPLOAD while the author believed nothing left their network. On the
# run this action's own README tells you to do first, precisely so you can see what leaves.
#
# Anything not clearly true or false is REFUSED rather than guessed, `fail-on-error`
# included. Guessing `false` for an unreadable value is the same silent downgrade the mode
# gate below refuses for the same reason: the person who wrote that line was asking for a
# guarantee, and quietly not giving them one is worse than telling them the value is junk.
# The helper is vbz_norm_bool in scripts/common.sh.
DRY_RUN="$(vbz_norm_bool dry-run "${DRY_RUN:-}")"
FAIL_ON_ERROR="$(vbz_norm_bool fail-on-error "${FAIL_ON_ERROR:-}")"
if [ "$DRY_RUN" = "invalid" ] || [ "$FAIL_ON_ERROR" = "invalid" ]; then
  echo "status=failed" >> "$GITHUB_OUTPUT"
  echo "delivery-status=failed" >> "$GITHUB_OUTPUT"
  exit 1
fi

# Soft failure unless the caller opted in. Two exit paths so the intent is explicit
# rather than buried in a trailing `|| true`.
# Resolved before anything can fail, because bail() consults it.
#
# An unknown value is a hard error rather than a fallback to advisory. Falling back would
# mean `mode: Gate`, `mode: blocking` or `mode: gated` silently produce a check that
# cannot fail - the exact outcome the person writing that line was trying to prevent, and
# invisible to them because the job goes green either way.
case "${IN_MODE:-advisory}" in
  advisory) FAIL_CLOSED="false" ;;
  gate)     FAIL_CLOSED="true" ;;
  *)
    vbz_operational error Visiblaze "visiblaze-sast: mode must be 'advisory' or 'gate', got '${IN_MODE}'"
    echo "status=failed" >> "$GITHUB_OUTPUT"
    echo "delivery-status=failed" >> "$GITHUB_OUTPUT"
    exit 1
    ;;
esac
# fail-on-error predates mode and still works on its own, so an existing workflow that set
# it keeps the behaviour it asked for. Either switch failing closed is enough.
if [ "${FAIL_ON_ERROR}" = "true" ]; then FAIL_CLOSED="true"; fi

bail() {
  local level="$1"; shift
  vbz_endgroup
  vbz_operational "${level}" Visiblaze "visiblaze-sast: $*"
  echo "status=failed" >> "$GITHUB_OUTPUT"
  echo "delivery-status=failed" >> "$GITHUB_OUTPUT"
  if [ "${FAIL_CLOSED}" = "true" ]; then exit 1; fi
  exit 0
}

# fatal() is for INTEGRITY failures, and it ignores BOTH `mode` and `fail-on-error`.
#
# Ported from the secret-scan action, where the same gap was found and closed first. The
# README above this file promises "both have their SHA-256 checked BEFORE execution; a
# mismatch aborts and runs nothing". The first half was true and the second half was not:
# a checksum mismatch went through bail(), which on the DOCUMENTED DEFAULTS
# (mode: advisory, fail-on-error: false) prints an annotation and exits 0. The tampered
# bytes were indeed never executed — but the job went green, so a substituted artefact was
# indistinguishable downstream from a scan that found nothing.
#
# The line is availability versus integrity. A download that will not download, an
# endpoint that is down, an architecture we do not publish for: ours, transient, and must
# not redden your pipeline — that is bail(). A tampered artefact, a signature that does not
# verify, a pin we cannot verify at all, an api-url we do not permit, or a declared
# coverage that escapes your repository: none are transient, and continuing quietly on any
# of them is worse than failing.
#
# Deliberately NOT fatal, and the distinction is the reason `path` is not on the list: a
# `path:` that no longer exists in the checkout is a stale workflow, not a compromised one,
# and reddening a build over it buys no safety. It stays a bail(). The secret-scan action
# makes that one fatal because its path resolution cannot separate "missing" from
# "outside"; this one can, so it does.
fatal() {
  vbz_endgroup
  vbz_operational error Visiblaze "visiblaze-sast: $*"
  echo "status=failed" >> "$GITHUB_OUTPUT"
  echo "delivery-status=failed" >> "$GITHUB_OUTPUT"
  exit 1
}

# ── The pin, and the refusal to run without it ────────────────────────────────────
#
# Sourced rather than inlined so a version bump is a one-file diff with the digest
# visibly moving alongside the URL. `set -a` exports each KEY=value.
PINS="${ACTION_DIR}/pins.env"
[ -f "$PINS" ] || fatal "pins.env is missing from the action directory — refusing to download anything unpinned"
set -a
# shellcheck disable=SC1090
. "$PINS"
set +a

# Where findings may be sent, settled before anything is downloaded (see scripts/common.sh and the
# note further down).
vbz_resolve_api "${VISIBLAZE_API:-}" "${DRY_RUN}" || fatal "${VBZ_API_ERROR}"

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) bail error "unsupported runner architecture $(uname -m); Visiblaze SAST publishes linux/amd64 and linux/arm64" ;;
esac
if [ "$(uname -s)" != "Linux" ]; then
  bail error "unsupported runner OS $(uname -s); Visiblaze SAST publishes Linux builds only"
fi

# `:-` on every one of these, because `set -u` is in force and they come from a SOURCED
# file. A pins.env that is truncated or mis-sourced leaves them unset, and an
# unbound-variable expansion aborts the shell ON THE SPOT — before the sentinel loop
# below, which exists precisely to name the missing pin and to write status=failed. The
# customer got a bare `OPENGREP_URL_LINUX_AMD64: unbound variable`, no annotation, and no
# outputs at all. Defaulting to empty lets the real diagnostic run.
case "$ARCH" in
  amd64) OPENGREP_URL="${OPENGREP_URL_LINUX_AMD64:-}"; OPENGREP_SHA="${OPENGREP_SHA256_LINUX_AMD64:-}" ;;
  arm64) OPENGREP_URL="${OPENGREP_URL_LINUX_ARM64:-}"; OPENGREP_SHA="${OPENGREP_SHA256_LINUX_ARM64:-}" ;;
esac

# Fails closed on an unpopulated pin. This is what makes it impossible to ship or run this
# action with an unverified dependency: the sentinel is the committed default, so the
# action is inert until someone deliberately records a real version and digest.
for pair in "OPENGREP_VERSION=${OPENGREP_VERSION:-}" "SCANNER_VERSION=${SCANNER_VERSION:-}" \
            "SCANNER_BASE_URL=${SCANNER_BASE_URL:-}" \
            "OPENGREP_URL=${OPENGREP_URL}" "OPENGREP_SHA256=${OPENGREP_SHA}"; do
  if [ "${pair#*=}" = "UNSET" ] || [ -z "${pair#*=}" ]; then
    fatal "${pair%%=*} is not pinned in pins.env (still UNSET). This action refuses to download an unpinned binary — see the instructions in pins.env."
  fi
done

WORK="$(mktemp -d)"
# Composite actions have no post step, so the trap is the cleanup. On a self-hosted runner
# the checkout persists between jobs, and the merge-base worktree and the ref fetched for
# it would otherwise pile up there run after run. Both are only ever created further down.
cleanup() {
  # The step's one "N more findings" notice, for every writer (scanner and script), last.
  vbz_annotation_finish "the job summary"
  if [ -n "${BASE_WORKTREE:-}" ] && [ -n "${GITHUB_WORKSPACE:-}" ]; then
    git -C "${GITHUB_WORKSPACE}" worktree remove --force "${BASE_WORKTREE}" >/dev/null 2>&1 || true
    git -C "${GITHUB_WORKSPACE}" worktree prune >/dev/null 2>&1 || true
  fi
  if [ -n "${BASE_REF_FETCHED:-}" ] && [ -n "${GITHUB_WORKSPACE:-}" ]; then
    git -C "${GITHUB_WORKSPACE}" update-ref -d refs/visiblaze/base >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# verify_sha256 is the gate every downloaded executable passes before it is made
# executable, let alone run. Uses sha256sum where present and shasum otherwise, because
# self-hosted runners are not all the GitHub image.
verify_sha256() {
  local file="$1" expected="$2" actual=""
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  else
    fatal "no sha256sum or shasum on this runner — cannot verify a download, so nothing will be executed"
  fi
  # Lowercased both sides: a digest pasted from a release page is often uppercase, and a
  # case mismatch must not read as tampering.
  if [ "$(printf '%s' "$actual" | tr 'A-Z' 'a-z')" != "$(printf '%s' "$expected" | tr 'A-Z' 'a-z')" ]; then
    fatal "checksum mismatch for $(basename "$file") — expected ${expected}, got ${actual}. Nothing was executed. Either the pin is stale or the artefact changed; do not 'fix' this by updating the digest without finding out which."
  fi
}

# ── Opengrep: the analysis engine ────────────────────────────────────────────────
vbz_group "download and verify opengrep and the scanner"
echo "visiblaze-sast: fetching opengrep ${OPENGREP_VERSION} (${ARCH})"
if ! curl -fsSL --retry 3 --retry-connrefused -o "${WORK}/opengrep" "${OPENGREP_URL}"; then
  bail error "could not download opengrep from ${OPENGREP_URL}"
fi
verify_sha256 "${WORK}/opengrep" "${OPENGREP_SHA}"

# ── Provenance, on top of integrity ──────────────────────────────────────────────
#
# The digest above proves these bytes are the ones we recorded. It cannot prove we
# recorded the right ones: a digest taken from a compromised release is matched
# faithfully forever. Opengrep signs each asset with Sigstore keyless signing, so we
# also check WHO published it.
#
# --certificate-identity is not optional. `cosign verify-blob` without it accepts any
# valid Sigstore signature, including one an attacker minted for a repository they
# control — the signature would verify and mean nothing. Pinning identity and issuer
# is what makes this a statement about Opengrep rather than about cryptography.
# `:-` for the same reason as the opengrep pins above: unset must reach the sentinel loop
# as an empty string, not abort the shell before it can say which pin is missing.
case "${ARCH}" in
  amd64) COSIGN_URL="${COSIGN_URL_LINUX_AMD64:-}"; COSIGN_SHA="${COSIGN_SHA256_LINUX_AMD64:-}" ;;
  arm64) COSIGN_URL="${COSIGN_URL_LINUX_ARM64:-}"; COSIGN_SHA="${COSIGN_SHA256_LINUX_ARM64:-}" ;;
esac
for pair in "COSIGN_URL=${COSIGN_URL}" "COSIGN_SHA256=${COSIGN_SHA}" \
            "OPENGREP_CERT_IDENTITY=${OPENGREP_CERT_IDENTITY:-}" \
            "OPENGREP_CERT_OIDC_ISSUER=${OPENGREP_CERT_OIDC_ISSUER:-}"; do
  if [ "${pair#*=}" = "UNSET" ] || [ -z "${pair#*=}" ]; then
    fatal "${pair%%=*} is not pinned in pins.env. Signature verification cannot be skipped by leaving it blank — fill it in or remove the dependency."
  fi
done

# NETWORK REQUIREMENT, and it is a real adoption constraint rather than a footnote:
# keyless verification consults Sigstore's transparency log at rekor.sigstore.dev. A
# runner behind a TLS-intercepting proxy gets the proxy's certificate for that host
# and verification fails — observed on an ISP that MITMs it outright. GitHub-hosted
# runners are fine. A self-hosted runner inside a corporate network may not be, and
# the failure is fail-closed: the action refuses rather than skipping the check. If a
# customer hits this, the answer is to allow rekor.sigstore.dev through unintercepted,
# never to relax the verification.
#
# FLAG DEPRECATION: cosign v3 deprecates --certificate/--signature in favour of
# --bundle. Opengrep publishes .cert and .sig rather than a bundle, so the deprecated
# form is the only one available to us. When bumping COSIGN_VERSION, check these flags
# still exist; a major that removes them breaks this step closed, not open.
echo "visiblaze-sast: verifying the opengrep signature"
if ! curl -fsSL --retry 3 --retry-connrefused -o "${WORK}/cosign" "${COSIGN_URL}"; then
  bail error "could not download cosign from ${COSIGN_URL} — the opengrep signature cannot be checked, so nothing will be executed"
fi
verify_sha256 "${WORK}/cosign" "${COSIGN_SHA}"
chmod +x "${WORK}/cosign"

# .cert and .sig sit beside the binary, named after it.
for ext in cert sig; do
  if ! curl -fsSL --retry 3 --retry-connrefused -o "${WORK}/opengrep.${ext}" "${OPENGREP_URL}.${ext}"; then
    bail error "could not download ${OPENGREP_URL}.${ext} — refusing to run an unverified binary"
  fi
done
# The published .cert is base64-wrapped PEM; cosign wants the PEM.
if ! base64 -d "${WORK}/opengrep.cert" > "${WORK}/opengrep.pem" 2>/dev/null; then
  cp "${WORK}/opengrep.cert" "${WORK}/opengrep.pem"
fi

if ! "${WORK}/cosign" verify-blob \
      --certificate "${WORK}/opengrep.pem" \
      --signature "${WORK}/opengrep.sig" \
      --certificate-identity "${OPENGREP_CERT_IDENTITY}" \
      --certificate-oidc-issuer "${OPENGREP_CERT_OIDC_ISSUER}" \
      "${WORK}/opengrep" >/dev/null 2>&1; then
  fatal "opengrep signature verification FAILED. The digest matched but the signature did not verify against ${OPENGREP_CERT_IDENTITY}. Either the pinned identity is stale (upstream moved its release workflow) or these are not the bytes upstream published. Do not proceed by relaxing this check; find out which."
fi
echo "visiblaze-sast: opengrep signature verified (${OPENGREP_CERT_IDENTITY})"

chmod +x "${WORK}/opengrep"

# ── The Visiblaze scanner ────────────────────────────────────────────────────────
#
# Two files from our own release: the archive and the checksums manifest published beside
# it. The manifest is fetched from the same pinned tag rather than trusted from anywhere
# else, which is why the scanner needs no digest in pins.env — the tag pins both.
SCANNER_TGZ="visiblaze-scan_${SCANNER_VERSION}_linux_${ARCH}.tar.gz"
BASE="${SCANNER_BASE_URL%/}/${SCANNER_VERSION}"
echo "visiblaze-sast: fetching scanner ${SCANNER_VERSION} (${ARCH})"
if ! curl -fsSL --retry 3 --retry-connrefused -o "${WORK}/${SCANNER_TGZ}" "${BASE}/${SCANNER_TGZ}"; then
  bail error "could not download ${SCANNER_TGZ} from ${BASE}"
fi
# The digest comes from pins.env, NOT from the release.
#
# It used to be read out of the release's own checksums.txt, which defends against a
# corrupted download and not against a compromised release: whoever can replace the
# archive can replace the file that vouches for it. Committing the digest here moves the
# trust anchor into the action commit, so a pinned action SHA really does determine the
# bytes that execute - which is what the README claims.
case "${ARCH}" in
  amd64) EXPECTED="${SCANNER_SHA256_LINUX_AMD64:-}" ;;
  arm64) EXPECTED="${SCANNER_SHA256_LINUX_ARM64:-}" ;;
  *)     EXPECTED="" ;;
esac
# Refused rather than falling back to the release's checksums.txt. A missing pin is the
# one condition under which a fallback would silently restore exactly the weakness this
# replaced, on a run that otherwise looks identical.
[ -n "$EXPECTED" ] || fatal "pins.env carries no scanner digest for ${ARCH} — refusing to run a scanner this action commit does not pin"
verify_sha256 "${WORK}/${SCANNER_TGZ}" "$EXPECTED"

# Provenance, on top of the digest: the archive was signed (Sigstore keyless) by OUR release
# workflow. The digest says these are the bytes this action commit names; the signature says
# our release pipeline built them, so a digest recorded in error still cannot point at bytes
# we never released. Always required: there is no pins.env switch that skips it, and the
# signer identity must be pinned.
for pair in "SCANNER_CERT_IDENTITY_REGEXP=${SCANNER_CERT_IDENTITY_REGEXP:-}" \
            "SCANNER_CERT_OIDC_ISSUER=${SCANNER_CERT_OIDC_ISSUER:-}"; do
  if [ "${pair#*=}" = "UNSET" ] || [ -z "${pair#*=}" ]; then
    fatal "${pair%%=*} is not pinned in pins.env. Signature verification cannot be skipped by leaving it blank."
  fi
done
if ! curl -fsSL --retry 3 --retry-connrefused -o "${WORK}/${SCANNER_TGZ}.sigstore.json" "${BASE}/${SCANNER_TGZ}.sigstore.json"; then
  bail error "could not download the signature bundle for ${SCANNER_TGZ} — refusing to run an unverified scanner"
fi
if ! "${WORK}/cosign" verify-blob \
      --bundle "${WORK}/${SCANNER_TGZ}.sigstore.json" \
      --certificate-identity-regexp "${SCANNER_CERT_IDENTITY_REGEXP}" \
      --certificate-oidc-issuer "${SCANNER_CERT_OIDC_ISSUER}" \
      "${WORK}/${SCANNER_TGZ}" >/dev/null 2>&1; then
  fatal "visiblaze-scan signature verification FAILED: the digest matched but the archive was not signed by the Visiblaze release workflow (${SCANNER_CERT_IDENTITY_REGEXP}). Do not proceed by relaxing this check."
fi
echo "visiblaze-sast: scanner signature verified (Visiblaze release workflow)"

if ! tar -xzf "${WORK}/${SCANNER_TGZ}" -C "${WORK}"; then
  bail error "could not extract ${SCANNER_TGZ}"
fi
[ -f "${WORK}/visiblaze-scan" ] || fatal "${SCANNER_TGZ} did not contain visiblaze-scan"
chmod +x "${WORK}/visiblaze-scan"
vbz_endgroup

# ── Identity ─────────────────────────────────────────────────────────────────────
#
# repo-key defaults to THIS repository's numeric id. The numeric id rather than the name
# because a rename keeps the id, and the server joins on it.
vbz_warn_if_not_pr_head "${GITHUB_WORKSPACE}" "${PR_HEAD_SHA:-}"
REPO_KEY="${IN_REPO_KEY}"
if [ -z "$REPO_KEY" ]; then
  [ -n "${GH_REPO_ID}" ] || bail error "could not determine this repository's numeric id; set repo-key explicitly"
  REPO_KEY="github#${GH_REPO_ID}"
fi

SCAN_DIR="${GITHUB_WORKSPACE}"
if [ -n "${IN_PATH}" ] && [ "${IN_PATH}" != "." ]; then
  SCAN_DIR="${GITHUB_WORKSPACE}/${IN_PATH#./}"
fi
[ -d "$SCAN_DIR" ] || bail error "path '${IN_PATH}' does not exist in the checkout — did an earlier step forget actions/checkout?"

# The scan must stay inside the checkout, and string-building the path does not ensure it.
# `path: ../..` produces a directory that exists and is somebody else's — on a hosted runner
# that is the runner's own workspace root, and on a SELF-HOSTED runner it is whatever else
# that machine happens to hold, including other tenants' checkouts and credentials.
#
# Compared after resolution, so a symlink inside the checkout pointing outward is caught by
# the same test as `..`. Both operands are canonicalised: comparing a resolved path against
# an unresolved one fails on any runner whose workspace sits under a symlink, which is the
# default on macOS.
WORKSPACE_REAL="$(cd "${GITHUB_WORKSPACE}" 2>/dev/null && pwd -P)" || bail error "could not resolve GITHUB_WORKSPACE"
SCAN_REAL="$(cd "${SCAN_DIR}" 2>/dev/null && pwd -P)" || bail error "could not resolve path '${IN_PATH}'"
case "${SCAN_REAL}" in
  "${WORKSPACE_REAL}"|"${WORKSPACE_REAL}"/*) ;;
  *) fatal "path '${IN_PATH}' resolves to ${SCAN_REAL}, which is outside the checkout — refusing to read files this workflow did not check out" ;;
esac
SCAN_DIR="${SCAN_REAL}"

ARGS=(
  --dir "$SCAN_DIR"
  --repo-key "$REPO_KEY"
  --tenant "$VISIBLAZE_TENANT"
  --opengrep "${WORK}/opengrep"
)
# Scope is left to the scanner to DERIVE from --dir against GITHUB_WORKSPACE unless the
# caller overrides it. Deriving beats restating: the job already said what it covers by
# choosing a path, and a hand-written scope is a second chance to say it wrong.
if [ -n "${IN_SCOPE}" ]; then
  # Scope is a comma-separated list of repo-relative directories. It is a DECLARATION of
  # coverage rather than a path the action opens, but it reaches the platform and decides
  # which stored findings a run may resolve — so an entry escaping the repository would let
  # a run claim coverage it never had, and resolve findings it never looked at.
  OLD_IFS="$IFS"; IFS=','
  for entry in ${IN_SCOPE}; do
    case "${entry}" in
      /*|*..*) IFS="$OLD_IFS"; fatal "scope entry '${entry}' must be a relative path inside the repository" ;;
    esac
  done
  IFS="$OLD_IFS"
  ARGS+=(--scope "${IN_SCOPE}")
fi
[ -n "${IN_FAIL_ON}" ] && ARGS+=(--fail-on "${IN_FAIL_ON}")
# Only the non-default value is passed: a scanner older than the flag rejects it (exit 2,
# which reads as a policy block), and the default needs no flag to mean "scanner".
[ "${IN_BLOCKING:-scanner}" = "visiblaze-check" ] && ARGS+=(--blocking visiblaze-check)

# --api is passed on BOTH paths, and --dry-run alone decides whether anything is
# uploaded. The scanner computes `reporting := api != "" && !dryRun`, so "uploads
# nothing" is unchanged.
#
# It is passed on a dry run because the scanner derives the RULE PACK url from it.
# Passing it only on a reporting run meant a dry run silently analysed with the rules
# compiled into the binary while a real run used the current ones — so the run this
# action recommends you read first was previewing a different result from the one you
# would get. Every published description of dry-run promises the opposite ("prints
# exactly what would be sent"), and that promise was measurably false: the printed
# envelope carries rule_pack_version, which differed between the two.
#
# An evaluator who supplies no api-url still contacts Visiblaze zero times — the
# derivation yields nothing to fetch. For everyone else this adds ONE unauthenticated
# GET to the rules route; the dry run still mints no token and still authenticates
# nowhere.
# ── Where findings may be sent ───────────────────────────────────────────────────
#
# Checked HERE, in the wrapper anyone can read, rather than left to the compiled scanner.
# The guarantee worth being able to make is "this action can only send findings to a
# Visiblaze origin", and a guarantee that lives inside a binary is one a reviewer has to
# take on trust - which is the whole objection to a closed-source scanner.
#
# The allowlist is in pins.env, so it moves with the action SHA a customer pinned: adding
# an origin is a visible diff in the same commit that changes what may execute.
# api-url may be the bare origin or any full Visiblaze route; the findings route is appended
# here, which is also what lets the scanner find the rule pack beside it. Empty uses the
# release's default endpoint (DEFAULT_API_ORIGIN in pins.env). A dry run sends nothing, so it is
# not held to the allowlist and needs no endpoint; an endpoint it is given must still be https.
# (Resolved near the top, before any download.) A dry run with no endpoint cannot fetch the
# current rule pack, so it analyses with the pack built into the scanner; say so, because a real
# run uses the current one.
if [ -z "${API_BASE}" ]; then
  vbz_operational notice Visiblaze "visiblaze-sast: no api-url, so this dry run uses the rules built into the scanner; a run with an endpoint uses the current rule pack and may find more or less"
fi

# The scanner also honours VISIBLAZE_RULES_URL from its environment and sends its OIDC
# token there. A job-level env would route that token past the allowlist above, so the
# rules location is always derived from the checked api-url instead.
#
# Unset regardless of dry run. The allowlist above is scoped to real sends because it
# governs where findings GO; this governs which RULES EXECUTE, and a dry run executes them.
unset VISIBLAZE_RULES_URL
# The public key the platform signs rule packs with. Set, the scanner refuses a fetched
# pack whose signature does not verify (and falls back to its embedded pack); empty, it
# checks the pack's digest only, as before signing existed.
export VISIBLAZE_RULES_PUBKEY="${RULES_SIGNING_PUBKEY:-}"

[ -n "${IN_RULES_VERSION}" ] && ARGS+=(--rules-version "${IN_RULES_VERSION}")

[ -n "${API_BASE}" ] && ARGS+=(--api "${API_BASE}/v1/code/findings")
# On a pull request the checkout is GitHub's merge commit; the findings belong to the pull
# request's own head commit, as in the other Visiblaze actions.
[ -n "${PR_HEAD_SHA:-}" ] && ARGS+=(--commit "${PR_HEAD_SHA}")
if [ "${DRY_RUN}" = "true" ]; then
  ARGS+=(--dry-run)
fi

# ── The baseline, on a pull request ──────────────────────────────────────────────
#
# Scanning the merge base as well as the head is what lets a finding be called NEW, and
# therefore what lets your organisation's policy block on what this change introduced
# rather than on everything the branch already had.
#
# Every failure below is NON-FATAL and lands in the same place: no baseline, so nothing
# is called new, so nothing blocks. That is deliberate. A repository we cannot build a
# baseline for must not have its builds fail over our inability to build one.
#
# The awkward part is history. Your checkout is usually shallow -- actions/checkout
# defaults to fetch-depth 1 -- and a merge base cannot be computed from one commit. We
# deepen it ourselves rather than asking you to change your checkout, because a scanner
# that requires fetch-depth: 0 to work is a scanner that silently does less for everyone
# who did not read that far.
# Only ask for a baseline if the PINNED scanner understands it. action.yml and pins.env
# are two files that move independently, and the scanner rejects an unknown flag outright
# -- so an action newer than its pin would fail every pull request with
# "flag provided but not defined". Checking costs one --help and removes the ordering
# constraint entirely: this file can ship before or after the scanner release, in either
# order, and a customer pinned to an older scanner simply gets no baseline.
#
# Captured, not piped. `cmd --help | grep -q` looks equivalent and is not: grep -q exits at
# the FIRST match, the binary keeps writing into a closed pipe and takes SIGPIPE, and
# `set -o pipefail` above turns that into a FAILED pipeline even though grep matched.
# SUPPORTS_BASELINE then stays empty, the entire baseline block is skipped, and the check
# reports "no baseline, nothing was compared" on a run that should have had one. No error
# is printed anywhere.
#
# MEASURED with the real scanner under bash 5.3 + BSD grep: the pipeline returns 141
# (SIGPIPE) and detection succeeds 7 times in 200. GNU grep on the Linux runners has been
# getting away with it — every baseline run today detected both flags — so this is latent
# there and active anywhere else, which is the worst version: it works until it does not,
# and its failure is silent and looks like a clean comparison.
SUPPORTS_BASELINE=""
HELP_OUT="$("${WORK}/visiblaze-scan" --help 2>&1 || true)"
case "$HELP_OUT" in
  *-base-dir*) SUPPORTS_BASELINE="yes" ;;
esac

# Also in a dry run: the comparison is local and sends nothing.
if [ -n "${BASE_SHA}" ] && [ -n "${SUPPORTS_BASELINE}" ]; then
  BASE_WORKTREE="${WORK}/base"
  if git -C "${GITHUB_WORKSPACE}" rev-parse --git-dir >/dev/null 2>&1; then
    # A pull-request checkout is shallow by default -- actions/checkout uses fetch-depth 1 --
    # and a merge base cannot be computed from one commit on each side. Deepen first, then
    # ask. Each step's error is CAPTURED rather than discarded: the first version of this
    # sent stderr to /dev/null and reported only "could not resolve a merge base", which
    # said nothing about which of four different causes it was.
    GITERR=""
    BASE_REF_FETCHED="yes"
    if ! git -C "${GITHUB_WORKSPACE}" fetch --no-tags --quiet --depth=200 \
           origin "+${BASE_SHA}:refs/visiblaze/base" 2>"${WORK}/git.err"; then
      GITERR="$(tr -d '\r' < "${WORK}/git.err" | tail -1)"
      # A server that will not serve an arbitrary SHA still serves the branch it is on.
      if ! git -C "${GITHUB_WORKSPACE}" fetch --no-tags --quiet --depth=200 \
             origin "${BASE_REF}" 2>"${WORK}/git.err"; then
        GITERR="$(tr -d '\r' < "${WORK}/git.err" | tail -1)"
      else
        GITERR=""
      fi
    fi
    # Deepen the HEAD side too, or the two histories still never meet.
    git -C "${GITHUB_WORKSPACE}" fetch --no-tags --quiet --deepen=200 2>/dev/null || true

    # Merge-base the PULL REQUEST'S HEAD against the base tip, never the checked-out HEAD.
    #
    # On a pull_request event the workspace is at refs/pull/N/merge, and the base tip is that
    # merge commit's FIRST PARENT -- so `merge-base HEAD "${BASE_SHA}"` returns BASE_SHA
    # itself. Not an error, just the wrong commit: the base branch TIP rather than the fork
    # point. That attributes to this pull request everything that landed on the base branch
    # since it was cut, and, now that the baseline is published, stores it under a sha the
    # platform never reads -- it looks the base side up at GitHub's own merge base of
    # (base tip, pull request head).
    #
    # HEAD^2 is the pull request's head on a merge-ref checkout and needs no fetch, so it is
    # the fallback when the event payload is absent (a manual or non-GitHub run).
    MB_HEAD="${PR_HEAD_SHA:-}"
    [ -z "${MB_HEAD}" ] && MB_HEAD="$(git -C "${GITHUB_WORKSPACE}" rev-parse --verify --quiet 'HEAD^2' 2>/dev/null || true)"
    [ -z "${MB_HEAD}" ] && MB_HEAD="HEAD"
    MERGE_BASE="$(git -C "${GITHUB_WORKSPACE}" merge-base "${MB_HEAD}" "${BASE_SHA}" 2>"${WORK}/git.err" || true)"
    if [ -z "${MERGE_BASE}" ]; then
      # On a pull_request event HEAD is refs/pull/N/merge, whose FIRST parent is the base
      # side of that merge. Weaker than a true merge base -- it can call a finding new that
      # A baseline published from this fallback is stored at the base TIP, which is not where
      # the platform reads the base side from, so the check reports no baseline even though
      # classification still works locally.
      # was fixed on the base since this branch was cut -- so it is a fallback, not the
      # primary, and it is only reached when the histories genuinely will not meet.
      MERGE_BASE="$(git -C "${GITHUB_WORKSPACE}" rev-parse --verify --quiet 'HEAD^1' 2>/dev/null || true)"
      [ -n "${MERGE_BASE}" ] && echo "visiblaze-sast: no common history with the base; comparing against the merge commit's base parent instead"
    fi
    [ -z "${MERGE_BASE}" ] && [ -z "${GITERR}" ] && GITERR="$(tr -d '\r' < "${WORK}/git.err" | tail -1)"
    if [ -n "${MERGE_BASE}" ] \
       && git -C "${GITHUB_WORKSPACE}" worktree add --detach --quiet "${BASE_WORKTREE}" "${MERGE_BASE}" 2>/dev/null; then
      # The baseline must be the SAME SUBTREE, or a monorepo job comparing its package
      # against the whole repository would call every finding outside its package "new"
      # and then block on them. SCAN_DIR is under the workspace, so its suffix maps
      # directly onto the worktree.
      BASE_SCAN_DIR="${BASE_WORKTREE}${SCAN_DIR#${GITHUB_WORKSPACE}}"
      if [ -d "${BASE_SCAN_DIR}" ]; then
        echo "visiblaze-sast: comparing against merge base ${MERGE_BASE}"
        ARGS+=(--base-dir "${BASE_SCAN_DIR}")
        # Send the baseline's own commit so the scanner can PUBLISH it, not just compare
        # against it locally. The platform looks the base side up by exact merge-base
        # commit, and until it is sent that lookup finds nothing and every source verdict
        # reads "no baseline -- nothing was compared".
        #
        # Feature-detected separately from --base-dir: the two flags shipped in different
        # scanner releases, so a pin between them understands one and rejects the other,
        # and an unknown flag fails the whole run.
        # Same capture-then-match as the --base-dir probe above, and it matters more here: if
        # --base-dir is detected and --base-sha is not, the scanner compares locally and publishes
        # NOTHING, which is precisely the "no baseline" outcome the publication work removed.
        case "$HELP_OUT" in
          *-base-sha*)
            ARGS+=(--base-sha "${MERGE_BASE}")
            [ -n "${BASE_REF}" ] && ARGS+=(--base-ref "${BASE_REF}")
            ;;
          *)
            echo "visiblaze-sast: this scanner cannot publish the baseline, so the check will compare nothing. Re-pin to a newer scanner."
            ;;
        esac
      else
        # The path did not exist on the base -- a newly added package. Everything in it is
        # genuinely new, but saying so with an empty baseline would be a guess dressed as
        # a measurement, so this reports and does not block.
        echo "visiblaze-sast: '${IN_PATH}' does not exist at the merge base, so this is a new subtree; nothing will block"
      fi
    else
      echo "visiblaze-sast: could not resolve a merge base, so no finding can be shown to be new; nothing will block${GITERR:+ (git: ${GITERR})}"
    fi
  else
    echo "visiblaze-sast: no git history available, so no finding can be shown to be new; nothing will block"
  fi
fi

# ── SARIF file for code scanning ──
#
# Feature-detected like --base-dir: a pinned scanner older than the flag would reject it and
# fail the whole run, so an older pin says so and scans without writing the file.
if [ -n "${IN_SARIF_OUTPUT}" ]; then
  case "${IN_SARIF_OUTPUT}" in
    /*|*..*) fatal "sarif-output '${IN_SARIF_OUTPUT}' must be a relative path inside the workspace" ;;
  esac
  # The string check above does not stop a symlink. A pull request can commit `reports` as a
  # link to a directory outside the checkout, or the file itself as a link to one of the
  # runner's files, and the write would follow it. The directory is resolved and must stay
  # inside the workspace; an existing symlink at the file's own name is refused here and
  # again by the scanner, which never writes through one.
  SARIF_PARENT="$(dirname "${GITHUB_WORKSPACE}/${IN_SARIF_OUTPUT}")"
  if [ -d "${SARIF_PARENT}" ]; then
    SARIF_PARENT_REAL="$(cd "${SARIF_PARENT}" && pwd -P)"
    case "${SARIF_PARENT_REAL}" in
      "${WORKSPACE_REAL}"|"${WORKSPACE_REAL}"/*) ;;
      *) fatal "sarif-output '${IN_SARIF_OUTPUT}' resolves to ${SARIF_PARENT_REAL}, outside the checkout — refusing to write there" ;;
    esac
  fi
  if [ -L "${GITHUB_WORKSPACE}/${IN_SARIF_OUTPUT}" ]; then
    fatal "sarif-output '${IN_SARIF_OUTPUT}' is a symlink in the checkout — refusing to write through it"
  fi
  case "$HELP_OUT" in
    *-sarif-out*) ARGS+=(--sarif-out "${GITHUB_WORKSPACE}/${IN_SARIF_OUTPUT}") ;;
    *) vbz_operational warning Visiblaze "visiblaze-sast: this scanner cannot write SARIF; re-pin to a newer scanner to use sarif-output" ;;
  esac
fi

# ── Other tools' SARIF ──
#
# Not supported: the platform refuses another tool's results. Warned, never fatal, so a
# workflow that still sets the input keeps its Visiblaze scan.
if [ -n "${IN_IMPORT_SARIF}" ] || [ -n "${IN_IMPORT_TOOL}" ]; then
  vbz_operational warning Visiblaze "visiblaze-sast: import-sarif is not supported and was ignored; remove import-sarif and import-tool from this step"
fi

set +e
"${WORK}/visiblaze-scan" "${ARGS[@]}"
RC=$?
set -e

# Exit codes are distinct on purpose and must not be flattened here. 2 means the code has
# a problem the caller asked to block on; 1 means the tool has a problem. A pipeline that
# cannot tell those apart learns to ignore both.
#
# DELIVERY is written to both `status` and `delivery-status` from one variable, so the two
# cannot drift: the second exists only to spell the first in the vocabulary the secret
# scanner also answers in, and a workflow reading one and getting a different answer from
# the other would be worse than the divergence it was added to paper over.
#
# An `if`, not `[ ... ] && DELIVERY=...`: `set -e` is in force by this point, and a
# short-circuiting AND-OR list whose left side is false is exactly the shape that makes
# people argue about whether the script exits. Not worth being clever about here.
if [ "${DRY_RUN}" = "true" ]; then DELIVERY="dry-run"; else DELIVERY="sent"; fi
case "$RC" in
  0)
    echo "status=${DELIVERY}" >> "$GITHUB_OUTPUT"
    echo "delivery-status=${DELIVERY}" >> "$GITHUB_OUTPUT"
    # `policy` is written by the SCANNER, which knows which policy decided. This line used to
    # compute it from --fail-on alone, so a tenant whose ORG policy ran and PASSED was reported
    # as not-applied and a workflow gating on pass could never see one.
    ;;
  2)
    echo "status=${DELIVERY}" >> "$GITHUB_OUTPUT"
    echo "delivery-status=${DELIVERY}" >> "$GITHUB_OUTPUT"
    # `policy=fail` likewise comes from the scanner, which knows WHICH policy failed.
    # Exit 2 has two causes and they are not interchangeable: the caller's own --fail-on
    # threshold, and the tenant policy the platform sends back with the ingest response.
    # Which one fired is knowable here without asking the scanner, because --fail-on is
    # only ever passed when IN_FAIL_ON is set - so an empty threshold at exit 2 can only
    # be the policy.
    #
    # This mattered more than a wording nit. `::error::` is what GitHub surfaces on the
    # pull request, so when the policy blocked, the ONLY message a reviewer saw was
    # "findings at or above '' are present" - an empty threshold, attributed to the
    # wrong decision-maker - while the scanner's accurate sentence stayed in the log.
    if [ -n "${IN_FAIL_ON}" ]; then
      vbz_verdict error Visiblaze "visiblaze-sast: findings at or above '${IN_FAIL_ON}' are present"
    else
      vbz_verdict error Visiblaze "visiblaze-sast: this change introduced findings your organisation's pull-request policy blocks on - the run log names them and says which are new"
    fi
    exit 2
    ;;
  *)
    bail warning "the scan did not complete (exit ${RC})"
    ;;
esac


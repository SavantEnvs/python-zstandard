#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Upstream's own pytest suite (tests/), run the way upstream CI does (.github/workflows/test.yml):
# ZSTD_SLOW_TESTS=1 enables the slow and hypothesis *_fuzzing tests, with the "ci" hypothesis profile
# from tests/conftest.py. --hypothesis-seed=0 keeps the generated examples the same on every run.
# The interpreter is mayhem/out/python3 (built by build.sh) against the in-place C backend.
PY="$SRC/mayhem/out/python3"
if [ ! -x "$PY" ] || ! ls "$SRC"/zstandard/backend_c*.so >/dev/null 2>&1; then
  echo "test.sh: $PY or the in-place backend is missing — run mayhem/build.sh first" >&2
  emit_ctrf "pytest" 0 1 0
  exit 1
fi
if ! PYTHONHOME=/usr "$PY" -c 'import pytest, hypothesis' 2>/dev/null; then
  echo "test.sh: pytest/hypothesis missing (python3-pytest, python3-hypothesis in mayhem/Dockerfile)" >&2
  emit_ctrf "pytest" 0 1 0
  exit 1
fi
log="$(mktemp)"
PYTHONHOME=/usr PYTHONDONTWRITEBYTECODE=1 PYTHON_ZSTANDARD_IMPORT_POLICY=cext \
  ZSTD_SLOW_TESTS=1 HYPOTHESIS_PROFILE=ci \
  "$PY" -m pytest -p no:cacheprovider -rfE --hypothesis-profile=ci --hypothesis-seed=0 tests 2>&1 | tee "$log"
# Final summary line, e.g. "==== 290 passed, 5 skipped in 61.2s ====".
summary="$(grep -E '^=+ .* in [0-9.]+s' "$log" | tail -1)"
num() { printf '%s\n' "$summary" | grep -oE "[0-9]+ $1" | tail -1 | cut -d' ' -f1; }
p="$(num passed)"; f="$(num failed)"; e="$(num 'errors?')"; s="$(num skipped)"; xf="$(num xfailed)"; xp="$(num xpassed)"
passed="${p:-0}"
failed=$(( ${f:-0} + ${e:-0} + ${xp:-0} ))
skipped=$(( ${s:-0} + ${xf:-0} ))
# A run that executed nothing is a failure, not a pass.
if [ -z "$summary" ] || [ $(( passed + failed )) -eq 0 ]; then failed=$(( failed + 1 )); passed=0; fi
rm -f "$log"
emit_ctrf "pytest" "$passed" "$failed" "$skipped"

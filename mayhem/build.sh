#!/usr/bin/env bash
#
# mayhem/build.sh — build python-zstandard's fuzz targets and its test suite.
#
# Fuzz targets: the C extension (c-ext/backend_c.c, a unity build that #includes every c-ext/*.c and
# the vendored single-file libzstd zstd/zstd.c — exactly what setup_zstd.py compiles) is compiled
# with $SANITIZER_FLAGS + $DEBUG_FLAGS + coverage into each harness binary, which embeds the distro
# CPython (libpython3.13, uninstrumented like any apt library) and registers the extension as the
# builtin module `zstandard.backend_c`. Each target is the same harness (mayhem/harnesses/pyfuzz.c)
# bound to one driver function of mayhem/harnesses/fuzz_zstd.py (listed in mayhem/targets.txt).
#
# Test suite: the extension built the upstream way (setup.py build_ext --inplace, normal flags), plus
# mayhem/out/python3, a CPython main() linked from this tree that mayhem/test.sh runs the suite with.
#
# Outputs go to mayhem/out/ (gitignored). Re-runnable and offline: only apt packages are used.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS
cd "$SRC"

OUT="$SRC/mayhem/out"
mkdir -p "$OUT"
PYCFLAGS="$(python3-config --includes)"
PYLIBS="$(python3-config --embed --ldflags)"

# Same defines setup_zstd.py passes for the bundled single-file zstd.
EXT_DEFS="-DZSTD_MULTITHREAD -DZSTD_SINGLE_FILE -DZSTDLIB_VISIBLE= -DZDICTLIB_VISIBLE= -DZSTDERRORLIB_VISIBLE="
EXT_INC="-I$SRC/c-ext -I$SRC/zstd"

# 1) The extension, sanitized and coverage-instrumented (fuzzer-no-link), compiled once.
# -fno-sanitize=function: the extension hands its worker functions (e.g. decompress_worker(DecompressorWorkerState *))
# to zstd's POOL as void (*)(void *), which UBSan's function check flags on every multi-threaded call; ASan and the
# rest of UBSan stay on and halting.
$CC $SANITIZER_FLAGS -fno-sanitize=function $DEBUG_FLAGS -fsanitize=fuzzer-no-link -O1 -pthread $EXT_DEFS $EXT_INC $PYCFLAGS \
    -c "$SRC/c-ext/backend_c.c" -o "$OUT/backend_c.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

# 2) One libFuzzer binary + one standalone reproducer per driver function.
while read -r fn; do
    [ -n "$fn" ] || continue
    defs=(-DPYFUZZ_ROOT="\"$SRC\"" -DPYFUZZ_FUNC="\"$fn\"")
    $CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 "${defs[@]}" $PYCFLAGS \
        -c "$SRC/mayhem/harnesses/pyfuzz.c" -o "$OUT/pyfuzz_$fn.o"
    $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE -pthread \
        "$OUT/pyfuzz_$fn.o" "$OUT/backend_c.o" "$OUT/lsan_off.o" $PYLIBS -o "$OUT/fuzz_$fn"
    $CXX $SANITIZER_FLAGS $DEBUG_FLAGS -pthread "$OUT/standalone_main.o" \
        "$OUT/pyfuzz_$fn.o" "$OUT/backend_c.o" "$OUT/lsan_off.o" $PYLIBS -o "$OUT/fuzz_$fn-standalone"
done < "$SRC/mayhem/targets.txt"

# 3) Test suite, normal flags: the in-place extension the upstream way, and the interpreter test.sh uses.
env -u CFLAGS -u LDFLAGS CC="$CC" ZSTD_EXTRA_COMPILER_ARGS="$COVERAGE_FLAGS" \
    python3 setup.py --no-cffi-backend build_ext --inplace -j "$MAYHEM_JOBS"
$CC -O2 $COVERAGE_FLAGS $PYCFLAGS "$SRC/mayhem/harnesses/python_main.c" $PYLIBS -o "$OUT/python3"
echo "build.sh: done"

#!/usr/bin/env bash
# mayhem/build.sh — build siege with ASan+UBSan, its libFuzzer harnesses (+ standalone
# reproducers), and the functional self-test (normal flags). Idempotent and offline.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# Fuzz harness list (each mayhem/harnesses/<name>.c -> /mayhem/<name> + <name>-standalone).
HARNESSES="fuzz_http_response fuzz_auth_challenge fuzz_html_parser fuzz_url fuzz_cookie fuzz_date fuzz_ftp_reply fuzz_urls_file"
# plus the siegerc file-input target /mayhem/siege_siegerc (step 1b).

# SanCov for libFuzzer on the project objects and the harnesses (the libFuzzer runtime itself is
# linked only into the fuzz binaries via $LIB_FUZZING_ENGINE).
FUZZ_CFLAGS="-fsanitize=fuzzer-no-link"
# UBSan's `function` check is relaxed (only it): siege's containers call typed destructors such as
# date_destroy(DATE) through a void (*)(void *) pointer (hash.c:290, array.c), which fires on every
# cache/hash teardown. ASan and every other UBSan check stay on and halting.
RELAX_FLAGS="-fno-sanitize=function"
FUZZ_CFLAGS="$FUZZ_CFLAGS $RELAX_FLAGS"

# 1) Upstream's own build: bootstrap (autoreconf) + configure + make, with the fuzz flags so the
#    project objects (src/*.o) are instrumented. configure regenerates include/config.h.
[ -x configure ] || sh utils/bootstrap
./configure --with-ssl=/usr --with-zlib=/usr CC="$CC" \
    CFLAGS="$SANITIZER_FLAGS $FUZZ_CFLAGS $DEBUG_FLAGS" LDFLAGS="$SANITIZER_FLAGS $FUZZ_CFLAGS"
make -j"$MAYHEM_JOBS"

# All project objects except main.o (the harness defines `struct CONFIG my`, as main.c does).
OBJS=$(ls src/*.o | grep -v '^src/main\.o$')
LIBS="-lssl -lcrypto -lz -lpthread -lm"
INC="-I$SRC/src -I$SRC/include -DHAVE_CONFIG_H"

mkdir -p mayhem/build-fuzz
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o mayhem/build-fuzz/lsan_off.o
$CC $SANITIZER_FLAGS $FUZZ_CFLAGS $DEBUG_FLAGS $INC -c mayhem/harnesses/fuzz_common.c -o mayhem/build-fuzz/fuzz_common.o
for h in $HARNESSES; do
  $CC $SANITIZER_FLAGS $FUZZ_CFLAGS $DEBUG_FLAGS $INC -c "mayhem/harnesses/$h.c" -o "mayhem/build-fuzz/$h.o"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "mayhem/build-fuzz/$h.o" \
      mayhem/build-fuzz/fuzz_common.o mayhem/build-fuzz/lsan_off.o $OBJS $LIBS -o "/mayhem/$h"
  $CC $SANITIZER_FLAGS $FUZZ_CFLAGS $DEBUG_FLAGS "$STANDALONE_FUZZ_MAIN" "mayhem/build-fuzz/$h.o" \
      mayhem/build-fuzz/fuzz_common.o mayhem/build-fuzz/lsan_off.o $OBJS $LIBS -o "/mayhem/$h-standalone"
done

# 1b) siegerc (config file) target: load_conf() ends the process with exit(1) on some malformed
#     directives (NOTIFY(FATAL)), so it is fuzzed as a FILE-input target through the real CLI,
#     `siege -C -R <file>` (parse the given siegerc, print the configuration), built with AFL
#     instrumentation (its own objects in mayhem/build-afl, gitignored) plus ASan+UBSan.
: "${AFL_CC:=afl-clang-fast}"
mkdir -p mayhem/build-afl
AOBJS=""
for f in src/*.c; do
  b=$(basename "$f" .c)
  AFL_QUIET=1 $AFL_CC $SANITIZER_FLAGS $RELAX_FLAGS $DEBUG_FLAGS $INC -D_REENTRANT -w -c "$f" -o "mayhem/build-afl/$b.o"
  AOBJS="$AOBJS mayhem/build-afl/$b.o"
done
AFL_QUIET=1 $AFL_CC $SANITIZER_FLAGS $RELAX_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o mayhem/build-afl/lsan_off_afl.o
AFL_QUIET=1 $AFL_CC $SANITIZER_FLAGS $RELAX_FLAGS $DEBUG_FLAGS $AOBJS mayhem/build-afl/lsan_off_afl.o $LIBS -o /mayhem/siege_siegerc

# 2) Functional self-test, built with NORMAL flags from the same sources (independent objects in
#    mayhem/build-test, gitignored) so test.sh only runs it.
mkdir -p mayhem/build-test
TOBJS=""
for f in src/*.c; do
  b=$(basename "$f" .c); [ "$b" = main ] && continue
  $CC -O1 -g $COVERAGE_FLAGS $INC -w -c "$f" -o "mayhem/build-test/$b.o"
  TOBJS="$TOBJS mayhem/build-test/$b.o"
done
$CC -O1 -g $COVERAGE_FLAGS $INC -c mayhem/tests/selftest.c -o mayhem/build-test/selftest.o
$CC -O1 -g $COVERAGE_FLAGS $INC -c mayhem/harnesses/fuzz_common.c -o mayhem/build-test/fuzz_common.o
$CC $COVERAGE_FLAGS mayhem/build-test/selftest.o mayhem/build-test/fuzz_common.o $TOBJS $LIBS -o mayhem/build-test/siege_selftest

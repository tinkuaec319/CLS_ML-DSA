#!/bin/sh
# Build liboqs (ML-DSA only) and the reference implementation, then run it.
# Usage: ./build.sh [iterations]
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
LIBOQS=${LIBOQS:-$HERE/liboqs}
if [ ! -f "$LIBOQS/build/lib/liboqs.a" ]; then
  [ -d "$LIBOQS" ] || git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git "$LIBOQS"
  cmake -S "$LIBOQS" -B "$LIBOQS/build" -GNinja -DCMAKE_BUILD_TYPE=Release \
        -DOQS_MINIMAL_BUILD="SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87" \
        -DOQS_USE_OPENSSL=OFF -DOQS_BUILD_ONLY_LIB=ON
  ninja -C "$LIBOQS/build"
fi
gcc -O2 -Wall -Wextra -std=c11 -I"$LIBOQS/build/include" "$HERE/mldsa_cls.c" \
    "$LIBOQS/build/lib/liboqs.a" -o "$HERE/mldsa_cls"
"$HERE/mldsa_cls" "${1:-1000}"

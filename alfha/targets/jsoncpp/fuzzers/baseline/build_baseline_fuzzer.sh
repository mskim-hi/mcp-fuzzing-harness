#!/usr/bin/env bash
set -euo pipefail

# Baseline Fuzzer Builder
# Builds baseline JsonCpp fuzzer and ALFHA fuzzer for comparison

ROOT="$(cd "$(dirname "$0")" && pwd)"
JSONCPP_SRC="/home/minseo/alfha/targets/jsoncpp/target"
OUT_COV_DIR="$ROOT/out_cov"
BUILD_DIR="$ROOT/build"

# Create directories
mkdir -p "$OUT_COV_DIR" "$BUILD_DIR"

# Toolchain configuration
: "${CC:=clang}"
: "${CXX:=clang++}"
: "${CFLAGS:=-O1 -g -fno-omit-frame-pointer -fprofile-instr-generate -fcoverage-mapping}"
: "${CXXFLAGS:=-O1 -g -fno-omit-frame-pointer -std=c++17 -fprofile-instr-generate -fcoverage-mapping}"
: "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"

echo "[BUILD] Baseline Fuzzer Suite"
echo "[INFO] Building JsonCpp baseline and ALFHA fuzzers with coverage"

# Build JsonCpp with coverage
echo "[*] Building JsonCpp library with coverage..."
JSONCPP_BUILD="$BUILD_DIR/jsoncpp"
mkdir -p "$JSONCPP_BUILD"

cmake -S "$JSONCPP_SRC" -B "$JSONCPP_BUILD" \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
  -DCMAKE_EXE_LINKER_FLAGS="-fprofile-instr-generate" \
  -DCMAKE_SHARED_LINKER_FLAGS="-fprofile-instr-generate" \
  -DBUILD_SHARED_LIBS=OFF \
  -DJSONCPP_WITH_TESTS=ON \
  -DJSONCPP_WITH_POST_BUILD_UNITTEST=OFF \
  -G "Unix Makefiles" >/dev/null 2>&1

cmake --build "$JSONCPP_BUILD" -j"$(nproc)" >/dev/null 2>&1

JSONCPP_LIB="$JSONCPP_BUILD/lib/libjsoncpp.a"
if [[ ! -f "$JSONCPP_LIB" ]]; then
  echo "[ERROR] JsonCpp library not found: $JSONCPP_LIB"
  exit 1
fi

echo "[*] JsonCpp library built successfully"

# Build original JsonCpp fuzzer (fixed version)
echo "[*] Building baseline JsonCpp fuzzer..."
if [[ -f "$ROOT/fixed_jsoncpp_fuzzer.cpp" ]]; then
  BASELINE_SRC="$ROOT/fixed_jsoncpp_fuzzer.cpp"
else
  BASELINE_SRC="$JSONCPP_SRC/src/test_lib_json/fuzz.cpp"
fi

"$CXX" $CXXFLAGS \
  -I"$JSONCPP_SRC/include" \
  -I"$JSONCPP_SRC/src/lib_json" \
  $LIB_FUZZING_ENGINE \
  "$BASELINE_SRC" \
  -o "$OUT_COV_DIR/baseline_fuzzer" \
  "$JSONCPP_LIB"

echo "[*] Baseline JsonCpp fuzzer built"

# Build ALFHA fuzzer if source exists
if [[ -f "$ROOT/alfha_standalone.cpp" ]]; then
  echo "[*] Building ALFHA fuzzer..."
  
  "$CXX" $CXXFLAGS \
    -I"$JSONCPP_SRC/include" \
    -I"$JSONCPP_SRC/src/lib_json" \
    $LIB_FUZZING_ENGINE \
    "$ROOT/alfha_standalone.cpp" \
    "$JSONCPP_SRC/src/lib_json/json_reader.cpp" \
    "$JSONCPP_SRC/src/lib_json/json_writer.cpp" \
    "$JSONCPP_SRC/src/lib_json/json_value.cpp" \
    -o "$OUT_COV_DIR/alfha_fuzzer"
  
  echo "[*] ALFHA fuzzer built"
else
  echo "[SKIP] ALFHA fuzzer source not found"
fi

echo "[SUCCESS] Baseline fuzzer suite built successfully"
echo "[INFO] Fuzzers available in: $OUT_COV_DIR"
ls -la "$OUT_COV_DIR/"
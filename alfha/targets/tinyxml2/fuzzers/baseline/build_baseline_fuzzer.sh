#!/bin/bash
set -e

# Baseline TinyXML2 Fuzzer Build Script
# Builds OSS-Fuzz xmltest and xmltest2 fuzzers with coverage instrumentation

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR="$(cd "${SCRIPT_DIR}/../../target" && pwd)"
FUZZER_DIR="${SCRIPT_DIR}"

HARNESS_DIR="$SCRIPT_DIR/harnesses/ossfuzz_tinyxml2"
OUT_DIR="$SCRIPT_DIR/out"

echo "=
 Baseline TinyXML2 Fuzzer Build"
echo "================================="
echo "=� Target: $TARGET_DIR"
echo "=� Output: $OUT_DIR"
echo ""

# Check if target library exists
if [ ! -f "$TARGET_DIR/tinyxml2.cpp" ]; then
    echo "L Error: tinyxml2.cpp not found at $TARGET_DIR/tinyxml2.cpp"
    echo "   Please ensure the target source is available"
    exit 1
fi

# Create output directory
mkdir -p "$OUT_DIR"

echo "=' Building TinyXML2 library with coverage instrumentation..."

# Build TinyXML2 library
cd "$TARGET_DIR"
clang++ -fprofile-instr-generate -fcoverage-mapping -O2 -g -c -o tinyxml2_cov.o tinyxml2.cpp
ar rcs libtinyxml2_cov.a tinyxml2_cov.o

if [ $? -ne 0 ]; then
    echo "L TinyXML2 library build failed!"
    exit 1
fi

cd "$SCRIPT_DIR"

echo "=' Building xmltest fuzzer with coverage instrumentation..."

# Build xmltest fuzzer
clang++ -fprofile-instr-generate -fcoverage-mapping -fsanitize=fuzzer \
         -I"$TARGET_DIR" -O2 -g -std=c++11 \
         "$HARNESS_DIR/xmltest.cpp" \
         "$TARGET_DIR/libtinyxml2_cov.a" \
         -o "$OUT_DIR/xmltest"

if [ $? -ne 0 ]; then
    echo "L xmltest build failed!"
    exit 1
fi

echo "=' Building xmltest2 fuzzer with coverage instrumentation..."

# Build xmltest2 fuzzer
clang++ -fprofile-instr-generate -fcoverage-mapping -fsanitize=fuzzer \
         -I"$TARGET_DIR" -O2 -g -std=c++11 \
         "$HARNESS_DIR/xmltest2.cpp" \
         "$TARGET_DIR/libtinyxml2_cov.a" \
         -o "$OUT_DIR/xmltest2"

if [ $? -ne 0 ]; then
    echo "L xmltest2 build failed!"
    exit 1
fi

# Copy dictionary and options files
if [ -f "$HARNESS_DIR/xml.dict" ]; then
    cp "$HARNESS_DIR/xml.dict" "$OUT_DIR/"
fi

if [ -f "$HARNESS_DIR/xmltest.options" ]; then
    cp "$HARNESS_DIR/xmltest.options" "$OUT_DIR/"
fi

if [ -f "$HARNESS_DIR/xmltest2.options" ]; then
    cp "$HARNESS_DIR/xmltest2.options" "$OUT_DIR/"
fi

echo " Build successful!"
echo ""
echo "=� Built binaries:"
ls -la "$OUT_DIR/"
echo ""
echo "=� Ready to run: ./run_baseline_fuzzer.sh"
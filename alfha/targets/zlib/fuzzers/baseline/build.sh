#!/bin/bash
set -e

# Baseline zlib Fuzzer Build Script
# Builds OSS-Fuzz compress_fuzzer with coverage instrumentation

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR="$ROOT/../../target"
HARNESS_DIR="$ROOT/harnesses/ossfuzz_zlib"
OUT_DIR="$ROOT/out"

echo "🔍 Baseline zlib Fuzzer Build"
echo "============================="
echo "📁 Target: $TARGET_DIR"
echo "📁 Output: $OUT_DIR"
echo ""

# Check if target library exists
if [ ! -f "$TARGET_DIR/libz.a" ]; then
    echo "❌ Error: libz.a not found at $TARGET_DIR/libz.a"
    echo "   Please build the target library first"
    exit 1
fi

# Create output directory
mkdir -p "$OUT_DIR"

echo "🔧 Building compress_fuzzer with coverage instrumentation..."

# Build compress_fuzzer
clang -fprofile-instr-generate -fcoverage-mapping -fsanitize=fuzzer \
      -I"$TARGET_DIR" -O2 -g \
      "$HARNESS_DIR/compress_fuzzer.c" \
      "$TARGET_DIR/libz.a" \
      -o "$OUT_DIR/compress_fuzzer"

if [ $? -eq 0 ]; then
    echo "✅ Build successful!"
    echo ""
    echo "📊 Built binary:"
    ls -la "$OUT_DIR/compress_fuzzer"
    echo ""
    echo "🚀 Ready to run: ./run.sh"
else
    echo "❌ Build failed!"
    exit 1
fi
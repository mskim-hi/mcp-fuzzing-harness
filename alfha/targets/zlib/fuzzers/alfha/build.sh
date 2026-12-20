#!/bin/bash
set -e

# ALFHA zlib Fuzzer Build Script
# Builds the standalone alfha fuzzer with coverage instrumentation

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR="$ROOT/../../target"
OUT_DIR="$ROOT/out"

echo "🔍 ALFHA zlib Fuzzer Build"
echo "=========================="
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

echo "🔧 Building alfha_standalone with coverage instrumentation..."

# Build standalone fuzzer
clang -fprofile-instr-generate -fcoverage-mapping -fsanitize=fuzzer \
      -I"$TARGET_DIR" -O2 -g \
      "$ROOT/alfha_standalone.c" \
      "$TARGET_DIR/libz.a" \
      -o "$OUT_DIR/alfha_standalone"

if [ $? -eq 0 ]; then
    echo "✅ Build successful!"
    echo ""
    echo "📊 Built binary:"
    ls -la "$OUT_DIR/alfha_standalone"
    echo ""
    echo "🚀 Ready to run: ./run.sh"
else
    echo "❌ Build failed!"
    exit 1
fi
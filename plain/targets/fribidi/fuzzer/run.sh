#!/bin/bash
set -euo pipefail

mkdir -p ./corpus
mkdir -p ./fuzzer/reports
mkdir -p ./fuzzer/reports/profraw

# Ensure target is configured properly
cd target && ./autogen.sh >/dev/null 2>&1 && cd ..

# Build fuzzer with all source files directly compiled with coverage instrumentation
# This ensures comprehensive coverage of the target library code
clang-14 -O1 -g -fno-omit-frame-pointer \
    -fsanitize=fuzzer,address,undefined \
    -fprofile-instr-generate -fcoverage-mapping \
    -I./target/lib -I./target \
    -DHAVE_CONFIG_H \
    -DFRIBIDI_SIZEOF_INT=4 \
    ./fuzzer/harnesses/fuzzer.c \
    $(find ./target/lib -name "*.c") \
    -o ./fuzzer/fuzzer

echo "Fuzzer built successfully with full source coverage instrumentation"

export LLVM_PROFILE_FILE="coverage-%p.profraw"

./fuzzer/fuzzer ./corpus \
    -max_total_time=600 \
    -timeout=5 \
    -rss_limit_mb=2048 \
    -print_final_stats=1

# Look for profile data files and merge them
PROFDATA_FOUND=0
PROFILE_FILES=""

if ls coverage-*.profraw >/dev/null 2>&1; then
    PROFILE_FILES="coverage-*.profraw"
    PROFDATA_FOUND=1
fi

# Check for other potential locations
for file in ./fuzzer/reports/profraw/*.profraw ./default.profraw ./target/default.profraw; do
    if [ -f "$file" ]; then
        PROFILE_FILES="$PROFILE_FILES $file"
        PROFDATA_FOUND=1
    fi
done

if [ "$PROFDATA_FOUND" = "1" ]; then
    echo "Merging coverage data..."
    llvm-profdata-14 merge -sparse $PROFILE_FILES \
        -o ./fuzzer/reports/coverage.profdata

    echo "Generating coverage reports..."
    llvm-cov-14 show ./fuzzer/fuzzer \
        -instr-profile=./fuzzer/reports/coverage.profdata \
        -format=html \
        -output-dir=./fuzzer/reports/html \
        --ignore-filename-regex='.*/fuzzer/.*' \
        >/dev/null 2>&1

    llvm-cov-14 report ./fuzzer/fuzzer \
        -instr-profile=./fuzzer/reports/coverage.profdata \
        --ignore-filename-regex='.*/fuzzer/.*' \
        > ./fuzzer/reports/coverage.txt
    
    echo ""
    echo "Coverage reports generated successfully:"
    echo "HTML: ./fuzzer/reports/html/"  
    echo "Text: ./fuzzer/reports/coverage.txt"
    
    echo ""
    echo "Coverage Summary:"
    head -20 ./fuzzer/reports/coverage.txt
else
    echo "Warning: No coverage profile data found"
    echo "The fuzzer ran successfully but coverage data was not collected"
fi
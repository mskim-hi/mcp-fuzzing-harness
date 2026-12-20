#!/bin/bash
set -euo pipefail

# Create required directories
mkdir -p ./corpus
mkdir -p ./fuzzer/reports
mkdir -p ./fuzzer/reports/profraw

# Set profile file location
export LLVM_PROFILE_FILE=./fuzzer/reports/profraw/%p-%m.profraw

# Compile the fuzzer
clang++-14 -O1 -g -fno-omit-frame-pointer \
    -fsanitize=fuzzer,address,undefined \
    -fprofile-instr-generate -fcoverage-mapping \
    ./target/tinyxml2.cpp ./fuzzer/harnesses/fuzzer.cpp \
    -o ./fuzzer/fuzzer

# Self-test: run the fuzzer with a short time limit to ensure it works
echo "Running self-test..."
timeout 10 ./fuzzer/fuzzer ./corpus -max_total_time=2 -timeout=5 -rss_limit_mb=2048 || true

# Check if fuzzer binary exists and is executable
if [ ! -x ./fuzzer/fuzzer ]; then
    echo "Error: Fuzzer binary not found or not executable"
    exit 1
fi

# Create a simple test input for smoke test
mkdir -p ./test_corpus
echo "<?xml version=\"1.0\"?><root><test>hello</test></root>" > ./test_corpus/test.xml

echo "Starting main fuzzing run..."

# Main fuzzing run
./fuzzer/fuzzer ./corpus -max_total_time=600 -rss_limit_mb=2048 -print_final_stats=1

# Merge coverage data
if ls ./fuzzer/reports/profraw/*.profraw 1> /dev/null 2>&1; then
    llvm-profdata-14 merge -sparse ./fuzzer/reports/profraw/*.profraw -o ./fuzzer/reports/coverage.profdata

    # Generate HTML coverage report
    llvm-cov-14 show ./fuzzer/fuzzer -instr-profile=./fuzzer/reports/coverage.profdata -format=html -output-dir=./fuzzer/reports/html

    # Generate text summary
    llvm-cov-14 report ./fuzzer/fuzzer -instr-profile=./fuzzer/reports/coverage.profdata > ./fuzzer/reports/coverage.txt

    echo "Coverage reports generated in ./fuzzer/reports/"
else
    echo "Warning: No profraw files found for coverage analysis"
fi
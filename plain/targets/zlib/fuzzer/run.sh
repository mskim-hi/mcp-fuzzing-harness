#!/bin/bash
set -euo pipefail

# Create required directories
mkdir -p ./corpus
mkdir -p ./fuzzer/reports
mkdir -p ./fuzzer/reports/profraw

# Set environment variable for profile data
export LLVM_PROFILE_FILE=./fuzzer/reports/profraw/%p-%m.profraw

# Build zlib library
echo "Building zlib library..."
cd ./target
make clean || true
./configure
make CC=clang-14 CFLAGS="-O1 -g -fno-omit-frame-pointer -fprofile-instr-generate -fcoverage-mapping"
cd ..

# Build fuzzer
echo "Building fuzzer..."
clang-14 -O1 -g -fno-omit-frame-pointer \
    -fsanitize=fuzzer,address,undefined \
    -fprofile-instr-generate -fcoverage-mapping \
    -I./target \
    ./fuzzer/harnesses/fuzzer.c \
    ./target/libz.a \
    -o ./fuzzer/fuzzer


# Main fuzzing run
./fuzzer/fuzzer ./corpus -max_total_time=600 -rss_limit_mb=2048 -print_final_stats=1

# Coverage report generation
echo "Generating coverage reports..."

# Merge profraw files
llvm-profdata-14 merge -sparse ./fuzzer/reports/profraw/*.profraw -o ./fuzzer/reports/coverage.profdata

# HTML report
llvm-cov-14 show ./fuzzer/fuzzer -instr-profile=./fuzzer/reports/coverage.profdata -format=html -output-dir=./fuzzer/reports/html

# Text summary
llvm-cov-14 report ./fuzzer/fuzzer -instr-profile=./fuzzer/reports/coverage.profdata > ./fuzzer/reports/coverage.txt

echo "Fuzzing completed. Coverage reports available in ./fuzzer/reports/"
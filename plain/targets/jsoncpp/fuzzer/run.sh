#!/bin/bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR="$SCRIPT_DIR/../target"

mkdir -p ./corpus
mkdir -p ./fuzzer/reports
mkdir -p ./fuzzer/reports/profraw

export LLVM_PROFILE_FILE=./fuzzer/reports/profraw/%p-%m.profraw

echo "Building fuzzer..."
clang++-14 -O1 -g -fno-omit-frame-pointer \
    -fsanitize=fuzzer,address,undefined \
    -fprofile-instr-generate -fcoverage-mapping \
    -I"$TARGET_DIR/include" \
    "$TARGET_DIR/src/lib_json/json_reader.cpp" \
    "$TARGET_DIR/src/lib_json/json_value.cpp" \
    "$TARGET_DIR/src/lib_json/json_writer.cpp" \
    ./fuzzer/harnesses/fuzzer.cpp \
    -o ./fuzzer/fuzzer

echo "Running fuzzer for 600 seconds..."
./fuzzer/fuzzer ./corpus -max_total_time=600 -rss_limit_mb=2048 -print_final_stats=1

echo "Generating coverage report..."
llvm-profdata-14 merge -sparse ./fuzzer/reports/profraw/*.profraw -o ./fuzzer/reports/coverage.profdata

llvm-cov-14 show ./fuzzer/fuzzer -instr-profile=./fuzzer/reports/coverage.profdata -format=html -output-dir=./fuzzer/reports/html

llvm-cov-14 report ./fuzzer/fuzzer -instr-profile=./fuzzer/reports/coverage.profdata > ./fuzzer/reports/coverage.txt

echo "Fuzzing completed. Reports available in ./fuzzer/reports/"
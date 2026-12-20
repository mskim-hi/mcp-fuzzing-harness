#!/bin/bash
set -euo pipefail

export LLVM_PROFILE_FILE=./fuzzer/reports/profraw/%p-%m.profraw

mkdir -p ./corpus
mkdir -p ./fuzzer/reports
mkdir -p ./fuzzer/reports/profraw

echo "Building fuzzer..."
clang-14 -O1 -g -fno-omit-frame-pointer \
  -fsanitize=fuzzer,address,undefined \
  -fprofile-instr-generate -fcoverage-mapping \
  ./fuzzer/harnesses/fuzzer.c \
  ./target/sqlite3.c \
  -o ./fuzzer/fuzzer

echo "Starting fuzzing..."
./fuzzer/fuzzer ./corpus -max_total_time=600 -rss_limit_mb=2048 -print_final_stats=1

echo "Generating coverage report..."
llvm-profdata-14 merge -sparse ./fuzzer/reports/profraw/*.profraw -o ./fuzzer/reports/coverage.profdata

llvm-cov-14 show ./fuzzer/fuzzer -instr-profile=./fuzzer/reports/coverage.profdata -format=html -output-dir=./fuzzer/reports/html \
  -ignore-filename-regex=".*fuzzer/harnesses.*" \
  target/

llvm-cov-14 report ./fuzzer/fuzzer -instr-profile=./fuzzer/reports/coverage.profdata \
  -ignore-filename-regex=".*fuzzer/harnesses.*" \
  target/ > ./fuzzer/reports/coverage.txt

echo "Fuzzing complete. Coverage report generated in ./fuzzer/reports/"
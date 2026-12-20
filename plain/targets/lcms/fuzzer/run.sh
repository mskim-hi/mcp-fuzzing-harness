#!/bin/bash
set -euo pipefail

mkdir -p ./corpus
mkdir -p ./fuzzer/reports
mkdir -p ./fuzzer/reports/profraw

export LLVM_PROFILE_FILE=./fuzzer/reports/profraw/%p-%m.profraw

clang-14 -O1 -g -fno-omit-frame-pointer \
    -fsanitize=fuzzer,address,undefined \
    -fprofile-instr-generate -fcoverage-mapping \
    -I./target/include \
    -I./target/src \
    ./fuzzer/harnesses/fuzzer.c \
    ./target/src/*.c \
    -o ./fuzzer/fuzzer \
    -lm

./fuzzer/fuzzer ./corpus \
    -detect_leaks=0 \
    -max_total_time=600 \
    -timeout=5 \
    -rss_limit_mb=2048 \
    -print_final_stats=1

llvm-profdata-14 merge -sparse ./fuzzer/reports/profraw/*.profraw \
    -o ./fuzzer/reports/coverage.profdata

llvm-cov-14 show ./fuzzer/fuzzer \
    -instr-profile=./fuzzer/reports/coverage.profdata \
    -format=html \
    -output-dir=./fuzzer/reports/html \
    --ignore-filename-regex='.*/fuzzer/.*'

llvm-cov-14 report ./fuzzer/fuzzer \
    -instr-profile=./fuzzer/reports/coverage.profdata \
    --ignore-filename-regex='.*/fuzzer/.*' \
    > ./fuzzer/reports/coverage.txt
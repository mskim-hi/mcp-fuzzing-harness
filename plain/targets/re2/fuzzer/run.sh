#!/bin/bash
set -euo pipefail

mkdir -p ./corpus
mkdir -p ./fuzzer/reports
mkdir -p ./fuzzer/reports/profraw

export LLVM_PROFILE_FILE=./fuzzer/reports/profraw/%p-%m.profraw

echo "Building fuzzer..."
clang++-14 \
    -std=c++17 \
    -O1 -g -fno-omit-frame-pointer \
    -fsanitize=fuzzer,address,undefined \
    -fprofile-instr-generate -fcoverage-mapping \
    -I./target \
    ./fuzzer/harnesses/fuzzer.cpp \
    ./target/re2/bitmap256.cc \
    ./target/re2/unicode_casefold.cc \
    ./target/re2/unicode_groups.cc \
    ./target/re2/perl_groups.cc \
    ./target/util/rune.cc \
    ./target/util/strutil.cc \
    ./target/util/pcre.cc \
    -o ./fuzzer/fuzzer

echo "Running fuzzer..."
./fuzzer/fuzzer ./corpus \
    -max_total_time=10 \
    -timeout=5 \
    -rss_limit_mb=2048 \
    -print_final_stats=1

echo "Generating coverage report..."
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

echo "Coverage report generated in ./fuzzer/reports/"
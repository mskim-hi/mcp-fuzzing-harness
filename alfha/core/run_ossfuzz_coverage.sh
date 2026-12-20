#!/bin/bash
set -euo pipefail

############################################
# UNIVERSAL OSS-FUZZ COVERAGE SCRIPT
# Supports all OSS-Fuzz projects (lcms, fribidi, re2, jsoncpp, etc.)
#
# Usage:
#   ./run_ossfuzz_coverage.sh <project> <fuzz_time_sec>
############################################

if [ $# -ne 2 ]; then
  echo "Usage: $0 <project> <fuzz_time_seconds>"
  exit 1
fi

PROJECT="$1"
FUZZ_TIME="$2"

OSSFUZZ_ROOT="/tmp/oss-fuzz"
OUT_DIR="${OSSFUZZ_ROOT}/build/out/${PROJECT}"
ALFHA_REPORT_DIR="$HOME/alfha/${PROJECT}/fuzzers/baseline/reports"

mkdir -p "${ALFHA_REPORT_DIR}"
cd "${OSSFUZZ_ROOT}"

echo "==========================================="
echo " Universal OSS-Fuzz Coverage Runner"
echo " Project: ${PROJECT}"
echo " Time:    ${FUZZ_TIME}s"
echo "==========================================="

############################################
# STEP 1 — Build Image
############################################
echo "[1/7] Building Docker image..."
python3 infra/helper.py build_image "${PROJECT}"

############################################
# STEP 2 — Build Fuzzers (coverage)
############################################
echo "[2/7] Building fuzzers (coverage mode)..."
python3 infra/helper.py build_fuzzers "${PROJECT}" --sanitizer=coverage


############################################
# STEP 3 — Detect fuzzers in OUT_DIR
############################################
echo "[3/7] Detecting fuzzers..."

FUZZERS=($(find "$OUT_DIR" -maxdepth 1 -type f \
    -executable \
    -name "*fuzzer*" \
    ! -name "*.zip" \
    ! -name "*.options" \
    -printf "%f\n"))

if [ ${#FUZZERS[@]} -eq 0 ]; then
  echo "❌ No valid fuzzers found. Something is wrong."
  exit 1
fi

echo "Detected fuzzers:"
printf "  - %s\n" "${FUZZERS[@]}"



############################################
# STEP 4 — Run each fuzzer for FUZZ_TIME seconds
############################################
echo "[4/7] Running fuzzers..."

for FZ in "${FUZZERS[@]}"; do
  echo " ▶ Running ${FZ} ..."
  python3 infra/helper.py run_fuzzer \
    "${PROJECT}" \
    "${FZ}" \
    -- -max_total_time="${FUZZ_TIME}" || true
done


############################################
# STEP 5 — Ensure profraw exists
############################################
echo "[5/7] Checking for profraw files..."

if ! ls "${OUT_DIR}"/*.profraw 1> /dev/null 2>&1; then
  echo "❌ ERROR: No profraw generated. Fuzzer may not have executed."
  exit 1
fi


############################################
# STEP 6 — Run base-runner for coverage (LLVM-matching)
############################################
echo "[6/7] Starting base-runner for LLVM coverage..."

CID=$(docker run -d --rm \
    -v "${OUT_DIR}:/out" \
    -t gcr.io/oss-fuzz-base/base-runner:latest \
    sleep infinity)

echo "  Container: $CID"

###############################
# Generate coverage inside container
###############################
docker exec "$CID" bash -c "
set -euo pipefail

echo '  - Merging raw profiles into coverage.profdata'
llvm-profdata merge -sparse /out/*.profraw -o /out/coverage.profdata

echo '  - Generating HTML report'
llvm-cov show \
  /out/${FUZZERS[0]} \
  -instr-profile=/out/coverage.profdata \
  /work \
  -format=html \
  -output-dir=/out/coverage-html \
  -ignore-filename-regex='(/usr/|/third_party/)'

echo '  - Generating summary coverage.txt'
llvm-cov report \
  /out/${FUZZERS[0]} \
  -instr-profile=/out/coverage.profdata \
  /work \
  > /out/coverage.txt

echo '  - Generating full text coverage-full.txt'
llvm-cov show \
  /out/${FUZZERS[0]} \
  -instr-profile=/out/coverage.profdata \
  /work \
  -format=text \
  > /out/coverage-full.txt

chmod -R 777 /out
"

docker stop "$CID" >/dev/null


############################################
# STEP 7 — Copy results to ALFHA
############################################
echo "[7/7] Exporting results to ALFHA..."

sudo cp -r "${OUT_DIR}/coverage-html"      "${ALFHA_REPORT_DIR}/"
sudo cp     "${OUT_DIR}/coverage.profdata" "${ALFHA_REPORT_DIR}/"
sudo cp     "${OUT_DIR}/coverage.txt"      "${ALFHA_REPORT_DIR}/"
sudo cp     "${OUT_DIR}/coverage-full.txt" "${ALFHA_REPORT_DIR}/"

echo "==========================================="
echo " ✔ Coverage HTML: ${ALFHA_REPORT_DIR}/coverage-html/index.html"
echo " ✔ Coverage TXT:  ${ALFHA_REPORT_DIR}/coverage.txt"
echo " ✔ FULL TXT:      ${ALFHA_REPORT_DIR}/coverage-full.txt"
echo "==========================================="

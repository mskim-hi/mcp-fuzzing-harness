#!/bin/bash

set -e

# Colors for output
GREEN="\\033[0;32m"
BLUE="\\033[0;34m"
RED="\\033[0;31m"
YELLOW="\\033[1;33m"
NC="\\033[0m" # No Color

echo -e "${BLUE}Building TinyXML2 ALFHA Standalone Fuzzer${NC}"
echo "========================================"

# Get absolute paths
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR="$(cd "${SCRIPT_DIR}/../../target" && pwd)"
FUZZER_DIR="${SCRIPT_DIR}"
OUTPUT_DIR="${FUZZER_DIR}/out_standalone"

echo "Script directory: $SCRIPT_DIR"
echo "Target directory: $TARGET_DIR"
echo "Fuzzer directory: $FUZZER_DIR"
echo "Output directory: $OUTPUT_DIR"

# Ensure we're in the correct directory
cd "$FUZZER_DIR"

# Create output directory
mkdir -p "$OUTPUT_DIR"

echo -e "${YELLOW}Building TinyXML2 with coverage instrumentation...${NC}"

# Build TinyXML2 with coverage flags
cd "$TARGET_DIR"
if [ ! -f "tinyxml2.cpp" ]; then
    echo -e "${RED}Error: tinyxml2.cpp not found in target directory${NC}"
    exit 1
fi

# Compile TinyXML2 with coverage
clang++ -c -fPIC -g -O1 -fsanitize=address,fuzzer-no-link -fprofile-instr-generate -fcoverage-mapping \
    -I"$TARGET_DIR" \
    -o tinyxml2_cov.o \
    tinyxml2.cpp

echo -e "${YELLOW}Building ALFHA standalone fuzzer binary...${NC}"

# Build the unified fuzzer binary
cd "$FUZZER_DIR"
clang++ -g -O1 -fsanitize=address,fuzzer -fprofile-instr-generate -fcoverage-mapping \
    -I"$TARGET_DIR" \
    -o "$OUTPUT_DIR/alfha_standalone" \
    alfha_standalone.cpp \
    "$TARGET_DIR/tinyxml2_cov.o"

if [ $? -eq 0 ]; then
    echo -e "${GREEN}Standalone fuzzer built successfully!${NC}"
    echo ""
    echo -e "${GREEN}Output binary: $OUTPUT_DIR/alfha_standalone${NC}"
    echo ""
    echo "Binary details:"
    ls -la "$OUTPUT_DIR/alfha_standalone"
    echo ""
    echo "To run the standalone fuzzer:"
    echo "  $OUTPUT_DIR/alfha_standalone -max_total_time=600 -print_coverage=1"
    echo ""
    echo "To run with specific parameters:"
    echo "  $OUTPUT_DIR/alfha_standalone -jobs=\\$(nproc) -workers=\\$(nproc) -max_total_time=600"
else
    echo -e "${RED}Build failed!${NC}"
    exit 1
fi

# Generate coverage report instructions
echo "To generate coverage report after fuzzing:"
echo "  gcov -r $TARGET_DIR/tinyxml2_cov.o"
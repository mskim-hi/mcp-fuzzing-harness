#!/bin/bash

# ALFHA Fuzzing Build Script for JsonCpp
# Builds multiple vulnerability-focused harnesses

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${GREEN}[ALFHA] Building JsonCpp Fuzzing Harnesses${NC}"

# Configuration
JSONCPP_TARGET_DIR="../../target"
BUILD_DIR="build"
CXX="${CXX:-clang++}"
CXXFLAGS="${CXXFLAGS:--g -O2 -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer}"
LDFLAGS="${LDFLAGS:-}"

# Create build directory
mkdir -p "$BUILD_DIR"

# Function to build a single harness
build_harness() {
    local harness_name="$1"
    local harness_file="harnesses/${harness_name}.cpp"
    local output_file="$BUILD_DIR/${harness_name}"
    
    echo -e "${YELLOW}[BUILD] $harness_name${NC}"
    
    if [[ ! -f "$harness_file" ]]; then
        echo -e "${RED}[ERROR] Harness file not found: $harness_file${NC}"
        return 1
    fi
    
    # Build the harness
    $CXX $CXXFLAGS \
        -I"$JSONCPP_TARGET_DIR/include" \
        -I"$JSONCPP_TARGET_DIR/src/lib_json" \
        "$harness_file" \
        "$JSONCPP_TARGET_DIR/src/lib_json/json_reader.cpp" \
        "$JSONCPP_TARGET_DIR/src/lib_json/json_writer.cpp" \
        "$JSONCPP_TARGET_DIR/src/lib_json/json_value.cpp" \
        $LDFLAGS \
        -o "$output_file"
    
    if [[ $? -eq 0 ]]; then
        echo -e "${GREEN}[SUCCESS] Built $harness_name${NC}"
        return 0
    else
        echo -e "${RED}[FAILED] Failed to build $harness_name${NC}"
        return 1
    fi
}

# Build coverage-enabled version for analysis
build_coverage_harness() {
    local harness_name="$1"
    local harness_file="harnesses/${harness_name}.cpp"
    local output_file="$BUILD_DIR/${harness_name}_cov"
    
    echo -e "${YELLOW}[BUILD-COV] $harness_name coverage version${NC}"
    
    if [[ ! -f "$harness_file" ]]; then
        echo -e "${RED}[ERROR] Harness file not found: $harness_file${NC}"
        return 1
    fi
    
    # Build with coverage
    $CXX -g -O2 -fprofile-instr-generate -fcoverage-mapping \
        -I"$JSONCPP_TARGET_DIR/include" \
        -I"$JSONCPP_TARGET_DIR/src/lib_json" \
        "$harness_file" \
        "$JSONCPP_TARGET_DIR/src/lib_json/json_reader.cpp" \
        "$JSONCPP_TARGET_DIR/src/lib_json/json_writer.cpp" \
        "$JSONCPP_TARGET_DIR/src/lib_json/json_value.cpp" \
        -o "$output_file"
    
    if [[ $? -eq 0 ]]; then
        echo -e "${GREEN}[SUCCESS] Built $harness_name coverage version${NC}"
        return 0
    else
        echo -e "${RED}[FAILED] Failed to build $harness_name coverage version${NC}"
        return 1
    fi
}

# Initialize counters
SUCCESSFUL_BUILDS=0
FAILED_BUILDS=0

# Build standalone combined fuzzer (primary)
echo -e "${YELLOW}[BUILD] ALFHA Standalone Fuzzer${NC}"

STANDALONE_OUTPUT="$BUILD_DIR/alfha_standalone"
STANDALONE_COV_OUTPUT="$BUILD_DIR/alfha_standalone_cov"

# Build standalone fuzzer with fuzzing instrumentation
if $CXX $CXXFLAGS \
    -I"$JSONCPP_TARGET_DIR/include" \
    -I"$JSONCPP_TARGET_DIR/src/lib_json" \
    "alfha_standalone.cpp" \
    "$JSONCPP_TARGET_DIR/src/lib_json/json_reader.cpp" \
    "$JSONCPP_TARGET_DIR/src/lib_json/json_writer.cpp" \
    "$JSONCPP_TARGET_DIR/src/lib_json/json_value.cpp" \
    $LDFLAGS \
    -o "$STANDALONE_OUTPUT"; then
    echo -e "${GREEN}[SUCCESS] Built ALFHA standalone fuzzer${NC}"
    ((SUCCESSFUL_BUILDS++))
else
    echo -e "${RED}[FAILED] Failed to build ALFHA standalone fuzzer${NC}"
    ((FAILED_BUILDS++))
fi

# Build standalone fuzzer with coverage instrumentation
if $CXX -g -O2 -fprofile-instr-generate -fcoverage-mapping -fsanitize=fuzzer \
    -I"$JSONCPP_TARGET_DIR/include" \
    -I"$JSONCPP_TARGET_DIR/src/lib_json" \
    "alfha_standalone.cpp" \
    "$JSONCPP_TARGET_DIR/src/lib_json/json_reader.cpp" \
    "$JSONCPP_TARGET_DIR/src/lib_json/json_writer.cpp" \
    "$JSONCPP_TARGET_DIR/src/lib_json/json_value.cpp" \
    -o "$STANDALONE_COV_OUTPUT"; then
    echo -e "${GREEN}[SUCCESS] Built ALFHA standalone fuzzer (coverage)${NC}"
    ((SUCCESSFUL_BUILDS++))
else
    echo -e "${RED}[FAILED] Failed to build ALFHA standalone fuzzer (coverage)${NC}"
    ((FAILED_BUILDS++))
fi

# List of harnesses to build (individual harnesses for comparison)
HARNESSES=(
    "value_manipulation_harness"
    "writer_vulnerability_harness"
    "reader_edge_cases_harness"
    "parse_serialize_roundtrip_harness"
    "error_handling_harness"
    "value_query_harness"
)

# Build individual harnesses (optional)
echo
echo -e "${YELLOW}[INFO] Building individual fuzzing harnesses (for comparison)...${NC}"

for harness in "${HARNESSES[@]}"; do
    if build_harness "$harness"; then
        ((SUCCESSFUL_BUILDS++))
        
        # Also build coverage version
        build_coverage_harness "$harness"
    else
        ((FAILED_BUILDS++))
    fi
    echo
done

# Build the existing fuzzer for comparison
echo -e "${YELLOW}[BUILD] Original jsoncpp fuzzer${NC}"
if $CXX $CXXFLAGS \
    -I"$JSONCPP_TARGET_DIR/include" \
    -I"$JSONCPP_TARGET_DIR/src/lib_json" \
    "$JSONCPP_TARGET_DIR/src/test_lib_json/fuzz.cpp" \
    "$JSONCPP_TARGET_DIR/src/lib_json/json_reader.cpp" \
    "$JSONCPP_TARGET_DIR/src/lib_json/json_writer.cpp" \
    "$JSONCPP_TARGET_DIR/src/lib_json/json_value.cpp" \
    $LDFLAGS \
    -o "$BUILD_DIR/original_fuzzer"; then
    echo -e "${GREEN}[SUCCESS] Built original fuzzer${NC}"
    ((SUCCESSFUL_BUILDS++))
else
    echo -e "${RED}[FAILED] Failed to build original fuzzer${NC}"
    ((FAILED_BUILDS++))
fi

# Summary
echo
echo -e "${GREEN}[SUMMARY]${NC}"
echo "Successful builds: $SUCCESSFUL_BUILDS"
echo "Failed builds: $FAILED_BUILDS"

if [[ $FAILED_BUILDS -eq 0 ]]; then
    echo -e "${GREEN}All harnesses built successfully!${NC}"
    
    # Create artifacts directory
    mkdir -p artifacts
    
    # List built harnesses
    echo
    echo -e "${GREEN}Built harnesses:${NC}"
    ls -la "$BUILD_DIR/" | grep -E "(harness|fuzzer)$"
    
    exit 0
else
    echo -e "${RED}Some builds failed. Check the output above.${NC}"
    exit 1
fi
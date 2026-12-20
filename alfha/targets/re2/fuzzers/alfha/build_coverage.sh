#!/bin/bash

# RE2 Coverage Build Script
# Builds all harnesses with coverage instrumentation

set -e

# Configuration
CC=/usr/bin/clang-18
CXX=/usr/bin/clang++-18
COV_FLAGS="-fprofile-instr-generate -fcoverage-mapping -O0 -g -fno-omit-frame-pointer"
RE2_ROOT="../../target"
BUILD_DIR="./build_coverage"
HARNESS_DIR="./harnesses"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}================================${NC}"
echo -e "${BLUE}RE2 Coverage Build System${NC}"
echo -e "${BLUE}================================${NC}"

# Create build directory
mkdir -p "$BUILD_DIR"

# Verify RE2 target exists
if [ ! -d "$RE2_ROOT" ]; then
    echo -e "${RED}Error: RE2 target directory not found at $RE2_ROOT${NC}"
    exit 1
fi

# Build RE2 with coverage instrumentation
echo -e "${YELLOW}Building RE2 with coverage instrumentation...${NC}"
cd "$RE2_ROOT"

# Clean previous builds
make clean 2>/dev/null || true

# Set environment for coverage build
export CC="$CC"
export CXX="$CXX" 
export CXXFLAGS="$COV_FLAGS -I../absl"
export LDFLAGS="-L../absl/build/absl/base -L../absl/build/absl/strings -L../absl/build/absl/types"

# Build RE2 with coverage
echo -e "Building RE2 library with coverage flags..."
make obj/libre2.a 2>/dev/null || {
    echo -e "${YELLOW}Standard make failed, trying alternative build...${NC}"
    make clean 2>/dev/null || true
    make -j$(nproc) 2>/dev/null || {
        echo -e "${YELLOW}Make failed, will try to use system RE2...${NC}"
    }
}

cd - > /dev/null

# Function to build coverage harness
build_coverage_harness() {
    local harness_file="$1"
    local harness_name=$(basename "$harness_file" .c)
    harness_name=$(basename "$harness_name" .cpp)
    
    local source_file="$HARNESS_DIR/$harness_file"
    local output_binary="$BUILD_DIR/${harness_name}_cov"
    
    echo -e "${YELLOW}Building coverage harness: $harness_name${NC}"
    
    if [ ! -f "$source_file" ]; then
        echo -e "${RED}  Error: Source file not found: $source_file${NC}"
        return 1
    fi
    
    # Determine if it's C++ or C
    if [[ "$harness_file" == *.cpp ]]; then
        local compiler="$CXX"
        local std_flag="-std=c++17"
    else
        local compiler="$CC"
        local std_flag=""
        # For C harnesses, add standalone flag
        COV_FLAGS="$COV_FLAGS -DSTANDALONE_BUILD"
    fi
    
    # Build command
    local build_cmd="$compiler $COV_FLAGS $std_flag -I$RE2_ROOT -I$RE2_ROOT/../absl $source_file"
    
    # Try to link with local RE2 first, fallback to system
    if [ -f "$RE2_ROOT/obj/libre2.a" ]; then
        build_cmd="$build_cmd $RE2_ROOT/obj/libre2.a"
        # Link with absl libraries if available
        if [ -d "$RE2_ROOT/../absl/build" ]; then
            ABSL_LIBS=$(find "$RE2_ROOT/../absl/build" -name "*.a" 2>/dev/null | sort | tr '\n' ' ')
            build_cmd="$build_cmd $ABSL_LIBS"
        fi
        echo -e "  Using local RE2 library"
    else
        build_cmd="$build_cmd -lre2 -labsl_base -labsl_strings"
        echo -e "  Using system RE2 library"
    fi
    
    build_cmd="$build_cmd -lpthread -o $output_binary"
    
    # Build the harness
    if eval "$build_cmd" 2>/dev/null; then
        echo -e "  ${GREEN}✓ Built successfully: $output_binary${NC}"
        return 0
    else
        echo -e "  ${RED}✗ Build failed${NC}"
        return 1
    fi
}

# Get all harness files
echo -e "${BLUE}Building all harnesses with coverage...${NC}"
harness_files=($(ls "$HARNESS_DIR"/*.c "$HARNESS_DIR"/*.cpp 2>/dev/null | sort))

if [ ${#harness_files[@]} -eq 0 ]; then
    echo -e "${RED}No harness files found in $HARNESS_DIR${NC}"
    exit 1
fi

success_count=0
total_count=${#harness_files[@]}

for harness_file in "${harness_files[@]}"; do
    harness_name=$(basename "$harness_file")
    if build_coverage_harness "$harness_name"; then
        ((success_count++))
    fi
done

# Summary
echo -e "\n${BLUE}================================${NC}"
echo -e "${BLUE}COVERAGE BUILD SUMMARY${NC}"
echo -e "${BLUE}================================${NC}"
echo -e "Successfully built: ${GREEN}$success_count${NC}/$total_count harnesses"

if [ $success_count -eq $total_count ]; then
    echo -e "${GREEN}✓ All harnesses built successfully with coverage!${NC}"
elif [ $success_count -gt 0 ]; then
    echo -e "${YELLOW}⚠ Partial build success${NC}"
else
    echo -e "${RED}✗ All coverage builds failed${NC}"
    exit 1
fi

echo -e "\n${BLUE}Coverage-instrumented binaries:${NC}"
ls -la "$BUILD_DIR"/ | grep -v "^d" | awk '{print "  " $NF}' | grep "_cov$"

echo -e "\n${BLUE}Next steps:${NC}"
echo -e "  1. Run coverage analysis: ./run_coverage.sh"
echo -e "  2. View HTML reports in: ./reports/coverage_*/html/"
echo -e "  3. Check text summaries in: ./reports/coverage_*/coverage_summary.txt"
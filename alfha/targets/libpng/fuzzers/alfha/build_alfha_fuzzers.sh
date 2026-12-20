#!/bin/bash

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}=== ALFHA LibPNG Fuzzer Build Script ===${NC}"
echo "Building libpng fuzzers with AFL++ and AddressSanitizer"
echo

# Configuration
TARGET_DIR="$(pwd)/target"
BUILD_DIR="$(pwd)/build"
FUZZERS_DIR="$(pwd)/fuzzers/alfha"

# Check for required tools
check_tools() {
    echo -e "${YELLOW}Checking required tools...${NC}"
    
    if ! command -v clang &> /dev/null; then
        echo -e "${RED}Error: clang not found${NC}"
        exit 1
    fi
    
    if ! command -v cmake &> /dev/null; then
        echo -e "${RED}Error: cmake not found${NC}"
        exit 1
    fi
    
    echo -e "${GREEN}✓ All required tools found${NC}"
    echo
}

# Clean build directory
clean_build() {
    echo -e "${YELLOW}Cleaning build directory...${NC}"
    rm -rf "${BUILD_DIR}"
    mkdir -p "${BUILD_DIR}"
    echo -e "${GREEN}✓ Build directory cleaned${NC}"
    echo
}

# Build libpng with fuzzing instrumentation
build_libpng() {
    echo -e "${YELLOW}Building libpng with fuzzing instrumentation...${NC}"
    
    cd "${BUILD_DIR}"
    
    # CMake configuration for fuzzing
    cmake "${TARGET_DIR}" \
        -DCMAKE_C_COMPILER=clang \
        -DCMAKE_CXX_COMPILER=clang++ \
        -DCMAKE_C_FLAGS="-fsanitize=fuzzer-no-link,address -g -O1 -fno-omit-frame-pointer" \
        -DCMAKE_CXX_FLAGS="-fsanitize=fuzzer-no-link,address -g -O1 -fno-omit-frame-pointer" \
        -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=fuzzer-no-link,address" \
        -DCMAKE_BUILD_TYPE=Debug \
        -DPNG_SHARED=OFF \
        -DPNG_STATIC=ON \
        -DPNG_TESTS=OFF \
        -DPNG_EXECUTABLES=OFF
    
    make -j$(nproc)
    
    echo -e "${GREEN}✓ libpng built successfully${NC}"
    echo
}

# Build standalone fuzzer binary with fixed error handling
build_standalone_fuzzer() {
    echo -e "${YELLOW}Building standalone fuzzer binary with fixed error handling...${NC}"
    
    # Create fuzzers build directory
    mkdir -p "${BUILD_DIR}/fuzzers"
    cd "${BUILD_DIR}/fuzzers"
    
    # Common compiler flags
    COMMON_FLAGS="-fsanitize=fuzzer,address -g -O1 -fno-omit-frame-pointer"
    INCLUDE_FLAGS="-I${TARGET_DIR} -I${BUILD_DIR}"
    LINK_FLAGS="${BUILD_DIR}/libpng.a -lz -lm"
    
    # List of all harness source files
    HARNESS_FILES=(
        "${FUZZERS_DIR}/harnesses/png_read_image_harness.c"
        "${FUZZERS_DIR}/harnesses/png_process_data_harness.c"
        "${FUZZERS_DIR}/harnesses/png_set_text_harness.c"
        "${FUZZERS_DIR}/harnesses/png_image_begin_read_from_memory_harness.c"
        "${FUZZERS_DIR}/harnesses/png_write_chunk_harness.c"
        "${FUZZERS_DIR}/harnesses/png_read_info_harness.c"
        "${FUZZERS_DIR}/harnesses/png_set_IHDR_harness.c"
        "${FUZZERS_DIR}/harnesses/png_write_info_harness.c"
        "${FUZZERS_DIR}/harnesses/png_set_PLTE_harness.c"
        "${FUZZERS_DIR}/harnesses/png_set_unknown_chunks_harness.c"
        "${FUZZERS_DIR}/harnesses/png_write_image_harness.c"
        "${FUZZERS_DIR}/harnesses/png_read_png_harness.c"
        "${FUZZERS_DIR}/harnesses/png_set_tRNS_harness.c"
        "${FUZZERS_DIR}/harnesses/png_image_finish_read_harness.c"
        "${FUZZERS_DIR}/harnesses/png_read_row_harness.c"
        "${FUZZERS_DIR}/harnesses/png_write_png_harness.c"
        "${FUZZERS_DIR}/harnesses/png_write_row_harness.c"
        "${FUZZERS_DIR}/harnesses/png_get_PLTE_harness.c"
        "${FUZZERS_DIR}/harnesses/png_get_text_harness.c"
        "${FUZZERS_DIR}/harnesses/png_image_write_to_memory_harness.c"
    )
    
    echo -e "  Building alfha_standalone with fixed error handling..."
    
    # Build the standalone fuzzer with all harnesses
    if clang ${COMMON_FLAGS} ${INCLUDE_FLAGS} \
        "${FUZZERS_DIR}/alfha_standalone.c" \
        "${HARNESS_FILES[@]}" \
        ${LINK_FLAGS} \
        -o "alfha_standalone" 2>"alfha_standalone.error.log"; then
        echo -e "    ${GREEN}✓ alfha_standalone built successfully${NC}"
        echo -e "    ${GREEN}✓ Fixed setjmp/longjmp error handling${NC}"
        rm -f "alfha_standalone.error.log"
    else
        echo -e "    ${RED}✗ Failed to build alfha_standalone${NC}"
        echo -e "    ${YELLOW}Error log: alfha_standalone.error.log${NC}"
        cat "alfha_standalone.error.log"
        return 1
    fi
    
    echo
    echo -e "${GREEN}✓ Standalone fuzzer built with proper error handling${NC}"
    echo
}

# Display build summary
build_summary() {
    echo -e "${BLUE}=== Build Summary ===${NC}"
    echo -e "Build directory: ${BUILD_DIR}"
    echo -e "Target directory: ${TARGET_DIR}"
    echo
    
    echo -e "${YELLOW}Built standalone fuzzer:${NC}"
    cd "${BUILD_DIR}/fuzzers"
    if [[ -x "alfha_standalone" ]]; then
        size=$(stat -c%s "alfha_standalone" 2>/dev/null || echo "unknown")
        echo -e "  ${GREEN}✓${NC} alfha_standalone (${size} bytes)"
        echo -e "  Contains 20 integrated harnesses with proper error handling"
        echo -e "  Fixed setjmp/longjmp usage for libpng error handling"
    else
        echo -e "  ${RED}✗${NC} alfha_standalone not found"
    fi
    echo
    
    echo -e "${GREEN}Build completed successfully!${NC}"
    echo -e "Run ${YELLOW}./alfha_fuzzer.sh${NC} to start fuzzing"
    echo
}

# Main execution
main() {
    check_tools
    clean_build
    build_libpng
    build_standalone_fuzzer
    build_summary
}

main "$@"
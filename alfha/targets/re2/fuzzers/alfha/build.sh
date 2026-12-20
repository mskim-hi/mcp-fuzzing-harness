#!/bin/bash

# RE2 Fuzzing Harness Build Script
# Priority-based vulnerability-focused harnesses

set -e

# Configuration
CC=clang++
FUZZ_FLAGS="-fsanitize=fuzzer,address,undefined -g -O1 -fno-omit-frame-pointer"
RE2_ROOT="../../target"
BUILD_DIR="./build"
HARNESS_DIR="./harnesses"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}================================${NC}"
echo -e "${BLUE}RE2 Vulnerability Fuzzing Build${NC}"
echo -e "${BLUE}================================${NC}"

# Create build directory
mkdir -p "$BUILD_DIR"

# Verify RE2 target exists
if [ ! -d "$RE2_ROOT" ]; then
    echo -e "${RED}Error: RE2 target directory not found at $RE2_ROOT${NC}"
    exit 1
fi

# Build RE2 static library first
echo -e "${YELLOW}Building RE2 library...${NC}"
cd "$RE2_ROOT"
if [ ! -f "Makefile" ]; then
    echo -e "${YELLOW}No Makefile found, running make for RE2...${NC}"
    make clean 2>/dev/null || true
fi

# Try to build RE2 with clang for fuzzing
export CC=clang
export CXX=clang++
export CXXFLAGS="-fsanitize=fuzzer-no-link,address,undefined -g -O1"
make obj/libre2.a 2>/dev/null || {
    echo -e "${YELLOW}Standard make failed, trying alternative build...${NC}"
    # Fallback build
    make clean 2>/dev/null || true
    make 2>/dev/null || {
        echo -e "${YELLOW}Make failed, continuing with system RE2...${NC}"
    }
}

cd - > /dev/null

# Define harnesses by priority
echo -e "${BLUE}Building harnesses by vulnerability priority...${NC}"

# Priority 5 harnesses (Highest priority)
PRIORITY_5=(
    "regexp_parse_harness:Regexp parsing (input_validation)"
    "push_repetition_harness:Repetition handling (regex_complexity)" 
    "dfa_search_harness:DFA search execution (memory_management)"
)

# Priority 4 harnesses
PRIORITY_4=(
    "parse_charclass_harness:Character class parsing (input_validation)"
    "fullmatch_harness:Full matching API (input_validation)"
    "regexp_simplify_harness:AST simplification (algorithmic_complexity)"
    "nfa_search_harness:NFA search execution (memory_management)"
)

# Function to build a single harness
build_harness() {
    local harness_info="$1"
    local priority="$2"
    
    # Parse harness name and description
    IFS=':' read -r harness_name description <<< "$harness_info"
    local source_file="$HARNESS_DIR/${harness_name}.cpp"
    local output_binary="$BUILD_DIR/${harness_name}"
    
    echo -e "${YELLOW}Building Priority $priority: $harness_name${NC}"
    echo -e "  Description: $description"
    
    if [ ! -f "$source_file" ]; then
        echo -e "${RED}  Error: Source file not found: $source_file${NC}"
        return 1
    fi
    
    # Build command with absl support
    ABSL_ROOT="$RE2_ROOT/../absl"
    ABSL_BUILD="$ABSL_ROOT/build"
    local build_cmd="$CC $FUZZ_FLAGS -I$RE2_ROOT -I$ABSL_ROOT -std=c++17 $source_file"
    
    # Try to link with local RE2 first, fallback to system
    if [ -f "$RE2_ROOT/obj/libre2.a" ]; then
        build_cmd="$build_cmd $RE2_ROOT/obj/libre2.a"
        # Link with all absl libraries using wildcard pattern
        ABSL_LIBS=$(find $ABSL_BUILD -name "*.a" 2>/dev/null | sort)
        build_cmd="$build_cmd $ABSL_LIBS"
        echo -e "  Using local RE2 library with absl"
    else
        build_cmd="$build_cmd -lre2"
        echo -e "  Using system RE2 library"
    fi
    
    build_cmd="$build_cmd -o $output_binary"
    
    # Build the harness
    echo -e "  Debug: $build_cmd"
    if eval "$build_cmd"; then
        echo -e "  ${GREEN}✓ Built successfully: $output_binary${NC}"
        
        # Test the harness with a simple input
        echo "test" | timeout 2s "$output_binary" 2>/dev/null && {
            echo -e "  ${GREEN}✓ Basic functionality test passed${NC}"
        } || {
            echo -e "  ${YELLOW}⚠ Basic test failed (may be normal)${NC}"
        }
        return 0
    else
        echo -e "  ${RED}✗ Build failed${NC}"
        echo -e "  Command: $build_cmd"
        return 1
    fi
}

# Build Priority 5 harnesses
echo -e "\n${BLUE}=== PRIORITY 5 HARNESSES (CRITICAL) ===${NC}"
success_count=0
total_count=0

for harness in "${PRIORITY_5[@]}"; do
    ((total_count++))
    if build_harness "$harness" "5"; then
        ((success_count++))
    fi
    echo
done

# Build Priority 4 harnesses  
echo -e "${BLUE}=== PRIORITY 4 HARNESSES (HIGH) ===${NC}"

for harness in "${PRIORITY_4[@]}"; do
    ((total_count++))
    if build_harness "$harness" "4"; then
        ((success_count++))
    fi
    echo
done

# Summary
echo -e "${BLUE}================================${NC}"
echo -e "${BLUE}BUILD SUMMARY${NC}"
echo -e "${BLUE}================================${NC}"
echo -e "Successfully built: ${GREEN}$success_count${NC}/$total_count harnesses"

if [ $success_count -eq $total_count ]; then
    echo -e "${GREEN}✓ All harnesses built successfully!${NC}"
    echo -e "\nBuilt harnesses in priority order:"
    ls -la "$BUILD_DIR"/ | grep -E "(regexp_parse|push_repetition|dfa_search)" && echo -e "${GREEN}Priority 5 (Critical)${NC}" || true
    ls -la "$BUILD_DIR"/ | grep -E "(parse_charclass|fullmatch|regexp_simplify|nfa_search)" && echo -e "${YELLOW}Priority 4 (High)${NC}" || true
elif [ $success_count -gt 0 ]; then
    echo -e "${YELLOW}⚠ Partial build success${NC}"
    echo -e "Check individual harness build logs above."
else
    echo -e "${RED}✗ All builds failed${NC}"
    echo -e "Possible issues:"
    echo -e "  - Missing RE2 development headers"
    echo -e "  - Missing clang/LLVM fuzzing support"  
    echo -e "  - RE2 library build issues"
    exit 1
fi

echo -e "\n${BLUE}Usage:${NC}"
echo -e "  Run individual harnesses:"
echo -e "    ./$BUILD_DIR/<harness_name>"
echo -e "  Run with custom corpus:"
echo -e "    ./$BUILD_DIR/<harness_name> ./corpus/"
echo -e "  Run with specific options:"
echo -e "    ./$BUILD_DIR/<harness_name> -max_total_time=60 -max_len=1000"

echo -e "\n${BLUE}Priority targeting:${NC}"
echo -e "  Priority 5: Focus on these first for critical vulnerabilities"
echo -e "  Priority 4: Secondary targets for broader coverage"
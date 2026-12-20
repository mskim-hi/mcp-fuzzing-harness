#!/bin/bash

# RE2 Vulnerability Fuzzing Suite - Build and Run Script
# Builds all harnesses and runs fuzzing with configurable duration

set -e

# Configuration
DEFAULT_FUZZ_TIME=60  # Default fuzzing time in seconds
BUILD_DIR="./build"
HARNESS_DIR="./harnesses"
CORPUS_DIR="./corpus"
RESULTS_DIR="./results"
REPORTS_DIR="./reports"
COV_BUILD_DIR="./build_coverage"
RE2_TARGET_DIR="../../target"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

# Print usage information
show_usage() {
    echo -e "${BLUE}======================================${NC}"
    echo -e "${BLUE}RE2 Vulnerability Fuzzing Suite${NC}"
    echo -e "${BLUE}======================================${NC}"
    echo
    echo -e "${CYAN}Usage:${NC}"
    echo "  $0 [OPTIONS] [HARNESS_NAME]"
    echo
    echo -e "${CYAN}Options:${NC}"
    echo "  -t, --time SECONDS    Fuzzing duration (default: $DEFAULT_FUZZ_TIME)"
    echo "  -a, --all            Run all harnesses sequentially"
    echo "  -l, --list           List available harnesses"
    echo "  -b, --build-only     Build only, don't run fuzzing"
    echo "  -c, --clean          Clean build directory"
    echo "  -r, --coverage       Generate coverage report after fuzzing"
    echo "  --cov-only           Generate coverage report without fuzzing"
    echo "  -h, --help           Show this help"
    echo
    echo -e "${CYAN}Examples:${NC}"
    echo "  $0 -t 300 standalone_parse_harness    # Fuzz for 5 minutes"
    echo "  $0 -a -t 60 -r                      # Fuzz all harnesses for 1 minute each + coverage"
    echo "  $0 --build-only                      # Build all harnesses"
    echo "  $0 --cov-only                       # Generate coverage report only"
    echo "  $0 --list                           # List available harnesses"
    echo
    echo -e "${CYAN}Coverage Reports:${NC}"
    echo "  Coverage reports are saved to: ./reports/"
    echo "  HTML reports: ./reports/coverage_*/html/index.html"
    echo "  Text summaries: ./reports/coverage_*/coverage_summary.txt"
}

# Clean build directory
clean_build() {
    echo -e "${YELLOW}Cleaning build directories...${NC}"
    rm -rf "$BUILD_DIR" "$COV_BUILD_DIR" "$REPORTS_DIR"
    mkdir -p "$BUILD_DIR" "$COV_BUILD_DIR" "$REPORTS_DIR"
    echo -e "${GREEN}✓ Build directories cleaned${NC}"
}

# Build RE2 library with coverage instrumentation
build_re2_coverage() {
    echo -e "${BLUE}Building RE2 with coverage instrumentation...${NC}"
    
    local re2_build_dir="$COV_BUILD_DIR/re2"
    mkdir -p "$re2_build_dir"
    
    # Check if RE2 target directory exists
    if [ ! -d "$RE2_TARGET_DIR" ]; then
        echo -e "${RED}✗ RE2 target directory not found: $RE2_TARGET_DIR${NC}"
        return 1
    fi
    
    # Copy RE2 source files
    echo -e "${YELLOW}Copying RE2 source files...${NC}"
    rsync -a "$RE2_TARGET_DIR/" "$re2_build_dir/"
    
    cd "$re2_build_dir"
    
    # Build with coverage flags
    local COV_FLAGS="-fprofile-instr-generate -fcoverage-mapping -O0 -g"
    
    echo -e "${YELLOW}Compiling RE2 with coverage instrumentation...${NC}"
    
    # Use make with coverage flags
    if make clean && make CXX="clang++" CXXFLAGS="$COV_FLAGS" RE2_CXXFLAGS="$COV_FLAGS" -j$(nproc) 2>/dev/null; then
        echo -e "${GREEN}✓ RE2 built with coverage instrumentation${NC}"
        cd - > /dev/null
        return 0
    else
        echo -e "${RED}✗ Failed to build RE2 with coverage${NC}"
        cd - > /dev/null
        return 1
    fi
}

# Build harnesses with coverage instrumentation
build_coverage_harnesses() {
    echo -e "${BLUE}Building harnesses with coverage instrumentation...${NC}"
    
    # First build RE2 with coverage instrumentation
    if ! build_re2_coverage; then
        echo -e "${RED}✗ Failed to build RE2 with coverage${NC}"
        return 1
    fi
    
    local success_count=0
    local total_count=0
    
    # Coverage build configuration (use matching versions for compatibility)
    local CC=/usr/bin/clang-18
    local CXX=/usr/bin/clang++-18
    local COV_FLAGS="-fprofile-instr-generate -fcoverage-mapping -O0 -g"
    local ABSL_ROOT="../../absl"
    local ABSL_BUILD="$ABSL_ROOT/build"
    local RE2_LIB_PATH="$COV_BUILD_DIR/re2/obj/libre2.a"
    
    echo -e "${CYAN}Building harnesses with RE2 library coverage...${NC}"
    
    # Build each .c and .cpp file in harnesses directory
    for source_file in "$HARNESS_DIR"/*.c "$HARNESS_DIR"/*.cpp; do
        if [ ! -f "$source_file" ]; then
            continue
        fi
        
        local harness_name=$(basename "$source_file" | sed 's/\.[^.]*$//')
        local output_binary="$COV_BUILD_DIR/${harness_name}_cov"
        local ext=$(echo "$source_file" | sed 's/.*\.//')
        
        total_count=$((total_count + 1))
        
        echo -e "${YELLOW}Building coverage version: $harness_name${NC}"
        
        # Choose compiler based on file extension
        local compiler=$CC
        if [ "$ext" = "cpp" ] || [ "$ext" = "cxx" ] || [ "$ext" = "cc" ]; then
            compiler=$CXX
        fi
        
        # Build with coverage instrumentation linking to RE2 library
        if [ -f "$RE2_LIB_PATH" ]; then
            # Link with instrumented RE2 library and absl
            ABSL_LIBS=$(find "$ABSL_BUILD" -name "*.a" | head -20 | tr '\n' ' ')
            if $compiler $COV_FLAGS -I"$COV_BUILD_DIR/re2" -I"$ABSL_ROOT" -std=c++17 "$source_file" "$RE2_LIB_PATH" $ABSL_LIBS -o "$output_binary" 2>/dev/null; then
                echo -e "  ${GREEN}✓ Built coverage (with RE2 lib): $output_binary${NC}"
                success_count=$((success_count + 1))
            else
                # Fallback to standalone if linking fails
                if $compiler $COV_FLAGS -DSTANDALONE_BUILD "$source_file" -o "$output_binary" 2>/dev/null; then
                    echo -e "  ${YELLOW}⚠ Built coverage (standalone): $output_binary${NC}"
                    success_count=$((success_count + 1))
                else
                    echo -e "  ${RED}✗ Failed coverage: $harness_name${NC}"
                fi
            fi
        else
            echo -e "  ${YELLOW}⚠ RE2 lib not found, using standalone${NC}"
            if $compiler $COV_FLAGS -DSTANDALONE_BUILD "$source_file" -o "$output_binary" 2>/dev/null; then
                echo -e "  ${GREEN}✓ Built coverage (standalone): $output_binary${NC}"
                success_count=$((success_count + 1))
            else
                echo -e "  ${RED}✗ Failed coverage: $harness_name${NC}"
            fi
        fi
    done
    
    echo
    echo -e "${BLUE}Coverage Build Summary:${NC}"
    echo -e "Successfully built with coverage: ${GREEN}$success_count${NC}/$total_count harnesses"
    
    if [ $success_count -gt 0 ]; then
        echo -e "${GREEN}✓ Coverage build completed${NC}"
        return 0
    else
        echo -e "${RED}✗ No coverage harnesses built successfully${NC}"
        return 1
    fi
}

# Run coverage harnesses to collect data
run_coverage_collection() {
    echo -e "${BLUE}Running coverage collection...${NC}"
    
    if [ ! -d "$COV_BUILD_DIR" ]; then
        echo -e "${RED}✗ Coverage build directory not found${NC}"
        return 1
    fi
    
    # Set coverage data directory
    export LLVM_PROFILE_FILE="$COV_BUILD_DIR/coverage_%p_%m.profraw"
    
    local harness_count=0
    
    # Run each coverage harness
    find "$COV_BUILD_DIR" -name "*_cov" -type f -executable | sort | while read harness_path; do
        local harness_name=$(basename "$harness_path")
        harness_count=$((harness_count + 1))
        
        echo -e "${CYAN}Running coverage collection: $harness_name${NC}"
        
        # Run with corpus if available
        if [ -d "$CORPUS_DIR" ]; then
            for corpus_file in "$CORPUS_DIR"/*; do
                if [ -f "$corpus_file" ]; then
                    timeout 30s "$harness_path" "$corpus_file" 2>/dev/null || true
                fi
            done
        fi
        
        # Run without input for built-in tests
        timeout 30s "$harness_path" 2>/dev/null || true
        
        echo -e "  ${GREEN}✓ Collected coverage data${NC}"
    done
    
    echo -e "${GREEN}✓ Coverage data collection completed${NC}"
    return 0
}

# Generate coverage reports
generate_coverage_reports() {
    echo -e "${BLUE}Generating coverage reports...${NC}"
    
    local timestamp=$(date +"%Y%m%d_%H%M%S")
    local report_dir="$REPORTS_DIR/coverage_$timestamp"
    mkdir -p "$report_dir"
    
    # Find all profile data files
    local profraw_files=$(find "$COV_BUILD_DIR" -name "*.profraw" 2>/dev/null)
    
    if [ -z "$profraw_files" ]; then
        echo -e "${YELLOW}⚠ No coverage data found. Running coverage collection first...${NC}"
        if ! run_coverage_collection; then
            echo -e "${RED}✗ Failed to collect coverage data${NC}"
            return 1
        fi
        profraw_files=$(find "$COV_BUILD_DIR" -name "*.profraw" 2>/dev/null)
    fi
    
    if [ -z "$profraw_files" ]; then
        echo -e "${RED}✗ Still no coverage data found${NC}"
        return 1
    fi
    
    echo -e "${CYAN}Found coverage data files:${NC}"
    echo "$profraw_files" | head -5
    if [ $(echo "$profraw_files" | wc -l) -gt 5 ]; then
        echo "... and $(expr $(echo "$profraw_files" | wc -l) - 5) more"
    fi
    
    # Merge profile data
    local merged_profdata="$report_dir/merged.profdata"
    echo -e "${YELLOW}Merging coverage data...${NC}"
    
    if llvm-profdata merge -sparse $profraw_files -o "$merged_profdata" 2>/dev/null; then
        echo -e "${GREEN}✓ Coverage data merged${NC}"
    else
        echo -e "${RED}✗ Failed to merge coverage data${NC}"
        return 1
    fi
    
    # Find coverage-enabled binaries
    local cov_binaries=$(find "$COV_BUILD_DIR" -name "*_cov" -type f -executable)
    
    if [ -z "$cov_binaries" ]; then
        echo -e "${RED}✗ No coverage-enabled binaries found${NC}"
        return 1
    fi
    
    # Generate HTML report
    echo -e "${YELLOW}Generating HTML coverage report...${NC}"
    local html_report_dir="$report_dir/html"
    mkdir -p "$html_report_dir"
    
    # Get target source files for coverage analysis (RE2 and absl sources)
    local target_sources=""
    if [ -d "$COV_BUILD_DIR/re2" ]; then
        # Add important RE2 source files
        for src_file in "re2/compile.cc" "re2/dfa.cc" "re2/parse.cc" "re2/prog.cc" "re2/regexp.cc" "re2/simplify.cc" "re2/bitstate.cc" "re2/nfa.cc" "re2/re2.cc"; do
            if [ -f "$COV_BUILD_DIR/re2/$src_file" ]; then
                target_sources="$target_sources $COV_BUILD_DIR/re2/$src_file"
            fi
        done
    fi
    
    # Add absl source files if available  
    local absl_sources=""
    if [ -d "../../absl" ]; then
        for src_file in "absl/base/internal/low_level_alloc.cc" "absl/container/internal/raw_hash_set.cc" "absl/hash/internal/hash.cc" "absl/synchronization/mutex.cc" "absl/base/internal/thread_identity.cc"; do
            if [ -f "../../absl/$src_file" ]; then
                absl_sources="$absl_sources ../../absl/$src_file"
            fi
        done
    fi
    
    # Create object list for llvm-cov  
    local object_args=""
    for binary in $cov_binaries; do
        object_args="$object_args -object $binary"
    done
    
    # Generate HTML report including target source files
    if [ -n "$target_sources" ] || [ -n "$absl_sources" ]; then
        echo -e "${CYAN}Including target sources: RE2 and absl files${NC}"
        if llvm-cov show $object_args \
            -instr-profile="$merged_profdata" \
            -format=html \
            -output-dir="$html_report_dir" \
            -show-line-counts \
            -show-regions \
            -show-expansions \
            $target_sources $absl_sources 2>/dev/null; then
            echo -e "${GREEN}✓ HTML coverage report generated for target sources${NC}"
            echo -e "${CYAN}  Location: $html_report_dir/index.html${NC}"
        else
            echo -e "${YELLOW}⚠ Targeted HTML report failed, trying basic report...${NC}"
            if llvm-cov show $object_args \
                -instr-profile="$merged_profdata" \
                -format=html \
                -output-dir="$html_report_dir" \
                -show-line-counts \
                -show-regions \
                -show-expansions 2>/dev/null; then
                echo -e "${GREEN}✓ Basic HTML coverage report generated${NC}"
                echo -e "${CYAN}  Location: $html_report_dir/index.html${NC}"
            else
                echo -e "${YELLOW}⚠ HTML report generation had issues${NC}"
            fi
        fi
    else
        echo -e "${YELLOW}⚠ No target sources found, generating basic report...${NC}"
        if llvm-cov show $object_args \
            -instr-profile="$merged_profdata" \
            -format=html \
            -output-dir="$html_report_dir" \
            -show-line-counts \
            -show-regions \
            -show-expansions 2>/dev/null; then
            echo -e "${GREEN}✓ Basic HTML coverage report generated${NC}"
            echo -e "${CYAN}  Location: $html_report_dir/index.html${NC}"
        else
            echo -e "${YELLOW}⚠ HTML report generation had issues${NC}"
        fi
    fi
    
    # Generate text summary
    echo -e "${YELLOW}Generating text coverage summary...${NC}"
    local text_summary="$report_dir/coverage_summary.txt"
    
    # Use the first available coverage binary to generate summary
    local first_binary=$(find "$COV_BUILD_DIR" -name "*_cov" -executable | head -1)
    
    if [ -n "$first_binary" ]; then
        # Try to generate summary with target sources
        if [ -n "$target_sources" ] || [ -n "$absl_sources" ]; then
            echo -e "${CYAN}Generating coverage summary for target sources...${NC}"
            if llvm-cov report "$first_binary" \
                -instr-profile="$merged_profdata" \
                $target_sources $absl_sources > "$text_summary" 2>/dev/null; then
                echo -e "${GREEN}✓ Target source coverage summary generated${NC}"
                echo -e "${CYAN}  Location: $text_summary${NC}"
                
                # Show brief summary
                echo -e "${BLUE}Coverage Summary for RE2/absl Sources:${NC}"
                head -20 "$text_summary"
            else
                echo -e "${YELLOW}⚠ Target coverage failed, trying basic summary...${NC}"
                if llvm-cov report "$first_binary" \
                    -instr-profile="$merged_profdata" > "$text_summary" 2>/dev/null; then
                    echo -e "${GREEN}✓ Basic coverage summary generated${NC}"
                    echo -e "${CYAN}  Location: $text_summary${NC}"
                    
                    # Show brief summary
                    echo -e "${BLUE}Coverage Summary:${NC}"
                    head -20 "$text_summary"
                else
                    # Continue with fallback below
                    false
                fi
            fi
        else
            # Generate simple coverage summary without specific sources
            if llvm-cov report "$first_binary" \
                -instr-profile="$merged_profdata" > "$text_summary" 2>/dev/null; then
                echo -e "${GREEN}✓ Text coverage summary generated${NC}"
                echo -e "${CYAN}  Location: $text_summary${NC}"
                
                # Show brief summary
                echo -e "${BLUE}Coverage Summary:${NC}"
                head -20 "$text_summary"
            else
                # Continue with fallback below
                false
            fi
        fi
        
        # Check if summary was generated, if not create manual summary
        if [ ! -s "$text_summary" ]; then
            # Fallback: create manual summary from available data
            echo -e "${YELLOW}⚠ Creating manual summary...${NC}"
            {
                echo "RE2 Fuzzing Coverage Summary"
                echo "============================"
                echo "Generated: $(date)"
                echo "Coverage binaries: $(find "$COV_BUILD_DIR" -name "*_cov" -executable | wc -l)"
                echo "Profile data size: $(du -h "$merged_profdata" | cut -f1)"
                echo ""
                echo "Coverage Harnesses:"
                find "$COV_BUILD_DIR" -name "*_cov" -executable -exec basename {} \; | sort
                echo ""
                echo "Note: Run individual llvm-cov commands for detailed analysis"
            } > "$text_summary"
            echo -e "${GREEN}✓ Manual coverage summary generated${NC}"
            echo -e "${CYAN}  Location: $text_summary${NC}"
            
            # Show brief summary
            echo -e "${BLUE}Coverage Summary:${NC}"
            head -15 "$text_summary"
        fi
    else
        echo -e "${RED}✗ No coverage binaries found${NC}"
        echo "No coverage data available" > "$text_summary"
    fi
    
    # Generate detailed function coverage
    echo -e "${YELLOW}Generating function coverage details...${NC}"
    local func_coverage="$report_dir/function_coverage.txt"
    
    llvm-cov show $object_args \
        -instr-profile="$merged_profdata" \
        -format=text \
        -show-line-counts > "$func_coverage" 2>/dev/null || true
    
    # Clean up profile data
    echo -e "${YELLOW}Cleaning up temporary files...${NC}"
    rm -f $profraw_files 2>/dev/null || true
    
    echo -e "${GREEN}✓ Coverage reports generated successfully${NC}"
    echo -e "${BLUE}Report directory: $report_dir${NC}"
    echo -e "${CYAN}Files generated:${NC}"
    ls -la "$report_dir"
    
    return 0
}

# Build all harnesses directly
build_harnesses() {
    echo -e "${BLUE}Building RE2 vulnerability harnesses...${NC}"
    
    if [ ! -d "$HARNESS_DIR" ]; then
        echo -e "${RED}✗ Harness directory not found: $HARNESS_DIR${NC}"
        exit 1
    fi
    
    local success_count=0
    local total_count=0
    
    # Build configuration
    local CC=gcc
    local FUZZ_FLAGS="-fsanitize=address,undefined -g -O1 -fno-omit-frame-pointer"
    local STANDALONE_FLAGS="-DSTANDALONE_BUILD"
    
    echo -e "${CYAN}Building individual harnesses...${NC}"
    
    # Build each .c file in harnesses directory
    for source_file in "$HARNESS_DIR"/*.c; do
        if [ ! -f "$source_file" ]; then
            continue
        fi
        
        local harness_name=$(basename "$source_file" .c)
        local output_binary="$BUILD_DIR/$harness_name"
        
        total_count=$((total_count + 1))
        
        echo -e "${YELLOW}Building: $harness_name${NC}"
        
        # Build with gcc
        if $CC $FUZZ_FLAGS $STANDALONE_FLAGS "$source_file" -o "$output_binary" 2>/dev/null; then
            echo -e "  ${GREEN}✓ Built: $output_binary${NC}"
            success_count=$((success_count + 1))
        else
            echo -e "  ${RED}✗ Failed: $harness_name${NC}"
        fi
    done
    
    echo
    echo -e "${BLUE}Build Summary:${NC}"
    echo -e "Successfully built: ${GREEN}$success_count${NC}/$total_count harnesses"
    
    if [ $success_count -gt 0 ]; then
        echo -e "${GREEN}✓ Build completed successfully${NC}"
        return 0
    else
        echo -e "${RED}✗ No harnesses built successfully${NC}"
        exit 1
    fi
}

# List available harnesses
list_harnesses() {
    echo -e "${CYAN}Available harnesses:${NC}"
    
    if [ -d "$BUILD_DIR" ]; then
        echo -e "${YELLOW}Built harnesses:${NC}"
        find "$BUILD_DIR" -type f -executable | sort | while read harness; do
            basename "$harness"
        done
    else
        echo -e "${YELLOW}No harnesses built. Run with --build-only first.${NC}"
    fi
    
    echo
    echo -e "${YELLOW}Source harnesses:${NC}"
    if [ -d "$HARNESS_DIR" ]; then
        find "$HARNESS_DIR" -name "*.c" | sort | while read source; do
            basename "$source" .c
        done
    fi
}

# Create corpus directory if it doesn't exist
setup_corpus() {
    if [ ! -d "$CORPUS_DIR" ]; then
        echo -e "${YELLOW}Creating corpus directory...${NC}"
        mkdir -p "$CORPUS_DIR"
        
        # Create some basic seed inputs
        echo "test" > "$CORPUS_DIR/basic1"
        echo ".*" > "$CORPUS_DIR/wildcard"
        echo "(a+)+" > "$CORPUS_DIR/nested_quant"
        echo "[a-z]*" > "$CORPUS_DIR/charclass"
        echo "a{100}" > "$CORPUS_DIR/large_quant"
        
        echo -e "${GREEN}✓ Corpus directory created with basic seeds${NC}"
    fi
}

# Run a single harness
run_harness() {
    local harness_name="$1"
    local fuzz_time="$2"
    
    local harness_path="$BUILD_DIR/$harness_name"
    
    if [ ! -f "$harness_path" ]; then
        echo -e "${RED}✗ Harness not found: $harness_path${NC}"
        return 1
    fi
    
    if [ ! -x "$harness_path" ]; then
        echo -e "${RED}✗ Harness not executable: $harness_path${NC}"
        return 1
    fi
    
    echo -e "${CYAN}Running harness: $harness_name${NC}"
    echo -e "${YELLOW}Duration: ${fuzz_time}s${NC}"
    
    # Create results directory for this harness
    local result_dir="$RESULTS_DIR/$harness_name"
    mkdir -p "$result_dir"
    
    # Check if harness supports libfuzzer
    if [ -f "${harness_path}_fuzzer" ] && [ -x "${harness_path}_fuzzer" ]; then
        echo -e "${GREEN}Using libfuzzer version...${NC}"
        
        # Run with libfuzzer
        echo "Starting libfuzzer: ${harness_path}_fuzzer"
        if timeout "${fuzz_time}s" "${harness_path}_fuzzer" \
            -max_total_time="$fuzz_time" \
            -artifact_prefix="$result_dir/crash-" \
            -print_final_stats=1 \
            "$CORPUS_DIR" 2>&1 | tee "$result_dir/fuzzing_log.txt"; then
            echo -e "${GREEN}✓ Fuzzing completed successfully${NC}"
        else
            local exit_code=$?
            if [ $exit_code -eq 124 ]; then
                echo -e "${GREEN}✓ Fuzzing completed (timeout reached)${NC}"
            else
                echo -e "${YELLOW}⚠ Fuzzing ended with exit code $exit_code${NC}"
            fi
        fi
    else
        echo -e "${YELLOW}Using standalone version...${NC}"
        
        # Run standalone version with built-in test patterns
        echo "Running built-in vulnerability tests..."
        if timeout "${fuzz_time}s" "$harness_path" 2>&1 | tee "$result_dir/test_log.txt"; then
            echo -e "${GREEN}✓ Vulnerability tests completed${NC}"
        else
            local exit_code=$?
            if [ $exit_code -eq 124 ]; then
                echo -e "${GREEN}✓ Tests completed (timeout reached)${NC}"
            else
                echo -e "${YELLOW}⚠ Tests ended with exit code $exit_code${NC}"
            fi
        fi
        
        # Run with corpus files if they exist
        echo "Testing with corpus files..."
        if [ -d "$CORPUS_DIR" ]; then
            for corpus_file in "$CORPUS_DIR"/*; do
                if [ -f "$corpus_file" ]; then
                    echo "Testing with: $(basename "$corpus_file")"
                    timeout 5s "$harness_path" "$corpus_file" 2>&1 | tee -a "$result_dir/corpus_log.txt" || true
                fi
            done
        fi
    fi
    
    echo -e "${GREEN}✓ Harness $harness_name completed${NC}"
    echo -e "${CYAN}Results saved to: $result_dir${NC}"
}

# Run all harnesses
run_all_harnesses() {
    local fuzz_time="$1"
    
    if [ ! -d "$BUILD_DIR" ]; then
        echo -e "${RED}✗ Build directory not found. Building first...${NC}"
        build_harnesses
    fi
    
    echo -e "${BLUE}Running all harnesses with ${fuzz_time}s each...${NC}"
    
    local harness_count=0
    local success_count=0
    
    find "$BUILD_DIR" -type f -executable | sort | while read harness_path; do
        local harness_name=$(basename "$harness_path")
        
        # Skip fuzzer variants (we'll use them if available)
        if [[ "$harness_name" == *"_fuzzer" ]]; then
            continue
        fi
        
        harness_count=$((harness_count + 1))
        
        echo
        echo -e "${BLUE}=== Harness $harness_count: $harness_name ===${NC}"
        
        if run_harness "$harness_name" "$fuzz_time"; then
            success_count=$((success_count + 1))
        fi
    done
    
    echo
    echo -e "${BLUE}=== Summary ===${NC}"
    echo -e "${GREEN}Successfully ran: $success_count harnesses${NC}"
    echo -e "${CYAN}Total time: $((harness_count * fuzz_time)) seconds${NC}"
}

# Main script logic
main() {
    local fuzz_time="$DEFAULT_FUZZ_TIME"
    local run_all=false
    local build_only=false
    local generate_coverage=false
    local coverage_only=false
    local harness_name=""
    
    # Parse command line arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            -t|--time)
                fuzz_time="$2"
                if ! [[ "$fuzz_time" =~ ^[0-9]+$ ]]; then
                    echo -e "${RED}✗ Invalid time value: $fuzz_time${NC}"
                    exit 1
                fi
                shift 2
                ;;
            -a|--all)
                run_all=true
                shift
                ;;
            -l|--list)
                list_harnesses
                exit 0
                ;;
            -b|--build-only)
                build_only=true
                shift
                ;;
            -c|--clean)
                clean_build
                exit 0
                ;;
            -r|--coverage)
                generate_coverage=true
                shift
                ;;
            --cov-only)
                coverage_only=true
                shift
                ;;
            -h|--help)
                show_usage
                exit 0
                ;;
            -*)
                echo -e "${RED}✗ Unknown option: $1${NC}"
                show_usage
                exit 1
                ;;
            *)
                if [ -z "$harness_name" ]; then
                    harness_name="$1"
                else
                    echo -e "${RED}✗ Multiple harness names specified${NC}"
                    exit 1
                fi
                shift
                ;;
        esac
    done
    
    # Create necessary directories
    mkdir -p "$BUILD_DIR" "$RESULTS_DIR" "$REPORTS_DIR"
    setup_corpus
    
    # Handle coverage-only mode
    if [ "$coverage_only" = true ]; then
        echo -e "${BLUE}Running coverage analysis only...${NC}"
        echo -e "${CYAN}Reports will be saved to: $REPORTS_DIR${NC}"
        if ! build_coverage_harnesses; then
            echo -e "${RED}✗ Failed to build coverage harnesses${NC}"
            exit 1
        fi
        if ! generate_coverage_reports; then
            echo -e "${RED}✗ Failed to generate coverage reports${NC}"
            exit 1
        fi
        echo -e "${GREEN}✓ Coverage analysis completed${NC}"
        echo -e "${CYAN}Check reports in: $REPORTS_DIR${NC}"
        exit 0
    fi
    
    # Build harnesses
    echo -e "${BLUE}Starting RE2 vulnerability fuzzing...${NC}"
    build_harnesses
    
    # Build coverage harnesses if coverage requested
    if [ "$generate_coverage" = true ]; then
        echo -e "${BLUE}Building coverage harnesses...${NC}"
        build_coverage_harnesses
    fi
    
    if [ "$build_only" = true ]; then
        echo -e "${GREEN}✓ Build completed. Use --list to see available harnesses.${NC}"
        if [ "$generate_coverage" = true ]; then
            echo -e "${CYAN}Coverage harnesses also built. Use --cov-only to generate reports.${NC}"
        fi
        exit 0
    fi
    
    # Run fuzzing
    if [ "$run_all" = true ]; then
        run_all_harnesses "$fuzz_time"
    elif [ -n "$harness_name" ]; then
        run_harness "$harness_name" "$fuzz_time"
    else
        echo -e "${YELLOW}No specific harness specified. Use --all to run all harnesses.${NC}"
        echo -e "${CYAN}Available options:${NC}"
        echo "  --all              Run all harnesses"
        echo "  --list             List available harnesses"
        echo "  [harness_name]     Run specific harness"
        echo
        list_harnesses
        exit 1
    fi
    
    # Generate coverage report if requested
    if [ "$generate_coverage" = true ]; then
        echo
        echo -e "${BLUE}=== Generating Coverage Report ===${NC}"
        if generate_coverage_reports; then
            echo -e "${GREEN}✓ Coverage report generated successfully${NC}"
        else
            echo -e "${YELLOW}⚠ Coverage report generation had issues${NC}"
        fi
    fi
    
    echo
    echo -e "${BLUE}=== Fuzzing Complete ===${NC}"
    echo -e "${GREEN}Results available in: $RESULTS_DIR${NC}"
    if [ "$generate_coverage" = true ]; then
        echo -e "${GREEN}Coverage reports available in: $REPORTS_DIR${NC}"
    fi
    echo -e "${CYAN}Check logs and any generated crash files.${NC}"
}

# Run main function with all arguments
main "$@"
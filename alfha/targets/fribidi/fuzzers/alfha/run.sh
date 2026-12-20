#!/bin/bash

# FriBidi ALFHA Unified Build & Fuzzing Runner
# One-stop solution for building and fuzzing with configurable timing

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
PURPLE='\033[0;35m'
NC='\033[0m' # No Color

# Configuration
FRIBIDI_ROOT="/home/minseo/alfha/targets/fribidi"
TARGET_DIR="${FRIBIDI_ROOT}/target"
HARNESS_DIR="${FRIBIDI_ROOT}/fuzzers/alfha/harnesses"
BUILD_DIR="${FRIBIDI_ROOT}/fuzzers/alfha/build"
CORPUS_DIR="${FRIBIDI_ROOT}/fuzzers/alfha/corpus"
ARTIFACTS_DIR="${FRIBIDI_ROOT}/fuzzers/alfha/artifacts"
REPORTS_DIR="${FRIBIDI_ROOT}/fuzzers/alfha/reports"
# Create timestamped coverage directory
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
COVERAGE_DIR="${REPORTS_DIR}/coverage_${TIMESTAMP}"

# Default fuzzing time settings (in seconds)
DEFAULT_QUICK_TIME=20      # 1 minute per harness for quick testing
DEFAULT_MEDIUM_TIME=180    # 3 minutes per harness for medium testing
DEFAULT_FULL_TIME=300      # 5 minutes per harness for full testing
DEFAULT_SINGLE_TIME=600    # 10 minutes for single harness

# Create directories
mkdir -p "$BUILD_DIR" "$CORPUS_DIR" "$ARTIFACTS_DIR" "$REPORTS_DIR" "$COVERAGE_DIR"
mkdir -p "$COVERAGE_DIR/html" "$COVERAGE_DIR/text" "$COVERAGE_DIR/json"

echo -e "${PURPLE}╔═══════════════════════════════════════════════════════════════╗${NC}"
echo -e "${PURPLE}║              ALFHA FriBidi Vulnerability Discovery             ║${NC}"
echo -e "${PURPLE}║         Unified Build + Fuzzing + Coverage Analysis           ║${NC}"
echo -e "${PURPLE}╚═══════════════════════════════════════════════════════════════╝${NC}"
echo ""

# Function to show usage
show_usage() {
    echo -e "${YELLOW}Usage: $0 [MODE] [TIME_PER_HARNESS] [OPTIONS]${NC}"
    echo ""
    echo -e "${CYAN}Modes:${NC}"
    echo "  quick                    - Run 5 high-priority harnesses (default)"
    echo "  medium                   - Run 12 priority harnesses"
    echo "  full                     - Run all 24 harnesses"
    echo "  single HARNESS_NAME      - Run specific harness"
    echo ""
    echo -e "${CYAN}Time Settings (optional):${NC}"
    echo "  --time SECONDS           - Set fuzzing time per harness (default varies by mode)"
    echo "  --quick-time SECONDS     - Default: ${DEFAULT_QUICK_TIME}s per harness"
    echo "  --medium-time SECONDS    - Default: ${DEFAULT_MEDIUM_TIME}s per harness"
    echo "  --full-time SECONDS      - Default: ${DEFAULT_FULL_TIME}s per harness"
    echo ""
    echo -e "${CYAN}Options:${NC}"
    echo "  --no-build               - Skip building harnesses (use existing)"
    echo "  --build-only             - Only build harnesses, don't run fuzzing"
    echo "  --no-coverage            - Skip coverage analysis (faster execution)"
    echo "  --max-len LENGTH         - Maximum input length (default: varies by harness)"
    echo ""
    echo -e "${CYAN}Examples:${NC}"
    echo "  $0 quick                              # Quick test with default timing"
    echo "  $0 medium --time 300                  # Medium test, 5 minutes per harness"
    echo "  $0 full --time 600                    # Full test, 10 minutes per harness"
    echo "  $0 single utf8_conversion_harness --time 1200  # Single harness, 20 minutes"
    echo "  $0 quick --no-coverage --time 30      # Quick test without coverage, 30s each"
}

# Parse command line arguments
FUZZING_MODE=""
CUSTOM_TIME=""
SKIP_BUILD=false
BUILD_ONLY=false
SKIP_COVERAGE=false
CUSTOM_MAX_LEN=""
SINGLE_HARNESS=""

while [[ $# -gt 0 ]]; do
    case $1 in
        quick|medium|full|single)
            FUZZING_MODE="$1"
            if [[ "$1" == "single" ]] && [[ -n "$2" ]] && [[ ! "$2" =~ ^-- ]]; then
                SINGLE_HARNESS="$2"
                shift
            fi
            ;;
        --time)
            CUSTOM_TIME="$2"
            shift
            ;;
        --quick-time)
            DEFAULT_QUICK_TIME="$2"
            shift
            ;;
        --medium-time)
            DEFAULT_MEDIUM_TIME="$2"
            shift
            ;;
        --full-time)
            DEFAULT_FULL_TIME="$2"
            shift
            ;;
        --no-build)
            SKIP_BUILD=true
            ;;
        --build-only)
            BUILD_ONLY=true
            ;;
        --no-coverage)
            SKIP_COVERAGE=true
            ;;
        --max-len)
            CUSTOM_MAX_LEN="$2"
            shift
            ;;
        --help|-h)
            show_usage
            exit 0
            ;;
        *)
            echo -e "${RED}Unknown option: $1${NC}"
            show_usage
            exit 1
            ;;
    esac
    shift
done

# Set default mode if not specified
if [[ -z "$FUZZING_MODE" ]]; then
    FUZZING_MODE="quick"
fi

# Validate single mode
if [[ "$FUZZING_MODE" == "single" ]] && [[ -z "$SINGLE_HARNESS" ]]; then
    echo -e "${RED}Error: Please specify harness name for single mode${NC}"
    show_usage
    exit 1
fi

# Function to build FriBidi library and harnesses
build_harnesses() {
    echo -e "${YELLOW}Building FriBidi library and harnesses...${NC}"
    
    # Build FriBidi library first
    cd "$TARGET_DIR"
    
    # Check for autogen
    if [[ ! -f "configure" ]]; then
        echo -e "${BLUE}Running autogen.sh...${NC}"
        if [[ ! -f "autogen.sh" ]]; then
            echo -e "${RED}Error: autogen.sh not found in target directory${NC}"
            exit 1
        fi
        ./autogen.sh
    fi
    
    # Configure build with coverage instrumentation
    echo -e "${BLUE}Configuring FriBidi with coverage instrumentation...${NC}"
    export CC=clang
    export CXX=clang++
    
    # Add coverage instrumentation flags to the library build
    export CFLAGS="-g -O1 -fprofile-instr-generate -fcoverage-mapping"
    export CXXFLAGS="$CFLAGS"
    export LDFLAGS="-fprofile-instr-generate"
    
    # Force reconfiguration to ensure coverage flags are applied
    rm -f Makefile config.status
    
    ./configure --prefix="$BUILD_DIR/fribidi_install" \
                --enable-static \
                --disable-shared \
                --disable-dependency-tracking \
                --disable-docs
    
    echo -e "${BLUE}Building FriBidi library (lib only, skipping docs)...${NC}"
    make clean || true
    
    # Generate required tables first
    echo -e "${BLUE}Generating Unicode data tables...${NC}"
    make -j$(nproc) -C gen.tab || {
        echo -e "${RED}Error: Failed to build gen.tab${NC}"
        exit 1
    }
    
    # Build only the library without docs
    echo -e "${BLUE}Building library...${NC}"
    cd lib
    make -j$(nproc) libfribidi.la || {
        echo -e "${RED}Error: Failed to build FriBidi library${NC}"
        cd ..
        exit 1
    }
    cd ..
    
    # Create install directories and copy files manually
    echo -e "${BLUE}Installing library and headers...${NC}"
    mkdir -p "$BUILD_DIR/fribidi_install/include" "$BUILD_DIR/fribidi_install/lib"
    
    # Copy headers
    cp lib/fribidi.h "$BUILD_DIR/fribidi_install/include/" || {
        echo -e "${RED}Error: Failed to copy main header${NC}"
        exit 1
    }
    cp lib/fribidi-*.h "$BUILD_DIR/fribidi_install/include/" 2>/dev/null || true
    
    # Copy static library
    if [ -f "lib/.libs/libfribidi.a" ]; then
        cp lib/.libs/libfribidi.a "$BUILD_DIR/fribidi_install/lib/" || {
            echo -e "${RED}Error: Failed to copy library${NC}"
            exit 1
        }
    else
        echo -e "${RED}Error: libfribidi.a not found${NC}"
        exit 1
    fi
    
    # Set library paths
    local fribidi_include="$BUILD_DIR/fribidi_install/include"
    local fribidi_lib="$BUILD_DIR/fribidi_install/lib/libfribidi.a"
    
    if [[ ! -f "$fribidi_lib" ]]; then
        echo -e "${RED}Error: FriBidi library not found at $fribidi_lib${NC}"
        exit 1
    fi
    
    echo -e "${YELLOW}Building fuzzing harnesses...${NC}"
    
    # List of all harnesses in priority order
    local harnesses=(
        "charset_to_unicode_harness"
        "unicode_to_charset_harness" 
        "utf8_conversion_harness"
        "log2vis_harness"
        "reorder_line_harness"
        "remove_bidi_marks_harness"
        "embedding_levels_harness"
        "bracket_types_harness"
        "shape_arabic_harness"
        "shape_harness"
        "shape_mirroring_harness"
        "deprecated_api_harness"
        "set_debug_harness"
        "get_bidi_types_harness"
        "join_arabic_harness"
        "get_joining_types_harness"
        "get_mirror_char_harness"
        "parse_charset_harness"
        "get_par_direction_harness"
        "get_bracket_harness"
        "char_set_info_harness"
        "get_bidi_type_harness"
        "debug_status_harness"
        "get_type_names_harness"
    )
    
    local built_count=0
    local total_harnesses=${#harnesses[@]}
    
    for harness in "${harnesses[@]}"; do
        local harness_file="${HARNESS_DIR}/${harness}.c"
        local output_file="${BUILD_DIR}/${harness}"
        
        if [[ ! -f "$harness_file" ]]; then
            echo -e "${YELLOW}Warning: Harness file not found: $harness_file${NC}"
            continue
        fi
        
        echo -e "${BLUE}Building: ${harness}${NC}"
        # Use fuzzing flags for harness compilation with coverage support
        local fuzzing_cflags="-g -O1 -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -fprofile-instr-generate -fcoverage-mapping"
        local fuzzing_ldflags="-fsanitize=fuzzer,address,undefined -fprofile-instr-generate"
        
        if clang $fuzzing_cflags \
            -I"$fribidi_include" \
            -I"$TARGET_DIR/lib" \
            "$harness_file" \
            "$fribidi_lib" \
            -o "$output_file" \
            $fuzzing_ldflags 2>/dev/null; then
            
            built_count=$((built_count + 1))
            echo -e "${GREEN}✓ Built: $harness${NC}"
            
            # Quick test
            echo -e "test\x00\x01\x02\x03" > "/tmp/test_input_$$"
            if timeout 3s "$output_file" "/tmp/test_input_$$" >/dev/null 2>&1; then
                echo -e "${GREEN}✓ Test passed${NC}"
            else
                echo -e "${YELLOW}⚠ Test had issues (may be normal)${NC}"
            fi
            rm -f "/tmp/test_input_$$"
        else
            echo -e "${RED}✗ Failed to build: $harness${NC}"
        fi
        echo ""
    done
    
    echo -e "${GREEN}Build completed: $built_count/$total_harnesses harnesses built successfully${NC}"
    
    if [[ $built_count -eq 0 ]]; then
        echo -e "${RED}Error: No harnesses were built successfully${NC}"
        exit 1
    fi
}

# Function to create seed corpus for each harness
create_seed_corpus() {
    local harness_name="$1"
    local corpus_subdir="${CORPUS_DIR}/${harness_name}"
    
    mkdir -p "$corpus_subdir"
    
    case "$harness_name" in
        "charset_to_unicode_harness")
            printf "\x00Hello World" > "${corpus_subdir}/seed1"
            printf "\x01\xd7\x90\xd7\x91\xd7\x92" > "${corpus_subdir}/seed2"
            printf "\x02\xFF\xFE\xFD\xFC" > "${corpus_subdir}/seed3"
            ;;
        "unicode_to_charset_harness")
            printf "\x00\x00\x41\x00\x42\x00\x43" > "${corpus_subdir}/seed1"
            printf "\x01\x05\xD0\x05\xD1\x05\xD2" > "${corpus_subdir}/seed2"
            printf "\x02\xFF\xFE\x00\xD8\xFF\xDF" > "${corpus_subdir}/seed3"
            ;;
        "utf8_conversion_harness")
            printf "Hello UTF-8 \xC2\xA9 test" > "${corpus_subdir}/seed1"
            printf "\xE2\x82\xAC Euro symbol" > "${corpus_subdir}/seed2"
            printf "\xF0\x9F\x98\x80 emoji test" > "${corpus_subdir}/seed3"
            printf "\xC0\x80 invalid overlong" > "${corpus_subdir}/seed4"
            ;;
        "log2vis_harness")
            printf "\x00\x00\x41\x00\xD0\x05\x28\x06" > "${corpus_subdir}/seed1"
            printf "\x01ABC\xE2\x80\xAE\xD7\x90\xD7\x91\xD7\x92" > "${corpus_subdir}/seed2"
            printf "\x02\x00\x41\x00\x42\x20\xE0\x20\xE1" > "${corpus_subdir}/seed3"
            ;;
        *)
            # Generic seeds for other harnesses
            printf "\x00\x01\x00\x41\x00\x42" > "${corpus_subdir}/seed1"
            printf "\x01\x02\x05\xD0\x05\xD1" > "${corpus_subdir}/seed2"
            printf "\x02\x03\x06\x28\x06\x29" > "${corpus_subdir}/seed3"
            ;;
    esac
}

# Function to generate coverage reports using llvm-cov
generate_coverage_report() {
    if [[ "$SKIP_COVERAGE" == true ]]; then
        echo -e "${YELLOW}Skipping coverage report generation (--no-coverage specified)${NC}"
        return 0
    fi

    echo ""
    echo -e "${CYAN}📊 Generating coverage reports...${NC}"
    echo -e "${BLUE}Coverage will be saved to: $COVERAGE_DIR${NC}"
    
    # Find all harness binaries that were executed and generate coverage data
    local executed_harnesses=()
    local profdata_files=()
    
    # Check for harnesses with artifacts OR corpus
    for harness_dir in "$ARTIFACTS_DIR"/*/ "$CORPUS_DIR"/*/; do
        if [[ -d "$harness_dir" ]]; then
            harness_name=$(basename "$harness_dir")
            harness_bin="${BUILD_DIR}/${harness_name}"
            corpus_dir="${CORPUS_DIR}/${harness_name}"
            artifacts_dir="${ARTIFACTS_DIR}/${harness_name}"
            
            # Skip if harness binary doesn't exist
            if [[ ! -f "$harness_bin" ]]; then
                continue
            fi
            
            # Skip if neither corpus nor artifacts exist
            if [[ ! -d "$corpus_dir" ]] && [[ ! -d "$artifacts_dir" ]]; then
                continue
            fi
            
            echo -e "${BLUE}Collecting coverage for: $harness_name${NC}"
            
            # Look for existing profraw files from fuzzing
            existing_profraw_files=()
            if [[ -d "$artifacts_dir" ]]; then
                while IFS= read -r -d '' file; do
                    existing_profraw_files+=("$file")
                done < <(find "$artifacts_dir" -name "*.profraw" -type f -print0 2>/dev/null)
            fi
            
            harness_profraw="$COVERAGE_DIR/${harness_name}_coverage.profraw"
            
            if [[ ${#existing_profraw_files[@]} -gt 0 ]]; then
                echo -e "${BLUE}  Found ${#existing_profraw_files[@]} existing profraw files from fuzzing${NC}"
                
                # Merge existing profraw files
                if llvm-profdata-14 merge -sparse "${existing_profraw_files[@]}" -o "$harness_profraw" 2>/dev/null; then
                    echo -e "${GREEN}  ✓ Successfully merged existing profraw files${NC}"
                else
                    echo -e "${YELLOW}  ⚠ Failed to merge profraw files, falling back to regeneration${NC}"
                    # Fallback: regenerate coverage as before
                    harness_profraw=""
                fi
            else
                echo -e "${YELLOW}  No existing profraw files found, regenerating coverage...${NC}"
                
                # -------------------------------
                # Coverage-safe input collection (fallback)
                # -------------------------------
                input_files=()

                # 1️⃣ corpus에서 입력 수집 (모두 non-crash)
                if [[ -d "$corpus_dir" ]]; then
                    while IFS= read -r -d '' file; do
                        input_files+=("$file")
                    done < <(find "$corpus_dir" -type f -size -100000c -print0 2>/dev/null)
                fi

                # 2️⃣ artifacts에서 crash 입력 제외
                if [[ -d "$artifacts_dir" ]]; then
                    while IFS= read -r -d '' file; do
                        fname=$(basename "$file")
                        if [[ "$fname" == crash-* ]] || [[ "$fname" == leak-* ]] || [[ "$fname" == timeout-* ]]; then
                            continue
                        fi
                        input_files+=("$file")
                    done < <(find "$artifacts_dir" -type f -size -100000c -print0 2>/dev/null)
                fi

                # 입력 제한
                if [[ ${#input_files[@]} -gt 50 ]]; then
                    input_files=("${input_files[@]:0:50}")
                fi

                
                # Run harness on all input files to collect coverage
                local success_count=0
                export LLVM_PROFILE_FILE="$harness_profraw"
                
                for input_file in "${input_files[@]}"; do
                    if timeout 5s "$harness_bin" "$input_file" >/dev/null 2>&1; then
                        ((success_count++))
                    fi
                done
                
                unset LLVM_PROFILE_FILE
                
                echo -e "${BLUE}  Successfully processed $success_count/${#input_files[@]} inputs${NC}"
            fi
            
            # Check if we have coverage data (either merged or generated)
            if [[ -f "$harness_profraw" ]] && [[ -s "$harness_profraw" ]]; then
                # Convert .profraw to .profdata
                echo -e "${BLUE}  Converting coverage data for $harness_name...${NC}"
                profdata_file="$COVERAGE_DIR/${harness_name}.profdata"
                
                if llvm-profdata-14 merge -sparse "$harness_profraw" -o "$profdata_file" 2>/dev/null; then
                    profdata_files+=("$profdata_file")
                    executed_harnesses+=("$harness_name")
                    
                    echo -e "${GREEN}  ✓ Coverage data processed for $harness_name${NC}"
                    
                    # Generate individual harness reports
                    echo -e "${BLUE}  Generating HTML report for $harness_name...${NC}"
                    mkdir -p "$COVERAGE_DIR/html/${harness_name}"
                    if llvm-cov-14 show "$harness_bin" -instr-profile="$profdata_file" \
                        -format=html -output-dir="$COVERAGE_DIR/html/${harness_name}" \
                        -show-line-counts -show-regions -show-expansions \
                        -ignore-filename-regex="harnesses/.*\.c" 2>/dev/null; then
                        echo -e "${GREEN}    ✓ HTML report generated${NC}"
                    else
                        echo -e "${YELLOW}    ⚠ HTML report failed${NC}"
                    fi
                    
                    echo -e "${BLUE}  Generating text summary for $harness_name...${NC}"
                    if llvm-cov-14 report "$harness_bin" -instr-profile="$profdata_file" \
                        -ignore-filename-regex="harnesses/.*\.c" \
                        > "$COVERAGE_DIR/text/${harness_name}_summary.txt" 2>/dev/null; then
                        echo -e "${GREEN}    ✓ Text report generated${NC}"
                    else
                        echo -e "${YELLOW}    ⚠ Text report failed${NC}"
                    fi
                    
                    echo -e "${BLUE}  Generating JSON report for $harness_name...${NC}"
                    if llvm-cov-14 export "$harness_bin" -instr-profile="$profdata_file" \
                        -ignore-filename-regex="harnesses/.*\.c" \
                        > "$COVERAGE_DIR/json/${harness_name}_coverage.json" 2>/dev/null; then
                        echo -e "${GREEN}    ✓ JSON report generated${NC}"
                    else
                        echo -e "${YELLOW}    ⚠ JSON report failed${NC}"
                    fi
                else
                    echo -e "${RED}  ✗ Failed to process coverage data for $harness_name${NC}"
                fi
                
                # Clean up raw profile
                rm -f "$harness_profraw"
            else
                echo -e "${YELLOW}  Warning: No coverage data generated for $harness_name${NC}"
            fi
            echo ""
        fi
    done
    
    # Generate unified coverage report if we have multiple harnesses
    if [[ ${#profdata_files[@]} -gt 1 ]]; then
        echo -e "${BLUE}Generating unified coverage report...${NC}"
        
        # Merge all profdata files
        unified_profdata="$COVERAGE_DIR/unified_coverage.profdata"
        if llvm-profdata-14 merge -sparse "${profdata_files[@]}" -o "$unified_profdata" 2>/dev/null; then
            # Get all harness binaries for unified report
            harness_bins=()
            for harness in "${executed_harnesses[@]}"; do
                harness_bin="${BUILD_DIR}/${harness}"
                if [[ -f "$harness_bin" ]]; then
                    harness_bins+=("$harness_bin")
                fi
            done
            
            if [[ ${#harness_bins[@]} -gt 0 ]]; then
                # Unified HTML report (exclude harness code, include only FriBidi library)
                echo -e "${BLUE}  Generating unified HTML report...${NC}"
                llvm-cov-14 show "${harness_bins[@]}" -instr-profile="$unified_profdata" \
                    -format=html -output-dir="$COVERAGE_DIR/html/unified" \
                    -show-line-counts -show-regions -show-expansions \
                    -ignore-filename-regex="harnesses/.*\.c" 2>/dev/null
                
                # Unified text summary
                echo -e "${BLUE}  Generating unified text summary...${NC}"
                llvm-cov-14 report "${harness_bins[@]}" -instr-profile="$unified_profdata" \
                    -ignore-filename-regex="harnesses/.*\.c" \
                    > "$COVERAGE_DIR/text/unified_summary.txt" 2>/dev/null
                
                # Unified JSON report
                echo -e "${BLUE}  Generating unified JSON report...${NC}"
                llvm-cov-14 export "${harness_bins[@]}" -instr-profile="$unified_profdata" \
                    -ignore-filename-regex="harnesses/.*\.c" \
                    > "$COVERAGE_DIR/json/unified_coverage.json" 2>/dev/null
            fi
        else
            echo -e "${YELLOW}Warning: Failed to merge profdata files for unified report${NC}"
        fi
    elif [[ ${#profdata_files[@]} -eq 1 ]]; then
        echo -e "${BLUE}Creating unified report from single harness...${NC}"
        # Copy single harness reports as unified
        harness="${executed_harnesses[0]}"
        cp -r "$COVERAGE_DIR/html/${harness}" "$COVERAGE_DIR/html/unified" 2>/dev/null || true
        cp "$COVERAGE_DIR/text/${harness}_summary.txt" "$COVERAGE_DIR/text/unified_summary.txt" 2>/dev/null || true
        cp "$COVERAGE_DIR/json/${harness}_coverage.json" "$COVERAGE_DIR/json/unified_coverage.json" 2>/dev/null || true
    else
        echo -e "${YELLOW}Warning: No coverage data generated for any harnesses${NC}"
    fi
    
    echo -e "${GREEN}✓ Coverage reports generated in: $COVERAGE_DIR${NC}"
    echo -e "${GREEN}  HTML reports: $COVERAGE_DIR/html/${NC}"
    echo -e "${GREEN}  Text summaries: $COVERAGE_DIR/text/${NC}"
    echo -e "${GREEN}  JSON data: $COVERAGE_DIR/json/${NC}"
}

# Function to run individual harness
run_harness() {
    local harness_name="$1"
    local max_time="$2"
    local max_len="$3"
    
    local harness_path="${BUILD_DIR}/${harness_name}"
    local corpus_path="${CORPUS_DIR}/${harness_name}"
    local artifacts_path="${ARTIFACTS_DIR}/${harness_name}"
    
    if [[ ! -f "$harness_path" ]]; then
        echo -e "${RED}Harness not found: $harness_path${NC}"
        return 1
    fi
    
    # Create directories and corpus
    create_seed_corpus "$harness_name"
    mkdir -p "$artifacts_path"
    
    echo -e "${YELLOW}Running $harness_name for ${max_time} seconds (max_len: ${max_len})...${NC}"
    
    # Run the harness with coverage collection
    local start_time=$(date +%s)
    
    # Create a unique profile file for this run  
    local profile_file="${artifacts_path}/fuzzing_%p.profraw"
    
    echo -e "${BLUE}  Profile file: $profile_file${NC}"
    echo -e "${BLUE}  Command: timeout ${max_time}s $harness_path [fuzzer args] $corpus_path${NC}"
    
    # Export the profile file and run fuzzing
    export LLVM_PROFILE_FILE="$profile_file"
    timeout "${max_time}s" "$harness_path" \
        -max_total_time="$max_time" \
        -max_len="$max_len" \
        -print_final_stats=1 \
        -artifact_prefix="${artifacts_path}/" \
        "$corpus_path" 2>/dev/null || true
    
    unset LLVM_PROFILE_FILE
    
    local end_time=$(date +%s)
    local duration=$((end_time - start_time))
    
    # Check for crashes/artifacts
    local crash_count=$(find "$artifacts_path" -name "crash-*" 2>/dev/null | wc -l)
    local leak_count=$(find "$artifacts_path" -name "leak-*" 2>/dev/null | wc -l)
    local timeout_count=$(find "$artifacts_path" -name "timeout-*" 2>/dev/null | wc -l)
    
    echo -e "${CYAN}Results for ${harness_name} (${duration}s):${NC}"
    if [[ $crash_count -gt 0 ]]; then
        echo -e "${RED}  🚨 CRASHES: $crash_count${NC}"
    fi
    if [[ $leak_count -gt 0 ]]; then
        echo -e "${RED}  🚨 LEAKS: $leak_count${NC}"
    fi
    if [[ $timeout_count -gt 0 ]]; then
        echo -e "${YELLOW}  ⚠ TIMEOUTS: $timeout_count${NC}"
    fi
    
    if [[ $crash_count -eq 0 ]] && [[ $leak_count -eq 0 ]]; then
        echo -e "${GREEN}  ✓ No vulnerabilities found${NC}"
    fi
    
    # Count corpus size
    local corpus_count=$(find "$corpus_path" -type f 2>/dev/null | wc -l)
    echo -e "${BLUE}  📁 Final corpus size: $corpus_count files${NC}"
    
    echo ""
    return 0
}

# Get fuzzing time based on mode and custom settings
get_fuzzing_time() {
    if [[ -n "$CUSTOM_TIME" ]]; then
        echo "$CUSTOM_TIME"
        return
    fi
    
    case "$FUZZING_MODE" in
        "quick")
            echo "$DEFAULT_QUICK_TIME"
            ;;
        "medium")
            echo "$DEFAULT_MEDIUM_TIME"
            ;;
        "full")
            echo "$DEFAULT_FULL_TIME"
            ;;
        "single")
            echo "$DEFAULT_SINGLE_TIME"
            ;;
        *)
            echo "$DEFAULT_QUICK_TIME"
            ;;
    esac
}

# Get max length based on harness type
get_max_len() {
    local harness_name="$1"
    
    if [[ -n "$CUSTOM_MAX_LEN" ]]; then
        echo "$CUSTOM_MAX_LEN"
        return
    fi
    
    case "$harness_name" in
        "log2vis_harness"|"reorder_line_harness"|"utf8_conversion_harness")
            echo "5000"
            ;;
        "charset_to_unicode_harness"|"unicode_to_charset_harness"|"shape_"*"_harness")
            echo "2000"
            ;;
        "get_"*"_harness"|"debug_status_harness"|"char_set_info_harness")
            echo "500"
            ;;
        *)
            echo "1000"
            ;;
    esac
}

# Define harness sets
declare -a QUICK_HARNESSES=(
    "charset_to_unicode_harness"
    "unicode_to_charset_harness"
    "utf8_conversion_harness"
    "log2vis_harness"
    "reorder_line_harness"
)

declare -a MEDIUM_HARNESSES=(
    "charset_to_unicode_harness"
    "unicode_to_charset_harness"
    "utf8_conversion_harness"
    "log2vis_harness"
    "reorder_line_harness"
    "remove_bidi_marks_harness"
    "embedding_levels_harness"
    "bracket_types_harness"
    "shape_arabic_harness"
    "shape_harness"
    "shape_mirroring_harness"
    "deprecated_api_harness"
)

declare -a ALL_HARNESSES=(
    "charset_to_unicode_harness"
    "unicode_to_charset_harness"
    "utf8_conversion_harness"
    "log2vis_harness"
    "reorder_line_harness"
    "remove_bidi_marks_harness"
    "embedding_levels_harness"
    "bracket_types_harness"
    "shape_arabic_harness"
    "shape_harness"
    "shape_mirroring_harness"
    "deprecated_api_harness"
    "set_debug_harness"
    "get_bidi_types_harness"
    "join_arabic_harness"
    "get_joining_types_harness"
    "get_mirror_char_harness"
    "parse_charset_harness"
    "get_par_direction_harness"
    "get_bracket_harness"
    "char_set_info_harness"
    "get_bidi_type_harness"
    "debug_status_harness"
    "get_type_names_harness"
)

# Main execution starts here
echo -e "${CYAN}Mode: ${FUZZING_MODE}${NC}"
echo -e "${CYAN}Fuzzing time per harness: $(get_fuzzing_time) seconds${NC}"
if [[ -n "$CUSTOM_MAX_LEN" ]]; then
    echo -e "${CYAN}Custom max length: $CUSTOM_MAX_LEN${NC}"
fi
echo ""

# Build phase
if [[ "$SKIP_BUILD" != true ]]; then
    build_harnesses
    echo ""
else
    echo -e "${YELLOW}Skipping build (using existing harnesses)${NC}"
    echo ""
fi

# Exit if build-only mode
if [[ "$BUILD_ONLY" == true ]]; then
    echo -e "${GREEN}Build completed. Exiting (build-only mode).${NC}"
    exit 0
fi

# Select harnesses based on mode
case "$FUZZING_MODE" in
    "quick")
        SELECTED_HARNESSES=("${QUICK_HARNESSES[@]}")
        ;;
    "medium")
        SELECTED_HARNESSES=("${MEDIUM_HARNESSES[@]}")
        ;;
    "full")
        SELECTED_HARNESSES=("${ALL_HARNESSES[@]}")
        ;;
    "single")
        SELECTED_HARNESSES=("$SINGLE_HARNESS")
        ;;
esac

# Start fuzzing
echo -e "${GREEN}Starting ALFHA fuzzing campaign...${NC}"
echo -e "${BLUE}Selected harnesses: ${#SELECTED_HARNESSES[@]}${NC}"
echo ""

total_harnesses=${#SELECTED_HARNESSES[@]}
current_harness=0
total_crashes=0
total_leaks=0
total_timeouts=0
harnesses_with_issues=0
start_campaign=$(date +%s)

for harness_name in "${SELECTED_HARNESSES[@]}"; do
    current_harness=$((current_harness + 1))
    fuzzing_time=$(get_fuzzing_time)
    max_len=$(get_max_len "$harness_name")
    
    echo -e "${PURPLE}═══════════════════════════════════════════════════════════════${NC}"
    echo -e "${PURPLE}[$current_harness/$total_harnesses] $harness_name${NC}"
    echo -e "${PURPLE}═══════════════════════════════════════════════════════════════${NC}"
    
    run_harness "$harness_name" "$fuzzing_time" "$max_len"
    
    # Update totals
    artifacts_path="${ARTIFACTS_DIR}/${harness_name}"
    crashes=$(find "$artifacts_path" -name "crash-*" 2>/dev/null | wc -l)
    leaks=$(find "$artifacts_path" -name "leak-*" 2>/dev/null | wc -l)
    timeouts=$(find "$artifacts_path" -name "timeout-*" 2>/dev/null | wc -l)
    
    total_crashes=$((total_crashes + crashes))
    total_leaks=$((total_leaks + leaks))
    total_timeouts=$((total_timeouts + timeouts))
    
    if [[ $crashes -gt 0 ]] || [[ $leaks -gt 0 ]] || [[ $timeouts -gt 0 ]]; then
        harnesses_with_issues=$((harnesses_with_issues + 1))
    fi
done

end_campaign=$(date +%s)
campaign_duration=$((end_campaign - start_campaign))

# Final summary
echo -e "${PURPLE}╔═══════════════════════════════════════════════════════════════╗${NC}"
echo -e "${PURPLE}║                    ALFHA CAMPAIGN COMPLETED                   ║${NC}"
echo -e "${PURPLE}╚═══════════════════════════════════════════════════════════════╝${NC}"

echo -e "${CYAN}Campaign Summary:${NC}"
echo -e "${BLUE}  Duration: ${campaign_duration} seconds ($(($campaign_duration / 60)) minutes)${NC}"
echo -e "${BLUE}  Harnesses executed: $total_harnesses${NC}"
echo -e "${BLUE}  Mode: $FUZZING_MODE${NC}"
echo -e "${BLUE}  Time per harness: $(get_fuzzing_time) seconds${NC}"

echo ""
echo -e "${CYAN}Vulnerability Discovery Results:${NC}"
if [[ $total_crashes -gt 0 ]] || [[ $total_leaks -gt 0 ]]; then
    echo -e "${RED}🚨 VULNERABILITIES DISCOVERED! 🚨${NC}"
    echo -e "${RED}  Total crashes: $total_crashes${NC}"
    echo -e "${RED}  Total memory leaks: $total_leaks${NC}"
    echo -e "${YELLOW}  Total timeouts: $total_timeouts${NC}"
    echo -e "${YELLOW}  Harnesses with issues: $harnesses_with_issues${NC}"
    echo ""
    
    # Show details for harnesses with issues
    echo -e "${YELLOW}Detailed Results:${NC}"
    for dir in "$ARTIFACTS_DIR"/*/; do
        if [[ -d "$dir" ]]; then
            crashes=$(find "$dir" -name "crash-*" 2>/dev/null | wc -l)
            leaks=$(find "$dir" -name "leak-*" 2>/dev/null | wc -l)
            timeouts=$(find "$dir" -name "timeout-*" 2>/dev/null | wc -l)
            
            if [[ $crashes -gt 0 ]] || [[ $leaks -gt 0 ]] || [[ $timeouts -gt 0 ]]; then
                harness=$(basename "$dir")
                echo -e "${YELLOW}  $harness: ${RED}$crashes crashes, $leaks leaks${YELLOW}, $timeouts timeouts${NC}"
            fi
        fi
    done
    
    echo ""
    echo -e "${YELLOW}Next Steps:${NC}"
    echo -e "${GREEN}1. Analyze artifacts: ls -la $ARTIFACTS_DIR/${NC}"
    echo -e "${GREEN}2. Reproduce crashes: <harness_path> <crash_file>${NC}"
    echo -e "${GREEN}3. Create minimal PoCs for responsible disclosure${NC}"
else
    echo -e "${GREEN}✓ No critical vulnerabilities found in this session${NC}"
    echo -e "${YELLOW}  Consider running with longer times or 'full' mode${NC}"
fi

# Generate coverage reports
generate_coverage_report

echo ""
echo -e "${BLUE}Artifacts stored in: $ARTIFACTS_DIR${NC}"
echo -e "${BLUE}Corpus files in: $CORPUS_DIR${NC}"
echo -e "${BLUE}Coverage reports: $REPORTS_DIR${NC}"
echo -e "${BLUE}Session completed: $(date)${NC}"
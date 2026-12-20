#!/bin/bash

set -e

# LCMS Fuzzing Harnesses - Build and Run Script

# Configuration
DEFAULT_FUZZ_TIME=600  # Default fuzzing time in seconds (5 minutes)
DEFAULT_JOBS=4         # Default parallel jobs
ENABLE_COVERAGE=false  # Enable coverage reporting by default

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

print_usage() {
    echo "Usage: $0 [OPTIONS] [HARNESS_NAME]"
    echo ""
    echo "Options:"
    echo "  -t, --time SECONDS    Fuzzing time per harness (default: $DEFAULT_FUZZ_TIME)"
    echo "  -j, --jobs NUMBER     Parallel jobs for building (default: $DEFAULT_JOBS)"
    echo "  -l, --list           List available harnesses"
    echo "  -c, --clean          Clean build directory"
    echo "  --coverage           Enable LLVM coverage reporting"
    echo "  -h, --help           Show this help"
    echo ""
    echo "Examples:"
    echo "  $0                           # Build and run all harnesses (${DEFAULT_FUZZ_TIME}s each)"
    echo "  $0 -t 1800                   # Run all harnesses for 30 minutes each"
    echo "  $0 header_parsing_harness    # Run specific harness only"
    echo "  $0 -t 600 memory_allocation_harness # Run specific harness for 10 minutes"
    echo "  $0 --coverage                # Run with coverage reporting"
    echo "  $0 -l                        # List available harnesses"
    echo "  $0 -c                        # Clean build directory"
}

print_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Get the directory of this script
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR="$(cd "${SCRIPT_DIR}/../../target" && pwd)"
BUILD_DIR="${SCRIPT_DIR}/build"
OUT_DIR="${SCRIPT_DIR}/out"
CORPUS_DIR="${SCRIPT_DIR}/corpus"
REPORTS_DIR="${SCRIPT_DIR}/reports"

# List of available harnesses
HARNESSES=(
    "simple_harness"
    "header_parsing_harness"
    "memory_allocation_harness"
    "lut_parsing_harness"
    "pipeline_parsing_harness"
    "it8_parsing_harness"
    "tag_parsing_harness"
    "it8_file_parsing_harness"
    "lut_array_parsing_harness"
    "curve_parsing_harness"
    "integer_array_parsing_harness"
    "file_parsing_harness"
    "colorant_table_parsing_harness"
    "text_parsing_harness"
    "transform_validation_harness"
    "profile_linking_harness"
    "memory_io_harness"
    "threaded_io_harness"
    "mlu_parsing_harness"
    "sequence_parsing_harness"
    "legacy_color_harness"
    "it8_symbol_harness"
    "stream_parsing_harness"
    "serialization_harness"
    "integer_parsing_harness"
    "array_parsing_harness"
    "table_parsing_harness"
    "signature_validation_harness"
    "metadata_harness"
    "file_io_harness"
    "transform_management_harness"
    "memory_management_harness"
    "profile_creation_harness"
    "header_serialization_harness"
    "format_string_harness"
    "critical_memory_allocation_harness"
    "threaded_memory_vulnerability_harness"
    "numeric_parsing_vulnerability_harness"
    "cmsmalloc_harness"
    "cmsmallocze_harness"
    "cmsrealloc_harness"
    "cmsopenprofilefromemthr_harness"
    "getxformcolorspaces_harness"
    "cgats_float_parsing_harness"
    "device_class_validation_harness"
    "alignment_check_harness"
    "xyz_data_parsing_harness"
    "uint64_array_parsing_harness"
    "data_tag_parsing_harness"
    "type_xyz_read_harness"
    "type_data_read_harness"
    "type_mpe_parsing_harness"
)

list_harnesses() {
    echo "Available harnesses:"
    for i in "${!HARNESSES[@]}"; do
        printf "%2d. %s\n" $((i+1)) "${HARNESSES[$i]}"
    done
}

clean_build() {
    print_info "Cleaning build directory..."
    rm -rf "$BUILD_DIR"
    rm -rf "$OUT_DIR"
    rm -rf "$REPORTS_DIR"
    cd "$TARGET_DIR" 2>/dev/null && make clean 2>/dev/null || true
    print_success "Build directory cleaned"
}

setup_coverage() {
    if [ "$ENABLE_COVERAGE" = true ]; then
        print_info "Setting up coverage reporting..."
        mkdir -p "$REPORTS_DIR"
        
        # Set coverage-specific environment variables
        export LLVM_PROFILE_FILE="$REPORTS_DIR/coverage-%p-%m.profraw"
        
        print_success "Coverage reporting enabled"
        print_info "Profile files will be saved to: $REPORTS_DIR"
    fi
}

generate_coverage_report() {
    if [ "$ENABLE_COVERAGE" = true ]; then
        print_info "Generating coverage reports..."
        
        # Use versioned LLVM tools to match clang version
        local llvm_profdata="llvm-profdata-14"
        local llvm_cov="llvm-cov-14"
        
        # Fallback to non-versioned tools if versioned ones are not available
        if ! command -v "$llvm_profdata" >/dev/null 2>&1; then
            llvm_profdata="llvm-profdata"
            if ! command -v "$llvm_profdata" >/dev/null 2>&1; then
                print_error "llvm-profdata not found. Please install LLVM tools."
                return 1
            fi
        fi
        
        if ! command -v "$llvm_cov" >/dev/null 2>&1; then
            llvm_cov="llvm-cov"
            if ! command -v "$llvm_cov" >/dev/null 2>&1; then
                print_error "llvm-cov not found. Please install LLVM tools."
                return 1
            fi
        fi
        
        print_info "Using LLVM tools: $llvm_profdata, $llvm_cov"
        
        # Find all profile raw files
        local profraw_files=$(find "$REPORTS_DIR" -name "*.profraw" 2>/dev/null | tr '\n' ' ')
        
        if [ -z "$profraw_files" ]; then
            print_warning "No coverage profile files found in $REPORTS_DIR"
            print_info "Available files in reports directory:"
            ls -la "$REPORTS_DIR" || true
            return 0
        fi
        
        print_info "Found profile files: $profraw_files"
        
        # Merge profile data
        local profdata_file="$REPORTS_DIR/merged.profdata"
        print_info "Merging profile data..."
        $llvm_profdata merge -sparse $profraw_files -o "$profdata_file"
        
        if [ ! -f "$profdata_file" ]; then
            print_error "Failed to merge profile data"
            return 1
        fi
        
        # Find all instrumented binaries
        local binaries=$(find "$OUT_DIR" -type f -executable 2>/dev/null | tr '\n' ' ')
        
        if [ -z "$binaries" ]; then
            print_warning "No instrumented binaries found"
            return 0
        fi
        
        print_info "Found instrumented binaries: $binaries"
        
        # Generate text coverage report - exclude harness files and focus on LCMS2 library sources
        print_info "Generating text coverage report..."
        $llvm_cov report $binaries -instr-profile="$profdata_file" \
            -ignore-filename-regex=".*harnesses/.*\.c$" \
            -ignore-filename-regex=".*\.h$" \
            -show-instantiation-summary > "$REPORTS_DIR/coverage-summary.txt"
        
        # Generate detailed text coverage report
        print_info "Generating detailed coverage report..."
        $llvm_cov show $binaries -instr-profile="$profdata_file" \
            -format=text \
            -output-dir="$REPORTS_DIR" \
            -show-line-counts \
            -show-regions \
            -ignore-filename-regex=".*harnesses/.*\.c$" \
            -ignore-filename-regex=".*\.h$"
        
        # Generate HTML coverage report
        print_info "Generating HTML coverage report..."
        $llvm_cov show $binaries -instr-profile="$profdata_file" \
            -format=html \
            -output-dir="$REPORTS_DIR/html" \
            -show-line-counts \
            -show-regions \
            -ignore-filename-regex=".*harnesses/.*\.c$" \
            -ignore-filename-regex=".*\.h$" \
            -Xdemangler c++filt
        
        # Generate JSON coverage report for further analysis
        print_info "Generating JSON coverage report..."
        $llvm_cov export $binaries -instr-profile="$profdata_file" \
            -ignore-filename-regex=".*harnesses/.*\.c$" \
            -ignore-filename-regex=".*\.h$" \
            -format=text > "$REPORTS_DIR/coverage-data.json"
        
        print_success "Coverage reports generated successfully!"
        print_info "Reports location: $REPORTS_DIR"
        print_info "  - Summary: $REPORTS_DIR/coverage-summary.txt"
        print_info "  - HTML report: $REPORTS_DIR/html/index.html"
        print_info "  - JSON data: $REPORTS_DIR/coverage-data.json"
        
        # Clean up raw profile files to save space
        print_info "Cleaning up raw profile files..."
        rm -f $profraw_files
        
        return 0
    fi
}

build_lcms() {
    print_info "Building LCMS2 library..."
    cd "$TARGET_DIR"

    # Check if autogen.sh exists and run it if configure doesn't exist
    if [ ! -f configure ] && [ -f autogen.sh ]; then
        print_info "Running autogen.sh to generate configure script..."
        ./autogen.sh
    fi

    # Force rebuild with coverage flags if coverage is enabled
    local need_reconfigure=false
    if [ "$ENABLE_COVERAGE" = true ]; then
        # Check if the library was built without coverage
        if [ -f Makefile ] && ! grep -q "fprofile-instr-generate" Makefile; then
            print_info "Coverage enabled - forcing reconfiguration..."
            make clean || true
            rm -f Makefile config.log config.status
            need_reconfigure=true
        elif [ ! -f Makefile ]; then
            need_reconfigure=true
        fi
    elif [ ! -f Makefile ]; then
        need_reconfigure=true
    fi

    # Configure if needed
    if [ "$need_reconfigure" = true ]; then
        print_info "Configuring LCMS2..."
        CC=${CC:-clang}
        CXX=${CXX:-clang++}
        
        # Base flags - removed -fno-sanitize-recover=all to allow continuation after errors
        BASE_CFLAGS="-g -O2 -fsanitize=address,undefined"
        BASE_CXXFLAGS="-g -O2 -fsanitize=address,undefined"
        
        # Add coverage flags if enabled
        if [ "$ENABLE_COVERAGE" = true ]; then
            print_info "Adding coverage instrumentation to LCMS2..."
            BASE_CFLAGS="$BASE_CFLAGS -fprofile-instr-generate -fcoverage-mapping"
            BASE_CXXFLAGS="$BASE_CXXFLAGS -fprofile-instr-generate -fcoverage-mapping"
        fi
        
        CFLAGS=${CFLAGS:-"$BASE_CFLAGS"}
        CXXFLAGS=${CXXFLAGS:-"$BASE_CXXFLAGS"}
        
        ./configure \
            CC="$CC" \
            CXX="$CXX" \
            CFLAGS="$CFLAGS" \
            CXXFLAGS="$CXXFLAGS" \
            --disable-shared \
            --enable-static
    fi

    print_info "Building LCMS2..."
    make clean || true
    make -j${DEFAULT_JOBS}

    # Verify library exists
    LCMS_LIB="${TARGET_DIR}/src/.libs/liblcms2.a"
    if [ ! -f "$LCMS_LIB" ]; then
        print_error "LCMS2 library not found at $LCMS_LIB"
        return 1
    fi

    print_success "LCMS2 library built successfully"
    return 0
}

build_harnesses() {
    print_info "Building fuzzing harnesses..."

    # Create build and output directories
    mkdir -p "$BUILD_DIR"
    mkdir -p "$OUT_DIR"
    mkdir -p "$CORPUS_DIR"
    
    # Force rebuild of harnesses if coverage is enabled
    if [ "$ENABLE_COVERAGE" = true ] && [ -d "$OUT_DIR" ]; then
        print_info "Coverage enabled - cleaning existing harnesses..."
        rm -f "$OUT_DIR"/*
    fi

    cd "$SCRIPT_DIR"

    # Compiler and flags
    CC=${CC:-clang}
    BASE_CFLAGS="-g -O2"
    
    # Add libFuzzer support
    FUZZER_FLAGS="-fsanitize=fuzzer"
    SANITIZER_FLAGS="-fsanitize=address,undefined"
    
    # Add coverage flags if enabled
    COVERAGE_FLAGS=""
    if [ "$ENABLE_COVERAGE" = true ]; then
        print_info "Adding coverage instrumentation to harnesses..."
        COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"
    fi
    
    CFLAGS=${CFLAGS:-"$BASE_CFLAGS"}
    LCMS_INCLUDE_DIR="${TARGET_DIR}/include"
    LCMS_LIB="${TARGET_DIR}/src/.libs/liblcms2.a"

    # Common compiler flags
    COMMON_FLAGS=(
        -I"$LCMS_INCLUDE_DIR"
        $CFLAGS
        $SANITIZER_FLAGS
        $COVERAGE_FLAGS
        $FUZZER_FLAGS
        -std=c99
        -Wall
        -Wextra
    )

    # Build each harness
    for harness in "${HARNESSES[@]}"; do
        print_info "Building $harness..."
        
        # Look for harness source in harnesses/ subdirectory
        local harness_source="harnesses/${harness}.c"
        if [ ! -f "$harness_source" ]; then
            # Fallback to current directory
            harness_source="${harness}.c"
            if [ ! -f "$harness_source" ]; then
                print_warning "Source file ${harness}.c not found in harnesses/ or current directory, skipping..."
                continue
            fi
        fi
        
        $CC "${COMMON_FLAGS[@]}" \
            -o "$OUT_DIR/$harness" \
            "$harness_source" \
            "$LCMS_LIB" \
            -lm
        
        if [ $? -eq 0 ]; then
            print_success "$harness built successfully"
        else
            print_warning "Failed to build $harness - skipping"
        fi
    done

    return 0
}

create_initial_corpus() {
    print_info "Creating initial corpus..."
    
    # Copy any existing ICC profiles from target directory
    find "$TARGET_DIR" -name "*.icc" -o -name "*.icm" -o -name "*.pf" 2>/dev/null | while read profile; do
        cp "$profile" "$CORPUS_DIR/" 2>/dev/null || true
    done
    
    # Create some basic test files
    mkdir -p "$CORPUS_DIR"
    
    # Create minimal ICC profile header
    echo -ne '\x00\x00\x00\x80ADBE\x02\x20\x00\x00mntr' > "$CORPUS_DIR/minimal.icc"
    echo -ne 'RGB XYZ \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00' >> "$CORPUS_DIR/minimal.icc"
    
    # Create minimal IT8 file
    cat > "$CORPUS_DIR/minimal.it8" << 'EOF'
IT8.7/1
ORIGINATOR "Test"
NUMBER_OF_FIELDS 3
NUMBER_OF_SETS 1
BEGIN_DATA_FORMAT
RGB_R RGB_G RGB_B
END_DATA_FORMAT
BEGIN_DATA
0.5 0.5 0.5
END_DATA
EOF
    
    # Create some random data files
    head -c 1024 /dev/urandom > "$CORPUS_DIR/random1.bin" 2>/dev/null || echo "test" > "$CORPUS_DIR/random1.bin"
    head -c 2048 /dev/urandom > "$CORPUS_DIR/random2.bin" 2>/dev/null || echo "larger test data" > "$CORPUS_DIR/random2.bin"
    
    print_success "Initial corpus created"
}

run_harness() {
    local harness_name="$1"
    local fuzz_time="$2"
    
    print_info "Running $harness_name for ${fuzz_time} seconds..."
    
    local harness_path="$OUT_DIR/$harness_name"
    if [ ! -f "$harness_path" ]; then
        print_error "Harness $harness_name not found at $harness_path"
        return 1
    fi
    
    # Create harness-specific corpus directory
    local harness_corpus="$CORPUS_DIR/$harness_name"
    mkdir -p "$harness_corpus"
    
    # Copy general corpus to harness-specific corpus
    cp "$CORPUS_DIR"/*.* "$harness_corpus/" 2>/dev/null || true
    
    # Run the fuzzer
    print_info "Starting fuzzer: $harness_name"
    echo "Command: $harness_path -max_total_time=$fuzz_time $harness_corpus"
    echo "Corpus directory: $harness_corpus"
    if [ "$ENABLE_COVERAGE" = true ]; then
        echo "Coverage profile files will be saved to: $REPORTS_DIR"
    fi
    echo "Press Ctrl+C to stop early..."
    echo ""
    
    # Set environment variables to continue fuzzing after crashes
    # More comprehensive ASan settings to prevent early termination
    export ASAN_OPTIONS="abort_on_error=0:halt_on_error=0:continue_on_error=1:print_stats=1:exitcode=0:allow_user_segv_handler=1:handle_segv=0:handle_sigbus=0:handle_abort=0:handle_sigfpe=0:handle_sigill=0"
    export UBSAN_OPTIONS="halt_on_error=0:print_stacktrace=1:exitcode=0:abort_on_error=0"
    export MSAN_OPTIONS="halt_on_error=0:print_stats=1:exitcode=0:abort_on_error=0"
    
    # Additional environment variables to prevent termination
    export AFL_SKIP_CRASHES=1
    export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
    
    # Ensure coverage environment variable is set for the fuzzer process
    if [ "$ENABLE_COVERAGE" = true ]; then
        export LLVM_PROFILE_FILE="$REPORTS_DIR/coverage-%p-%m.profraw"
        # Use a wrapper script to handle crashes and continue fuzzing
        (
            start_time=$(date +%s)
            end_time=$((start_time + fuzz_time))
            while [ $(date +%s) -lt $end_time ]; do
                "$harness_path" \
                    -max_total_time=60 \
                    -print_final_stats=1 \
                    -print_corpus_stats=1 \
                    -ignore_crashes=1 \
                    -ignore_timeouts=1 \
                    -ignore_ooms=1 \
                    -error_exitcode=0 \
                    -exit_on_src_pos=0 \
                    -exit_on_item=0 \
                    -close_fd_mask=3 \
                    "$harness_corpus" || true
                sleep 1
            done
        ) &
        fuzz_pid=$!
        sleep "$fuzz_time"
        kill -TERM $fuzz_pid 2>/dev/null || true
        wait $fuzz_pid 2>/dev/null || true
    else
        # Use a wrapper script to handle crashes and continue fuzzing  
        (
            start_time=$(date +%s)
            end_time=$((start_time + fuzz_time))
            while [ $(date +%s) -lt $end_time ]; do
                "$harness_path" \
                    -max_total_time=60 \
                    -print_final_stats=1 \
                    -print_corpus_stats=1 \
                    -ignore_crashes=1 \
                    -ignore_timeouts=1 \
                    -ignore_ooms=1 \
                    -error_exitcode=0 \
                    -exit_on_src_pos=0 \
                    -exit_on_item=0 \
                    -close_fd_mask=3 \
                    "$harness_corpus" || true
                sleep 1
            done
        ) &
        fuzz_pid=$!
        sleep "$fuzz_time"
        kill -TERM $fuzz_pid 2>/dev/null || true
        wait $fuzz_pid 2>/dev/null || true
    fi
    
    print_success "$harness_name completed"
    echo ""
}

# Parse command line arguments
FUZZ_TIME="$DEFAULT_FUZZ_TIME"
JOBS="$DEFAULT_JOBS"
SPECIFIC_HARNESS=""
CLEAN_ONLY=false
LIST_ONLY=false

while [[ $# -gt 0 ]]; do
    case $1 in
        -t|--time)
            FUZZ_TIME="$2"
            shift 2
            ;;
        -j|--jobs)
            JOBS="$2"
            shift 2
            ;;
        -l|--list)
            LIST_ONLY=true
            shift
            ;;
        -c|--clean)
            CLEAN_ONLY=true
            shift
            ;;
        --coverage)
            ENABLE_COVERAGE=true
            shift
            ;;
        -h|--help)
            print_usage
            exit 0
            ;;
        -*)
            print_error "Unknown option $1"
            print_usage
            exit 1
            ;;
        *)
            SPECIFIC_HARNESS="$1"
            shift
            ;;
    esac
done

# Handle special modes
if [ "$LIST_ONLY" = true ]; then
    list_harnesses
    exit 0
fi

if [ "$CLEAN_ONLY" = true ]; then
    clean_build
    exit 0
fi

# Validate specific harness if provided
if [ -n "$SPECIFIC_HARNESS" ]; then
    found=false
    for harness in "${HARNESSES[@]}"; do
        if [ "$harness" = "$SPECIFIC_HARNESS" ]; then
            found=true
            break
        fi
    done
    if [ "$found" = false ]; then
        print_error "Harness '$SPECIFIC_HARNESS' not found"
        list_harnesses
        exit 1
    fi
fi

# Validate fuzz time
if ! [[ "$FUZZ_TIME" =~ ^[0-9]+$ ]] || [ "$FUZZ_TIME" -lt 1 ]; then
    print_error "Invalid fuzzing time: $FUZZ_TIME (must be positive integer)"
    exit 1
fi

# Main execution
print_info "LCMS Fuzzing Harnesses"
print_info "Fuzzing time per harness: ${FUZZ_TIME} seconds"
print_info "Build jobs: ${JOBS}"
if [ "$ENABLE_COVERAGE" = true ]; then
    print_info "Coverage reporting: ENABLED"
else
    print_info "Coverage reporting: DISABLED"
fi
echo ""

# Setup coverage if enabled
setup_coverage

# Build phase
if ! build_lcms; then
    print_error "Failed to build LCMS2 library"
    exit 1
fi

if ! build_harnesses; then
    print_error "Failed to build harnesses"
    exit 1
fi

create_initial_corpus

print_success "Build completed successfully!"
echo ""

# Run phase
if [ -n "$SPECIFIC_HARNESS" ]; then
    print_info "Running specific harness: $SPECIFIC_HARNESS"
    run_harness "$SPECIFIC_HARNESS" "$FUZZ_TIME"
else
    print_info "Running all harnesses..."
    for harness in "${HARNESSES[@]}"; do
        if [ -f "$OUT_DIR/$harness" ]; then
            run_harness "$harness" "$FUZZ_TIME"
        else
            print_warning "Skipping $harness (not built)"
        fi
    done
fi

print_success "All fuzzing completed!"
echo ""

# Generate coverage report if enabled
if ! generate_coverage_report; then
    print_error "Failed to generate coverage report"
    exit 1
fi

print_info "Results can be found in: $CORPUS_DIR"
print_info "Crash files (if any) will be in the corpus directories"
if [ "$ENABLE_COVERAGE" = true ]; then
    print_info "Coverage reports can be found in: $REPORTS_DIR"
fi
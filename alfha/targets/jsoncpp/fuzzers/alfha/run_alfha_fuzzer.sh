#!/bin/bash

# ALFHA Standalone Fuzzer Runner for JsonCpp
# Runs the combined alfha_standalone binary for specified duration

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Default configuration
DEFAULT_DURATION=600  # 10 minutes (600 seconds)
BUILD_DIR="build"
ARTIFACTS_DIR="artifacts"
DICT_FILE="../../target/src/test_lib_json/fuzz.dict"
COVERAGE_MODE=false

# Parse command line arguments
DURATION="$DEFAULT_DURATION"
WORKERS=1
TIMEOUT=30

usage() {
    echo "Usage: $0 [OPTIONS]"
    echo
    echo "Options:"
    echo "  -d, --duration SECONDS   Fuzzing duration in seconds (default: $DEFAULT_DURATION)"
    echo "  -w, --workers NUM        Number of parallel workers (default: 1)"
    echo "  -t, --timeout SECONDS    Timeout per test case (default: 30)"
    echo "  --coverage              Enable coverage collection"
    echo "  --force-build           Force rebuild before running"
    echo "  -h, --help              Show this help"
    echo
    echo "Examples:"
    echo "  $0                      # Run for 10 minutes with default settings"
    echo "  $0 -d 1800              # Run for 30 minutes"
    echo "  $0 -d 300 -w 4          # Run for 5 minutes with 4 workers"
    echo "  $0 --coverage -d 600    # Run for 10 minutes with coverage"
}

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        -d|--duration)
            DURATION="$2"
            shift 2
            ;;
        -w|--workers)
            WORKERS="$2"
            shift 2
            ;;
        -t|--timeout)
            TIMEOUT="$2"
            shift 2
            ;;
        --coverage)
            COVERAGE_MODE=true
            shift
            ;;
        --force-build)
            echo -e "${YELLOW}[BUILD] Force rebuilding alfha_standalone...${NC}"
            ./build.sh
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            echo -e "${RED}[ERROR] Unknown option: $1${NC}"
            usage
            exit 1
            ;;
        *)
            echo -e "${RED}[ERROR] Unexpected argument: $1${NC}"
            usage
            exit 1
            ;;
    esac
done

# Validate duration
if ! [[ "$DURATION" =~ ^[0-9]+$ ]] || [[ "$DURATION" -lt 1 ]]; then
    echo -e "${RED}[ERROR] Invalid duration: $DURATION (must be positive integer)${NC}"
    exit 1
fi

# Determine binary paths
if [[ "$COVERAGE_MODE" == "true" ]]; then
    FUZZER_BINARY="$BUILD_DIR/alfha_standalone_cov"
    ARTIFACTS_PATH="$ARTIFACTS_DIR/alfha_standalone_cov"
else
    FUZZER_BINARY="$BUILD_DIR/alfha_standalone"
    ARTIFACTS_PATH="$ARTIFACTS_DIR/alfha_standalone"
fi

# Check if binary exists
if [[ ! -f "$FUZZER_BINARY" ]]; then
    echo -e "${RED}[ERROR] Fuzzer binary not found: $FUZZER_BINARY${NC}"
    echo -e "${YELLOW}[INFO] Run './build.sh' first to build the standalone fuzzer${NC}"
    exit 1
fi

# Create artifacts directory
mkdir -p "$ARTIFACTS_PATH"

echo -e "${GREEN}[ALFHA] Starting standalone fuzzer${NC}"
echo -e "${BLUE}[CONFIG] Duration: ${DURATION}s ($(($DURATION / 60))m $(($DURATION % 60))s)${NC}"
echo -e "${BLUE}[CONFIG] Workers: $WORKERS, Timeout: ${TIMEOUT}s${NC}"
echo -e "${BLUE}[CONFIG] Binary: $FUZZER_BINARY${NC}"
echo -e "${BLUE}[CONFIG] Artifacts: $ARTIFACTS_PATH${NC}"

if [[ "$COVERAGE_MODE" == "true" ]]; then
    echo -e "${YELLOW}[MODE] Coverage collection enabled${NC}"
fi

# Build fuzzer command
FUZZ_CMD="$FUZZER_BINARY $ARTIFACTS_PATH"

# Add dictionary if available
if [[ -f "$DICT_FILE" ]]; then
    FUZZ_CMD="$FUZZ_CMD -dict=$DICT_FILE"
    echo -e "${BLUE}[CONFIG] Using dictionary: $DICT_FILE${NC}"
fi

# Add core fuzzing parameters
FUZZ_CMD="$FUZZ_CMD -max_total_time=$DURATION"
FUZZ_CMD="$FUZZ_CMD -timeout=$TIMEOUT"
FUZZ_CMD="$FUZZ_CMD -print_final_stats=1"
FUZZ_CMD="$FUZZ_CMD -print_pcs=1"
FUZZ_CMD="$FUZZ_CMD -print_cov=1"

# Add workers if > 1
if [[ $WORKERS -gt 1 ]]; then
    FUZZ_CMD="$FUZZ_CMD -workers=$WORKERS"
fi

# Set up coverage environment if needed
if [[ "$COVERAGE_MODE" == "true" ]]; then
    export LLVM_PROFILE_FILE="$ARTIFACTS_PATH/alfha_standalone_%p.profraw"
    echo -e "${YELLOW}[COVERAGE] Profile files will be saved with pattern: alfha_standalone_*.profraw${NC}"
fi

# Record start time
START_TIME=$(date +%s)
echo -e "${GREEN}[START] $(date)${NC}"
echo -e "${BLUE}[EXEC] $FUZZ_CMD${NC}"
echo

# Execute fuzzer with timeout safety margin
SAFETY_MARGIN=60
TOTAL_TIMEOUT=$((DURATION + SAFETY_MARGIN))

if timeout ${TOTAL_TIMEOUT}s $FUZZ_CMD; then
    RESULT="SUCCESS"
else
    EXIT_CODE=$?
    if [[ $EXIT_CODE -eq 124 ]]; then
        RESULT="TIMEOUT"
    else
        RESULT="FAILED"
    fi
fi

# Record end time
END_TIME=$(date +%s)
ACTUAL_DURATION=$((END_TIME - START_TIME))

echo
echo -e "${GREEN}[FINISH] $(date)${NC}"
echo -e "${BLUE}[DURATION] Requested: ${DURATION}s, Actual: ${ACTUAL_DURATION}s${NC}"

# Analyze results
CRASHES=$(find "$ARTIFACTS_PATH" -name "crash-*" 2>/dev/null | wc -l)
HANGS=$(find "$ARTIFACTS_PATH" -name "timeout-*" 2>/dev/null | wc -l)
TOTAL_INPUTS=$(find "$ARTIFACTS_PATH" -type f -name "[a-f0-9]*" 2>/dev/null | wc -l)

echo
echo -e "${GREEN}[RESULTS]${NC}"
echo -e "  Status: $RESULT"
echo -e "  Crashes found: $CRASHES"
echo -e "  Timeouts found: $HANGS"
echo -e "  Total inputs generated: $TOTAL_INPUTS"

if [[ $CRASHES -gt 0 ]]; then
    echo -e "${RED}[ALERT] $CRASHES crashes detected!${NC}"
    echo -e "${YELLOW}[INFO] Crash files in: $ARTIFACTS_PATH${NC}"
    ls -la "$ARTIFACTS_PATH"/crash-* 2>/dev/null || true
fi

if [[ $HANGS -gt 0 ]]; then
    echo -e "${YELLOW}[ALERT] $HANGS timeout cases detected${NC}"
fi

# Process coverage data if available
if [[ "$COVERAGE_MODE" == "true" ]]; then
    echo
    echo -e "${YELLOW}[COVERAGE] Processing coverage data...${NC}"
    
    PROFRAW_FILES=$(find "$ARTIFACTS_PATH" -name "*.profraw" 2>/dev/null | wc -l)
    echo -e "${BLUE}[COVERAGE] Found $PROFRAW_FILES profile data files${NC}"
    
    if [[ $PROFRAW_FILES -gt 0 ]]; then
        # Merge coverage data
        COVERAGE_DATA="$ARTIFACTS_PATH/merged.profdata"
        
        if llvm-profdata-14 merge -sparse "$ARTIFACTS_PATH"/*.profraw -o "$COVERAGE_DATA"; then
            echo -e "${GREEN}[COVERAGE] Successfully merged profile data${NC}"
            
            # Generate coverage report
            COVERAGE_REPORT="$ARTIFACTS_PATH/coverage_report.txt"
            COVERAGE_HTML="$ARTIFACTS_PATH/coverage_report.html"
            
            if llvm-cov-14 report "$FUZZER_BINARY" -instr-profile="$COVERAGE_DATA" ../../target > "$COVERAGE_REPORT"; then
                echo -e "${GREEN}[COVERAGE] Text report: $COVERAGE_REPORT${NC}"
            fi
            
            if llvm-cov-14 show "$FUZZER_BINARY" -instr-profile="$COVERAGE_DATA" -format=html ../../target > "$COVERAGE_HTML"; then
                echo -e "${GREEN}[COVERAGE] HTML report: $COVERAGE_HTML${NC}"
            fi
            
            # Show coverage summary
            echo -e "${BLUE}[COVERAGE] Summary:${NC}"
            llvm-cov-14 report "$FUZZER_BINARY" -instr-profile="$COVERAGE_DATA" ../../target | head -20 || true
            
        else
            echo -e "${RED}[ERROR] Failed to merge coverage data${NC}"
        fi
        
        # Clean up raw profile files to save space
        echo -e "${YELLOW}[CLEANUP] Removing raw profile files to save space${NC}"
        rm -f "$ARTIFACTS_PATH"/*.profraw
    else
        echo -e "${YELLOW}[WARNING] No coverage data files found${NC}"
    fi
fi

# Auto-generate coverage report using coverage-enabled binary
echo
echo -e "${YELLOW}[AUTO-COVERAGE] Generating automatic coverage report...${NC}"

# Create reports directory
REPORTS_DIR="reports"
mkdir -p "$REPORTS_DIR"

# Generate timestamp for report files
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
REPORT_PREFIX="alfha_${TIMESTAMP}"

# Check if coverage binary exists
COVERAGE_BINARY="$BUILD_DIR/alfha_standalone_cov"
if [[ ! -f "$COVERAGE_BINARY" ]]; then
    echo -e "${YELLOW}[INFO] Coverage binary not found, building it...${NC}"
    ./build.sh
fi

if [[ -f "$COVERAGE_BINARY" ]]; then
    echo -e "${BLUE}[AUTO-COVERAGE] Using coverage binary: $COVERAGE_BINARY${NC}"
    
    # Set up coverage environment for auto-run
    AUTO_COVERAGE_DIR="$REPORTS_DIR/auto_coverage_${TIMESTAMP}"
    mkdir -p "$AUTO_COVERAGE_DIR"
    
    export LLVM_PROFILE_FILE="$AUTO_COVERAGE_DIR/alfha_auto_%p.profraw"
    
    # Run quick coverage collection (30 seconds)
    echo -e "${BLUE}[AUTO-COVERAGE] Running 30-second coverage collection...${NC}"
    QUICK_CMD="$COVERAGE_BINARY $AUTO_COVERAGE_DIR"
    QUICK_CMD="$QUICK_CMD -max_total_time=30"
    QUICK_CMD="$QUICK_CMD -print_final_stats=0"
    
    # Add dictionary if available
    if [[ -f "$DICT_FILE" ]]; then
        QUICK_CMD="$QUICK_CMD -dict=$DICT_FILE"
    fi
    
    echo -e "${BLUE}[AUTO-COVERAGE] Command: $QUICK_CMD${NC}"
    echo -e "${BLUE}[AUTO-COVERAGE] Profile pattern: $LLVM_PROFILE_FILE${NC}"
    
    timeout 60s $QUICK_CMD >/dev/null 2>&1 || {
        echo -e "${YELLOW}[AUTO-COVERAGE] Coverage fuzzer exited with status $?${NC}"
    }
    
    # Process the coverage data
    PROFRAW_COUNT=$(find "$AUTO_COVERAGE_DIR" -name "*.profraw" 2>/dev/null | wc -l)
    if [[ $PROFRAW_COUNT -gt 0 ]]; then
        echo -e "${BLUE}[AUTO-COVERAGE] Processing $PROFRAW_COUNT profile files...${NC}"
        
        # Merge profile data
        AUTO_COVERAGE_DATA="$AUTO_COVERAGE_DIR/merged.profdata"
        if llvm-profdata-14 merge -sparse "$AUTO_COVERAGE_DIR"/*.profraw -o "$AUTO_COVERAGE_DATA" 2>/dev/null; then
            
            # Generate reports in main reports directory
            AUTO_REPORT_TXT="$REPORTS_DIR/coverage_${REPORT_PREFIX}.txt"
            AUTO_REPORT_HTML_DIR="$REPORTS_DIR/html_${REPORT_PREFIX}"
            AUTO_SUMMARY="$REPORTS_DIR/summary_${REPORT_PREFIX}.txt"
            
            # Generate text report
            if llvm-cov-14 report "$COVERAGE_BINARY" -instr-profile="$AUTO_COVERAGE_DATA" ../../target > "$AUTO_REPORT_TXT" 2>/dev/null; then
                echo -e "${GREEN}[AUTO-COVERAGE] Text report: $AUTO_REPORT_TXT${NC}"
            fi
            
            # Generate HTML report
            if llvm-cov-14 show "$COVERAGE_BINARY" -instr-profile="$AUTO_COVERAGE_DATA" -format=html -output-dir="$AUTO_REPORT_HTML_DIR" ../../target 2>/dev/null; then
                echo -e "${GREEN}[AUTO-COVERAGE] HTML report: $AUTO_REPORT_HTML_DIR/index.html${NC}"
            fi
            
            # Generate summary report
            cat > "$AUTO_SUMMARY" << EOF
=== ALFHA Fuzzer Coverage Report ===
Date: $(date)
Fuzzer: alfha_standalone
Main Run Duration: ${ACTUAL_DURATION}s
Coverage Collection Duration: 30s
Crashes: $CRASHES
Timeouts: $HANGS
Total Inputs: $TOTAL_INPUTS

Coverage Reports:
- Text Report: $AUTO_REPORT_TXT
- HTML Report: $AUTO_REPORT_HTML_DIR/index.html
- Summary: $AUTO_SUMMARY

Coverage Summary:
EOF
            
            # Add coverage summary to summary file
            if [[ -f "$AUTO_REPORT_TXT" ]]; then
                echo "" >> "$AUTO_SUMMARY"
                grep "TOTAL\|Filename" "$AUTO_REPORT_TXT" | head -10 >> "$AUTO_SUMMARY" 2>/dev/null || echo "Coverage data available in text report" >> "$AUTO_SUMMARY"
            fi
            
            echo -e "${GREEN}[AUTO-COVERAGE] Summary report: $AUTO_SUMMARY${NC}"
            
            # Show quick coverage summary
            if [[ -f "$AUTO_REPORT_TXT" ]]; then
                COVERAGE_PCT=$(grep "TOTAL" "$AUTO_REPORT_TXT" | awk '{print $4}' 2>/dev/null || echo "N/A")
                echo -e "${GREEN}[AUTO-COVERAGE] Total Coverage: $COVERAGE_PCT${NC}"
            fi
        else
            echo -e "${YELLOW}[AUTO-COVERAGE] Failed to merge profile data${NC}"
        fi
        
        # Clean up temporary files
        rm -f "$AUTO_COVERAGE_DIR"/*.profraw
    else
        echo -e "${YELLOW}[AUTO-COVERAGE] No profile data generated${NC}"
    fi
else
    echo -e "${YELLOW}[AUTO-COVERAGE] Coverage binary not available, skipping auto-coverage${NC}"
fi

# Final status
echo
echo -e "${GREEN}[REPORTS] Generated reports available in:${NC}"
echo -e "  Artifacts: $ARTIFACTS_PATH"
echo -e "  Coverage Reports: $REPORTS_DIR"
echo -e "  Latest Coverage: $REPORTS_DIR/coverage_${REPORT_PREFIX}.txt"
echo -e "  Latest HTML: $REPORTS_DIR/html_${REPORT_PREFIX}/index.html"
echo -e "  Summary: $REPORTS_DIR/summary_${REPORT_PREFIX}.txt"

if [[ "$RESULT" == "SUCCESS" ]]; then
    echo -e "${GREEN}[STATUS] Fuzzing completed successfully${NC}"
    exit 0
elif [[ "$RESULT" == "TIMEOUT" ]]; then
    echo -e "${YELLOW}[STATUS] Fuzzing completed (reached time limit)${NC}"
    exit 0
else
    echo -e "${RED}[STATUS] Fuzzing failed${NC}"
    exit 1
fi
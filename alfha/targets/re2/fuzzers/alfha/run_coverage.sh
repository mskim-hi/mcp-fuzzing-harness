#!/bin/bash

# RE2 Coverage Analysis Script
# Runs all coverage-instrumented harnesses and generates reports

set -e

# Configuration
COV_BUILD_DIR="./build_coverage"
CORPUS_DIR="./corpus"
REPORTS_DIR="./reports"
RUNTIME_SECONDS=30  # Runtime per harness

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}================================${NC}"
echo -e "${BLUE}RE2 Coverage Analysis${NC}"
echo -e "${BLUE}================================${NC}"

# Check if coverage binaries exist
if [ ! -d "$COV_BUILD_DIR" ]; then
    echo -e "${RED}Coverage build directory not found: $COV_BUILD_DIR${NC}"
    echo -e "Please run: ./build_coverage.sh first"
    exit 1
fi

# Get coverage binaries
coverage_binaries=($(find "$COV_BUILD_DIR" -name "*_cov" -executable 2>/dev/null))
if [ ${#coverage_binaries[@]} -eq 0 ]; then
    echo -e "${RED}No coverage binaries found in $COV_BUILD_DIR${NC}"
    echo -e "Please run: ./build_coverage.sh first"
    exit 1
fi

echo -e "${GREEN}Found ${#coverage_binaries[@]} coverage binaries${NC}"

# Create reports directory
timestamp=$(date +"%Y%m%d_%H%M%S")
report_dir="$REPORTS_DIR/coverage_$timestamp"
mkdir -p "$report_dir"

# Set up coverage data collection
export LLVM_PROFILE_FILE="$report_dir/coverage_%p_%m.profraw"

echo -e "${BLUE}Running coverage collection...${NC}"
echo -e "Runtime per harness: ${RUNTIME_SECONDS} seconds"
echo -e "Report directory: $report_dir"

# Run each coverage binary
run_count=0
for binary in "${coverage_binaries[@]}"; do
    harness_name=$(basename "$binary" _cov)
    ((run_count++))
    
    echo -e "\n${YELLOW}[$run_count/${#coverage_binaries[@]}] Running: $harness_name${NC}"
    
    # Run with corpus files
    if [ -d "$CORPUS_DIR" ]; then
        for corpus_file in "$CORPUS_DIR"/*; do
            if [ -f "$corpus_file" ]; then
                echo -e "  Testing with corpus: $(basename $corpus_file)"
                timeout 5s "$binary" "$corpus_file" 2>/dev/null || true
            fi
        done
    fi
    
    # Run with fuzzing for specified time
    echo -e "  Fuzzing for ${RUNTIME_SECONDS}s..."
    timeout "${RUNTIME_SECONDS}s" "$binary" -max_total_time="$RUNTIME_SECONDS" 2>/dev/null || true
    
    # Run simple tests
    echo "test" | timeout 2s "$binary" 2>/dev/null || true
    echo "" | timeout 2s "$binary" 2>/dev/null || true
    
    echo -e "  ${GREEN}✓ Completed: $harness_name${NC}"
done

echo -e "\n${BLUE}Processing coverage data...${NC}"

# Find all profraw files
profraw_files=$(find "$report_dir" -name "*.profraw" 2>/dev/null)
profraw_count=$(echo "$profraw_files" | wc -l)

if [ -z "$profraw_files" ] || [ "$profraw_count" -eq 0 ]; then
    echo -e "${RED}No coverage data files found!${NC}"
    echo -e "This might indicate:"
    echo -e "  - Harnesses crashed immediately"
    echo -e "  - Coverage instrumentation failed"
    echo -e "  - LLVM_PROFILE_FILE environment variable issue"
    exit 1
fi

echo -e "${GREEN}Found $profraw_count coverage data files${NC}"

# Merge coverage data
merged_profdata="$report_dir/merged.profdata"
echo -e "Merging coverage data..."

if llvm-profdata merge -sparse $profraw_files -o "$merged_profdata"; then
    echo -e "${GREEN}✓ Coverage data merged successfully${NC}"
    
    # Generate coverage reports
    echo -e "${BLUE}Generating coverage reports...${NC}"
    
    # Create object args for llvm-cov
    object_args=""
    for binary in "${coverage_binaries[@]}"; do
        object_args="$object_args -object $binary"
    done
    
    # Generate HTML report
    echo -e "Generating HTML report..."
    html_dir="$report_dir/html"
    if llvm-cov show $object_args \
        -instr-profile="$merged_profdata" \
        -format=html \
        -output-dir="$html_dir" \
        -show-line-counts \
        -show-regions \
        -show-instantiations; then
        echo -e "${GREEN}✓ HTML report: $html_dir/index.html${NC}"
    else
        echo -e "${RED}✗ HTML report generation failed${NC}"
    fi
    
    # Generate text summary
    echo -e "Generating text summary..."
    if llvm-cov report $object_args \
        -instr-profile="$merged_profdata" \
        -show-functions > "$report_dir/coverage_summary.txt"; then
        echo -e "${GREEN}✓ Text summary: $report_dir/coverage_summary.txt${NC}"
    else
        echo -e "${RED}✗ Text summary generation failed${NC}"
    fi
    
    # Generate function-level coverage
    echo -e "Generating function coverage..."
    if llvm-cov report $object_args \
        -instr-profile="$merged_profdata" \
        -show-functions \
        -show-instantiation-summary > "$report_dir/function_coverage.txt"; then
        echo -e "${GREEN}✓ Function coverage: $report_dir/function_coverage.txt${NC}"
    else
        echo -e "${RED}✗ Function coverage generation failed${NC}"
    fi
    
    # Show coverage summary
    if [ -f "$report_dir/coverage_summary.txt" ]; then
        echo -e "\n${BLUE}Coverage Summary:${NC}"
        head -15 "$report_dir/coverage_summary.txt"
        
        # Extract overall statistics
        echo -e "\n${BLUE}Overall Statistics:${NC}"
        grep -E "(TOTAL|Totals)" "$report_dir/coverage_summary.txt" | head -3 || true
    fi
    
else
    echo -e "${RED}✗ Failed to merge coverage data${NC}"
    exit 1
fi

# Clean up profraw files to save space
echo -e "\n${BLUE}Cleaning up...${NC}"
rm -f $profraw_files
echo -e "${GREEN}✓ Cleaned up raw coverage files${NC}"

echo -e "\n${BLUE}================================${NC}"
echo -e "${BLUE}Coverage Analysis Complete!${NC}"
echo -e "${BLUE}================================${NC}"
echo -e "${GREEN}Report location: $report_dir${NC}"
echo -e "\n${YELLOW}View results:${NC}"
echo -e "  HTML report:    file://$PWD/$html_dir/index.html"
echo -e "  Text summary:   cat $report_dir/coverage_summary.txt"
echo -e "  Function level: cat $report_dir/function_coverage.txt"

echo -e "\n${YELLOW}Analysis details:${NC}"
echo -e "  Harnesses tested: ${#coverage_binaries[@]}"
echo -e "  Runtime per harness: ${RUNTIME_SECONDS}s"
echo -e "  Total runtime: $((${#coverage_binaries[@]} * RUNTIME_SECONDS))s"
echo -e "  Coverage files processed: $profraw_count"
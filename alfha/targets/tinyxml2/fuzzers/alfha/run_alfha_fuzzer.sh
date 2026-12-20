#!/bin/bash

set -e

# Colors for output
GREEN="\\033[0;32m"
BLUE="\\033[0;34m"
RED="\\033[0;31m"
YELLOW="\\033[1;33m"
NC="\\033[0m" # No Color

echo -e "${BLUE}==========================================${NC}"
echo -e "${BLUE}TinyXML2 ALFHA Standalone Fuzzer Runner${NC}"
echo -e "${BLUE}==========================================${NC}"

# Configuration
DURATION=${1:-600}  # Default 10 minutes, can be overridden by first argument
CORES=$(nproc)
MAX_LEN=8192

echo "Target: TinyXML2 XML Parser Library (Unified Harnesses)"
echo "Duration: $DURATION seconds ($(($DURATION / 60)) minutes)"
echo "Cores: $CORES"
echo "Max input length: $MAX_LEN bytes"
echo ""

# Get paths
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FUZZER_DIR="$SCRIPT_DIR"
OUTPUT_DIR="$FUZZER_DIR/out_standalone"
BINARY_PATH="$OUTPUT_DIR/alfha_standalone"
CORPUS_DIR="$FUZZER_DIR/corpus_standalone"
ARTIFACTS_DIR="$FUZZER_DIR/artifacts_standalone"

# Create directories
mkdir -p "$CORPUS_DIR"
mkdir -p "$ARTIFACTS_DIR"

echo -e "${YELLOW}Setting up standalone fuzzer...${NC}"

# Check if binary exists, build if needed
if [ ! -f "$BINARY_PATH" ]; then
    echo -e "${YELLOW}Standalone binary not found. Building...${NC}"
    bash "$FUZZER_DIR/build_alfha_fuzzer.sh"
fi

# Verify binary exists after build
if [ ! -f "$BINARY_PATH" ]; then
    echo -e "${RED}Error: Failed to build standalone binary${NC}"
    exit 1
fi

# Create initial corpus if it doesn't exist
if [ ! -d "$CORPUS_DIR" ] || [ -z "$(ls -A "$CORPUS_DIR" 2>/dev/null)" ]; then
    echo -e "${YELLOW}Creating initial corpus for standalone fuzzer...${NC}"
    mkdir -p "$CORPUS_DIR"
    
    # Create diverse initial corpus with harness selector bytes
    for harness_id in {0..12}; do
        # Basic XML with harness selector
        printf "\\x$(printf "%02x" $harness_id)<root>test</root>" > "$CORPUS_DIR/basic_$harness_id.xml"
        
        # Malformed XML
        printf "\\x$(printf "%02x" $harness_id)<root><unclosed>" > "$CORPUS_DIR/malformed_$harness_id.xml"
        
        # Empty input
        printf "\\x$(printf "%02x" $harness_id)" > "$CORPUS_DIR/empty_$harness_id.xml"
        
        # Special characters
        printf "\\x$(printf "%02x" $harness_id)<root>&amp;&lt;&gt;</root>" > "$CORPUS_DIR/entities_$harness_id.xml"
        
        # Large attribute values
        printf "\\x$(printf "%02x" $harness_id)<root attr=\\"$(python3 -c "print('A' * 1000)")\\" />" > "$CORPUS_DIR/large_attr_$harness_id.xml"
    done
    
    # Add some generic XML samples
    echo '<root><child attr="value">text</child></root>' > "$CORPUS_DIR/generic.xml"
    echo '<?xml version="1.0"?><root/>' > "$CORPUS_DIR/declaration.xml"
    echo '<root><!-- comment --><![CDATA[cdata]]></root>' > "$CORPUS_DIR/complex.xml"
    
    echo "Created $(ls "$CORPUS_DIR" | wc -l) initial corpus files"
fi

# Check if binary exists
if [ ! -f "$BINARY_PATH" ]; then
    echo -e "${YELLOW}Standalone binary not found. Building...${NC}"
    bash "$FUZZER_DIR/build_alfha_fuzzer.sh"
fi

# Verify binary exists after build
if [ ! -f "$BINARY_PATH" ]; then
    echo -e "${RED}Error: Failed to build standalone binary${NC}"
    exit 1
fi

echo -e "${GREEN}Starting ALFHA standalone fuzzer...${NC}"
echo ""
echo -e "${GREEN}Fuzzing Configuration:${NC}"
echo "  Binary: $BINARY_PATH"
echo "  Corpus: $CORPUS_DIR"
echo "  Artifacts: $ARTIFACTS_DIR"
echo "  Duration: $DURATION seconds"
echo "  Jobs/Workers: $CORES"
echo "  Max Length: $MAX_LEN bytes"
echo ""

echo -e "${YELLOW}========== Running ALFHA Standalone Fuzzer ($DURATION seconds) ==========${NC}"

# Set environment variable for coverage profiling - create timestamped reports directory
TIMESTAMP=$(date +"%y%m%d_%H%M")
REPORTS_BASE_DIR="$FUZZER_DIR/reports"
REPORTS_DIR="$REPORTS_BASE_DIR/alfha_coverage_$TIMESTAMP"
mkdir -p "$REPORTS_DIR"

# Set up profile collection (following baseline approach)
PROFILE_FILE="$REPORTS_DIR/coverage.profraw"
export LLVM_PROFILE_FILE="$PROFILE_FILE"

echo -e "${BLUE}💡 Coverage profiling enabled: $LLVM_PROFILE_FILE${NC}"

# Create logs directory for fuzzing output
LOGS_DIR="$FUZZER_DIR/logs"
mkdir -p "$LOGS_DIR"

# Change to logs directory to capture libFuzzer worker logs
cd "$LOGS_DIR"

# Run the standalone fuzzer with comprehensive options
LLVM_PROFILE_FILE="$PROFILE_FILE" "$BINARY_PATH" \
    "$CORPUS_DIR" \
    -artifact_prefix="$ARTIFACTS_DIR/" \
    -max_total_time=$DURATION \
    -jobs=$CORES \
    -workers=$CORES \
    -max_len=$MAX_LEN \
    -print_final_stats=1 \
    -print_corpus_stats=1 \
    -print_coverage=1 \
    -use_value_profile=1 \
    -shrink=1 \
    -reduce_inputs=1 \
    -reload=300 \
    -report_slow_units=10 \
    -timeout=60 \
    > "fuzzer_output.log" 2>&1

# Return to original directory
cd "$FUZZER_DIR"

FUZZER_EXIT_CODE=$?

echo ""
echo -e "${GREEN}========== Fuzzing Session Completed ==========${NC}"

# Check results
if [ $FUZZER_EXIT_CODE -eq 0 ]; then
    echo -e "${GREEN}✅ Fuzzing completed successfully!${NC}"
else
    echo -e "${YELLOW}⚠️  Fuzzing ended with exit code: $FUZZER_EXIT_CODE${NC}"
fi

echo ""
echo -e "${BLUE}Results Summary:${NC}"

# Count corpus files
CORPUS_COUNT=$(find "$CORPUS_DIR" -type f | wc -l)
echo "  📁 Corpus files: $CORPUS_COUNT"

# Check for crashes and artifacts
CRASHES=$(find "$ARTIFACTS_DIR" -name "crash-*" 2>/dev/null | wc -l)
LEAKS=$(find "$ARTIFACTS_DIR" -name "leak-*" 2>/dev/null | wc -l)
TIMEOUTS=$(find "$ARTIFACTS_DIR" -name "timeout-*" 2>/dev/null | wc -l)

if [ $CRASHES -gt 0 ]; then
    echo -e "  🚨 ${RED}Crashes found: $CRASHES${NC}"
    echo "     $(find "$ARTIFACTS_DIR" -name "crash-*" 2>/dev/null | head -5)"
    if [ $CRASHES -gt 5 ]; then
        echo "     ... and $((CRASHES - 5)) more"
    fi
fi

if [ $LEAKS -gt 0 ]; then
    echo -e "  💧 ${YELLOW}Memory leaks: $LEAKS${NC}"
fi

if [ $TIMEOUTS -gt 0 ]; then
    echo -e "  ⏱️  ${YELLOW}Timeouts: $TIMEOUTS${NC}"
fi

if [ $CRASHES -eq 0 ] && [ $LEAKS -eq 0 ] && [ $TIMEOUTS -eq 0 ]; then
    echo -e "  ✅ ${GREEN}No crashes, leaks, or timeouts found${NC}"
fi

echo ""
echo -e "${BLUE}Directories:${NC}"
echo "  📂 Corpus: $CORPUS_DIR"
echo "  📂 Artifacts: $ARTIFACTS_DIR"
echo "  📂 Binary: $BINARY_PATH"

# Generate coverage report automatically
echo ""
echo -e "${YELLOW}========== Generating Coverage Report ==========${NC}"

# Generate coverage reports (baseline style)
if [ -f "$PROFILE_FILE" ] && [ -s "$PROFILE_FILE" ]; then
    profile_size=$(stat -f%z "$PROFILE_FILE" 2>/dev/null || stat -c%s "$PROFILE_FILE" 2>/dev/null || echo "0")
    echo ""
    echo -e "${GREEN}Coverage profile generated: ${profile_size} bytes${NC}"
    echo -e "${BLUE}📊 Processing coverage data...${NC}"
    
    # Convert profraw to profdata (using same version as baseline)
    PROFDATA_FILE="$REPORTS_DIR/coverage.profdata"
    if llvm-profdata-14 merge -sparse "$PROFILE_FILE" -o "$PROFDATA_FILE" 2>/dev/null; then
        echo -e "${GREEN}✅ Coverage data processed${NC}"
        
        # Generate summary report (baseline style)
        echo -e "${BLUE}📋 Generating summary report...${NC}"
        if llvm-cov-14 report "$OUTPUT_DIR/alfha_standalone" \
            -instr-profile="$PROFDATA_FILE" \
            -ignore-filename-regex=".*/(out|corpus|artifacts|build)/.*" \
            > "$REPORTS_DIR/coverage_summary.txt" 2>/dev/null; then
            echo -e "${GREEN}✅ Summary report: coverage_summary.txt${NC}"
        else
            echo -e "${YELLOW}⚠️  Could not generate summary report${NC}"
        fi
        
        # Generate detailed text report (baseline style)
        echo -e "${BLUE}📋 Generating detailed text report...${NC}"
        if llvm-cov-14 show "$OUTPUT_DIR/alfha_standalone" \
            -instr-profile="$PROFDATA_FILE" \
            -ignore-filename-regex=".*/(out|corpus|artifacts|build)/.*" \
            > "$REPORTS_DIR/coverage_detailed.txt" 2>/dev/null; then
            echo -e "${GREEN}✅ Detailed report: coverage_detailed.txt${NC}"
        else
            echo -e "${YELLOW}⚠️  Could not generate detailed report${NC}"
        fi
        
        # Generate HTML coverage report
        echo -e "${BLUE}🌐 Generating HTML coverage report...${NC}"
        if llvm-cov-14 show "$OUTPUT_DIR/alfha_standalone" \
            -instr-profile="$PROFDATA_FILE" \
            -ignore-filename-regex=".*/(out|corpus|artifacts|build)/.*" \
            -format=html \
            -output-dir="$REPORTS_DIR/html" 2>/dev/null; then
            echo -e "${GREEN}✅ HTML report: html/index.html${NC}"
        else
            echo -e "${YELLOW}⚠️  Could not generate HTML report${NC}"
        fi
        
        # Show coverage summary
        echo ""
        echo -e "${GREEN}Coverage Summary:${NC}"
        if [ -f "$REPORTS_DIR/coverage_summary.txt" ]; then
            echo "=========================================="
            head -20 "$REPORTS_DIR/coverage_summary.txt"
            echo "=========================================="
        fi
        
        # Clean up profraw file after processing to keep reports directory clean
        rm -f "$PROFILE_FILE" 2>/dev/null || true
        echo ""
        echo -e "${BLUE}🧹 Raw coverage data cleaned up${NC}"
        
    else
        echo -e "${RED}❌ Failed to process coverage data${NC}"
        rm -f "$PROFILE_FILE" 2>/dev/null || true
    fi
else
    echo -e "${YELLOW}⚠️  No coverage data found${NC}"
fi

echo ""
echo -e "${GREEN}To analyze results:${NC}"
echo "  🔍 View artifacts: ls -la $ARTIFACTS_DIR/"
echo "  📄 View fuzzing logs: cat $LOGS_DIR/fuzzer_output.log"
echo "  🔄 Continue fuzzing: $0 [duration_in_seconds]"
echo ""
echo -e "${GREEN}Coverage Reports (alfha_coverage_$TIMESTAMP):${NC}"
echo "  📊 HTML report: $REPORTS_DIR/html/index.html"
echo "  📋 Summary: $REPORTS_DIR/coverage_summary.txt"
echo "  📄 Detailed: $REPORTS_DIR/coverage_detailed.txt"
echo "  📂 All reports: $REPORTS_BASE_DIR/"

echo ""
echo -e "${GREEN}ALFHA Standalone Fuzzing Session Complete! 🎯${NC}"
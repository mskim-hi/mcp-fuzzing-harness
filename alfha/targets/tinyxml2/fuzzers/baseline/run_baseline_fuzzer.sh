#!/bin/bash
set -e

# Baseline TinyXML2 Fuzzer Run Script
# Executes xmltest and xmltest2 fuzzers and generates coverage reports

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="$ROOT/out"
CORPUS_DIR="$ROOT/corpus"
ARTIFACTS_DIR="$ROOT/artifacts"
PROFILES_DIR="$ROOT/profiles"
REPORTS_DIR="$ROOT/reports"

# Default values
DURATION=600
FUZZER="xmltest"  # Default fuzzer

usage() {
    echo "=� Baseline TinyXML2 Fuzzer (OSS-Fuzz xmltest/xmltest2)"
    echo "===================================================="
    echo ""
    echo "Usage: $0 [FUZZER] [DURATION_SECONDS]"
    echo ""
    echo "Arguments:"
    echo "  FUZZER             Fuzzer to run: xmltest or xmltest2 (default: xmltest)"
    echo "  DURATION_SECONDS   Fuzzing duration in seconds (default: 300)"
    echo ""
    echo "Examples:"
    echo "  $0                     # Run xmltest for 5 minutes (300s)"
    echo "  $0 xmltest2            # Run xmltest2 for 5 minutes"
    echo "  $0 xmltest 600         # Run xmltest for 10 minutes"
    echo "  $0 xmltest2 1800       # Run xmltest2 for 30 minutes"
    echo ""
    echo "Features:"
    echo "  • OSS-Fuzz xmltest (Parse-based fuzzer, baseline comparison)"
    echo "  • OSS-Fuzz xmltest2 (LoadFile-based fuzzer, baseline comparison)"
    echo "  • Automatic coverage profile generation"
    echo "  • HTML and text coverage reports"
    echo "  • Crash artifact collection"
    echo ""
}

# Parse command line arguments
if [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
    usage
    exit 0
fi

if [ $# -gt 0 ]; then
    if [[ "$1" =~ ^[0-9]+$ ]]; then
        # First argument is duration
        DURATION="$1"
    elif [ "$1" = "xmltest" ] || [ "$1" = "xmltest2" ]; then
        # First argument is fuzzer name
        FUZZER="$1"
        if [ $# -gt 1 ]; then
            if ! [[ "$2" =~ ^[0-9]+$ ]]; then
                echo "L Invalid duration: $2"
                echo "   Duration must be a positive integer (seconds)"
                exit 1
            fi
            DURATION="$2"
        fi
    else
        echo "L Invalid fuzzer: $1"
        echo "   Fuzzer must be 'xmltest' or 'xmltest2'"
        exit 1
    fi
fi

echo "=
 Baseline TinyXML2 Fuzzer"
echo "==========================="
echo "<� Fuzzer: $FUZZER"
echo "�  Duration: ${DURATION}s ($(($DURATION/60)) minutes)"
echo "=� Root: $ROOT"
echo ""

# Check if binary exists
if [ ! -f "$BIN_DIR/$FUZZER" ]; then
    echo "L $FUZZER binary not found"
    echo "   Run ./build_baseline_fuzzer.sh first to build the fuzzer"
    exit 1
fi

# Create directories
mkdir -p "$CORPUS_DIR" "$ARTIFACTS_DIR" "$PROFILES_DIR" "$REPORTS_DIR"

# Create seed corpus if it doesn't exist
FUZZER_CORPUS="$CORPUS_DIR/$FUZZER"
if [ ! -d "$FUZZER_CORPUS" ] || [ ! "$(ls -A "$FUZZER_CORPUS" 2>/dev/null)" ]; then
    echo "=� Creating seed corpus for $FUZZER..."
    mkdir -p "$FUZZER_CORPUS"
    
    # Basic XML seeds
    echo '<?xml version="1.0"?><root></root>' > "$FUZZER_CORPUS/seed1.xml"
    echo '<test>hello</test>' > "$FUZZER_CORPUS/seed2.xml"
    echo '<?xml version="1.0" encoding="UTF-8"?><doc><item>text</item></doc>' > "$FUZZER_CORPUS/seed3.xml"
    
    # XML with attributes
    echo '<root attr="value"><child id="1">content</child></root>' > "$FUZZER_CORPUS/attributes.xml"
    
    # XML with CDATA
    echo '<root><![CDATA[<content>]]></root>' > "$FUZZER_CORPUS/cdata.xml"
    
    # XML with comments
    echo '<!-- comment --><root><!-- inner --><test/></root>' > "$FUZZER_CORPUS/comments.xml"
    
    # XML with entities
    echo '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY test "value">]><root>&test;</root>' > "$FUZZER_CORPUS/entities.xml"
    
    # Malformed XML samples
    echo '<unclosed>' > "$FUZZER_CORPUS/malformed1.xml"
    echo '<root><unclosed></root>' > "$FUZZER_CORPUS/malformed2.xml"
    echo '<<invalid>>' > "$FUZZER_CORPUS/malformed3.xml"
    
    # Copy existing XML files from target if available
    if [ -d "$ROOT/../../target/resources" ]; then
        find "$ROOT/../../target/resources" -name "*.xml" -exec cp {} "$FUZZER_CORPUS/" \; 2>/dev/null || true
    fi
    
    echo " Created $(ls "$FUZZER_CORPUS" | wc -l) seed files"
fi

echo "=� Setup:"
echo "  =� Corpus: $FUZZER_CORPUS ($(ls "$FUZZER_CORPUS" | wc -l) files)"
echo "  =� Artifacts: $ARTIFACTS_DIR"
echo "  =� Profiles: $PROFILES_DIR"
echo "  =� Reports: $REPORTS_DIR"
echo ""

# Set up profile collection
PROFILE_FILE="$PROFILES_DIR/${FUZZER}.profraw"
export LLVM_PROFILE_FILE="$PROFILE_FILE"

# Run the fuzzer
echo "=� Starting $FUZZER..."
echo "   Binary: $BIN_DIR/$FUZZER"
echo "   Duration: ${DURATION}s"
echo ""

# Prepare fuzzer arguments
FUZZER_ARGS=()
FUZZER_ARGS+=("$FUZZER_CORPUS")
FUZZER_ARGS+=("-max_total_time=$DURATION")
FUZZER_ARGS+=("-artifact_prefix=$ARTIFACTS_DIR/")
FUZZER_ARGS+=("-rss_limit_mb=2048")
FUZZER_ARGS+=("-print_final_stats=1")

# Add options file if available (this will handle dictionary and other options)
if [ -f "$BIN_DIR/${FUZZER}.options" ]; then
    while IFS= read -r line; do
        # Skip comments and empty lines
        [[ $line =~ ^[[:space:]]*# ]] && continue
        [[ -z "$line" ]] && continue
        # Skip section headers like [libfuzzer]
        [[ $line =~ ^\[.*\]$ ]] && continue
        # Handle key = value format (convert to -key=value)
        if [[ $line =~ ^[[:space:]]*([^=]+)[[:space:]]*=[[:space:]]*(.*)$ ]]; then
            key="${BASH_REMATCH[1]// /}"  # Remove spaces from key
            value="${BASH_REMATCH[2]}"    # Keep value as-is
            
            # Special handling for dict - make it absolute path
            if [ "$key" = "dict" ]; then
                if [[ ! "$value" =~ ^/ ]]; then
                    value="$BIN_DIR/$value"
                fi
            fi
            
            FUZZER_ARGS+=("-${key}=${value}")
        else
            # Handle plain options (assume they start with -)
            if [[ $line =~ ^[[:space:]]*- ]]; then
                FUZZER_ARGS+=("$line")
            fi
        fi
    done < "$BIN_DIR/${FUZZER}.options"
fi

timeout $((DURATION + 10)) \
    "$BIN_DIR/$FUZZER" "${FUZZER_ARGS[@]}" \
    || {
        exit_code=$?
        if [ $exit_code -eq 124 ]; then
            echo "� Fuzzer completed (timeout)"
        else
            echo "�  Fuzzer exited with code: $exit_code"
        fi
    }

echo ""
echo "=� Fuzzing completed!"

# Check for artifacts
crash_count=$(find "$ARTIFACTS_DIR" -name "crash-*" 2>/dev/null | wc -l)
timeout_count=$(find "$ARTIFACTS_DIR" -name "timeout-*" 2>/dev/null | wc -l)
oom_count=$(find "$ARTIFACTS_DIR" -name "oom-*" 2>/dev/null | wc -l)

echo "=
 Artifacts found:"
echo "   Crashes: $crash_count"
echo "   Timeouts: $timeout_count"
echo "   OOMs: $oom_count"

if [ $crash_count -gt 0 ]; then
    echo "=� Crash artifacts available in: $ARTIFACTS_DIR"
fi

# Generate coverage reports
if [ -f "$PROFILE_FILE" ] && [ -s "$PROFILE_FILE" ]; then
    profile_size=$(stat -f%z "$PROFILE_FILE" 2>/dev/null || stat -c%s "$PROFILE_FILE" 2>/dev/null || echo "0")
    echo ""
    echo "=� Coverage profile generated: ${profile_size} bytes"
    echo "= Generating coverage reports..."
    
    # Convert to profdata format
    PROFDATA_FILE="$PROFILES_DIR/${FUZZER}.profdata"
    if llvm-profdata-14 merge -sparse "$PROFILE_FILE" -o "$PROFDATA_FILE" 2>/dev/null; then
        echo "    Profile indexed"
        
        # Generate text summary
        SUMMARY_FILE="$REPORTS_DIR/${FUZZER}_coverage_summary.txt"
        if llvm-cov-14 report "$BIN_DIR/$FUZZER" \
                -instr-profile="$PROFDATA_FILE" \
                -ignore-filename-regex=".*/(out|corpus|artifacts)/.*" \
                > "$SUMMARY_FILE" 2>/dev/null; then
            echo "    Summary report: $SUMMARY_FILE"
        fi
        
        # Generate detailed text report
        DETAILED_FILE="$REPORTS_DIR/${FUZZER}_coverage_detailed.txt"
        if llvm-cov-14 show "$BIN_DIR/$FUZZER" \
                -instr-profile="$PROFDATA_FILE" \
                -ignore-filename-regex=".*/(out|corpus|artifacts)/.*" \
                > "$DETAILED_FILE" 2>/dev/null; then
            echo "    Detailed report: $DETAILED_FILE"
        fi
        
        # Generate HTML report
        HTML_DIR="$REPORTS_DIR/${FUZZER}_html"
        mkdir -p "$HTML_DIR"
        if llvm-cov-14 show "$BIN_DIR/$FUZZER" \
                -instr-profile="$PROFDATA_FILE" \
                -ignore-filename-regex=".*/(out|corpus|artifacts)/.*" \
                -format=html \
                -output-dir="$HTML_DIR" 2>/dev/null; then
            echo "    HTML report: $HTML_DIR/index.html"
        fi
        
        # Show coverage summary
        echo ""
        echo "=� Coverage Summary:"
        if [ -f "$SUMMARY_FILE" ]; then
            tail -1 "$SUMMARY_FILE" | grep "TOTAL" || echo "   (Summary not available)"
        fi
        
    else
        echo "   L Failed to process coverage profile"
    fi
else
    echo ""
    echo "L No coverage profile generated"
fi

echo ""
echo "( Baseline fuzzing session completed!"
echo ""
echo "=� Output files:"
echo "   =� Coverage reports: $REPORTS_DIR/"
echo "   = Crash artifacts: $ARTIFACTS_DIR/"
echo "   =� Profile data: $PROFILES_DIR/"
echo ""
if [ -f "$HTML_DIR/index.html" ]; then
    echo "< View HTML report: file://$HTML_DIR/index.html"
fi
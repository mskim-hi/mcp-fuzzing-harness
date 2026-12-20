#!/bin/bash
set -e

# Baseline zlib Fuzzer Run Script
# Executes compress_fuzzer and generates coverage reports

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="$ROOT/out"
CORPUS_DIR="$ROOT/corpus"
ARTIFACTS_DIR="$ROOT/artifacts"
PROFILES_DIR="$ROOT/profiles"
REPORTS_DIR="$ROOT/reports"

# Default values
DURATION=300

usage() {
    echo "🚀 Baseline zlib Fuzzer (OSS-Fuzz compress_fuzzer)"
    echo "=================================================="
    echo ""
    echo "Usage: $0 [DURATION_SECONDS]"
    echo ""
    echo "Arguments:"
    echo "  DURATION_SECONDS       Fuzzing duration in seconds (default: 300)"
    echo ""
    echo "Examples:"
    echo "  $0                     # Run for 5 minutes (300s)"
    echo "  $0 600                 # Run for 10 minutes"
    echo "  $0 1800                # Run for 30 minutes"
    echo ""
    echo "Features:"
    echo "  • OSS-Fuzz compress_fuzzer (baseline comparison)"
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
    if ! [[ "$1" =~ ^[0-9]+$ ]]; then
        echo "❌ Invalid duration: $1"
        echo "   Duration must be a positive integer (seconds)"
        exit 1
    fi
    DURATION="$1"
fi

echo "🔍 Baseline zlib Fuzzer"
echo "======================="
echo "⏱️  Duration: ${DURATION}s ($(($DURATION/60)) minutes)"
echo "📁 Root: $ROOT"
echo ""

# Check if binary exists
if [ ! -f "$BIN_DIR/compress_fuzzer" ]; then
    echo "❌ compress_fuzzer binary not found"
    echo "   Run ./build.sh first to build the fuzzer"
    exit 1
fi

# Create directories
mkdir -p "$CORPUS_DIR" "$ARTIFACTS_DIR" "$PROFILES_DIR" "$REPORTS_DIR"

# Create seed corpus if it doesn't exist
FUZZER_CORPUS="$CORPUS_DIR/compress_fuzzer"
if [ ! -d "$FUZZER_CORPUS" ] || [ ! "$(ls -A "$FUZZER_CORPUS" 2>/dev/null)" ]; then
    echo "📦 Creating seed corpus..."
    mkdir -p "$FUZZER_CORPUS"
    
    # Basic seeds
    echo "test" > "$FUZZER_CORPUS/seed1"
    echo -e "\x00\x01\x02\x03" > "$FUZZER_CORPUS/seed2"
    printf '\x78\x9c\x63\x00\x00\x00\x01\x00\x01' > "$FUZZER_CORPUS/seed3"
    
    # Text samples
    echo "Hello World!" > "$FUZZER_CORPUS/text1"
    echo "The quick brown fox jumps over the lazy dog" > "$FUZZER_CORPUS/text2"
    
    # Repetitive data
    for i in {1..100}; do echo -n "A"; done > "$FUZZER_CORPUS/repetitive"
    
    # Binary data
    for i in {0..255}; do printf "\\x$(printf '%02x' $i)"; done > "$FUZZER_CORPUS/binary"
    
    echo "✅ Created $(ls "$FUZZER_CORPUS" | wc -l) seed files"
fi

echo "📊 Setup:"
echo "  📁 Corpus: $FUZZER_CORPUS ($(ls "$FUZZER_CORPUS" | wc -l) files)"
echo "  📁 Artifacts: $ARTIFACTS_DIR"
echo "  📁 Profiles: $PROFILES_DIR"
echo "  📁 Reports: $REPORTS_DIR"
echo ""

# Set up profile collection
PROFILE_FILE="$PROFILES_DIR/compress_fuzzer.profraw"
export LLVM_PROFILE_FILE="$PROFILE_FILE"

# Run the fuzzer
echo "🚀 Starting compress_fuzzer..."
echo "   Binary: $BIN_DIR/compress_fuzzer"
echo "   Duration: ${DURATION}s"
echo ""

timeout $((DURATION + 10)) \
    "$BIN_DIR/compress_fuzzer" "$FUZZER_CORPUS" \
    -max_total_time="$DURATION" \
    -artifact_prefix="$ARTIFACTS_DIR/" \
    -rss_limit_mb=2048 \
    -print_final_stats=1 \
    || {
        exit_code=$?
        if [ $exit_code -eq 124 ]; then
            echo "⏰ Fuzzer completed (timeout)"
        else
            echo "⚠️  Fuzzer exited with code: $exit_code"
        fi
    }

echo ""
echo "📊 Fuzzing completed!"

# Check for artifacts
crash_count=$(find "$ARTIFACTS_DIR" -name "crash-*" 2>/dev/null | wc -l)
timeout_count=$(find "$ARTIFACTS_DIR" -name "timeout-*" 2>/dev/null | wc -l)
oom_count=$(find "$ARTIFACTS_DIR" -name "oom-*" 2>/dev/null | wc -l)

echo "🔍 Artifacts found:"
echo "   Crashes: $crash_count"
echo "   Timeouts: $timeout_count"
echo "   OOMs: $oom_count"

if [ $crash_count -gt 0 ]; then
    echo "💥 Crash artifacts available in: $ARTIFACTS_DIR"
fi

# Generate coverage reports
if [ -f "$PROFILE_FILE" ] && [ -s "$PROFILE_FILE" ]; then
    profile_size=$(stat -f%z "$PROFILE_FILE" 2>/dev/null || stat -c%s "$PROFILE_FILE" 2>/dev/null || echo "0")
    echo ""
    echo "📈 Coverage profile generated: ${profile_size} bytes"
    echo "🔄 Generating coverage reports..."
    
    # Convert to profdata format
    PROFDATA_FILE="$PROFILES_DIR/compress_fuzzer.profdata"
    if llvm-profdata-14 merge -sparse "$PROFILE_FILE" -o "$PROFDATA_FILE" 2>/dev/null; then
        echo "   ✅ Profile indexed"
        
        # Generate text summary
        SUMMARY_FILE="$REPORTS_DIR/coverage_summary.txt"
        if llvm-cov-14 report "$BIN_DIR/compress_fuzzer" \
                -instr-profile="$PROFDATA_FILE" \
                -ignore-filename-regex=".*/(out|corpus|artifacts)/.*" \
                > "$SUMMARY_FILE" 2>/dev/null; then
            echo "   ✅ Summary report: $SUMMARY_FILE"
        fi
        
        # Generate detailed text report
        DETAILED_FILE="$REPORTS_DIR/coverage_detailed.txt"
        if llvm-cov-14 show "$BIN_DIR/compress_fuzzer" \
                -instr-profile="$PROFDATA_FILE" \
                -ignore-filename-regex=".*/(out|corpus|artifacts)/.*" \
                > "$DETAILED_FILE" 2>/dev/null; then
            echo "   ✅ Detailed report: $DETAILED_FILE"
        fi
        
        # Generate HTML report
        HTML_DIR="$REPORTS_DIR/html"
        mkdir -p "$HTML_DIR"
        if llvm-cov-14 show "$BIN_DIR/compress_fuzzer" \
                -instr-profile="$PROFDATA_FILE" \
                -ignore-filename-regex=".*/(out|corpus|artifacts)/.*" \
                -format=html \
                -output-dir="$HTML_DIR" 2>/dev/null; then
            echo "   ✅ HTML report: $HTML_DIR/index.html"
        fi
        
        # Show coverage summary
        echo ""
        echo "📊 Coverage Summary:"
        if [ -f "$SUMMARY_FILE" ]; then
            tail -1 "$SUMMARY_FILE" | grep "TOTAL" || echo "   (Summary not available)"
        fi
        
    else
        echo "   ❌ Failed to process coverage profile"
    fi
else
    echo ""
    echo "❌ No coverage profile generated"
fi

echo ""
echo "✨ Baseline fuzzing session completed!"
echo ""
echo "📁 Output files:"
echo "   📊 Coverage reports: $REPORTS_DIR/"
echo "   🐛 Crash artifacts: $ARTIFACTS_DIR/"
echo "   📈 Profile data: $PROFILES_DIR/"
echo ""
if [ -f "$HTML_DIR/index.html" ]; then
    echo "🌐 View HTML report: file://$HTML_DIR/index.html"
fi
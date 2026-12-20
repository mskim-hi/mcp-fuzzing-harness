#!/bin/bash
set -e

# ALFHA zlib Standalone Fuzzer Run Script
# Executes the unified alfha_standalone fuzzer and generates coverage reports

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="$ROOT/out"
CORPUS_DIR="$ROOT/corpus"
ARTIFACTS_DIR="$ROOT/artifacts"
PROFILES_DIR="$ROOT/profiles"
REPORTS_DIR="$ROOT/reports"

# Default values
DURATION=300

usage() {
    echo "🚀 ALFHA zlib Standalone Fuzzer"
    echo "==============================="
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
    echo "  • Unified fuzzer with 11 integrated harnesses"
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

echo "🔍 ALFHA zlib Standalone Fuzzer"
echo "==============================="
echo "⏱️  Duration: ${DURATION}s ($(($DURATION/60)) minutes)"
echo "📁 Root: $ROOT"
echo ""

# Check if binary exists
if [ ! -f "$BIN_DIR/alfha_standalone" ]; then
    echo "❌ alfha_standalone binary not found"
    echo "   Run ./build.sh first to build the fuzzer"
    exit 1
fi

# Create directories
mkdir -p "$CORPUS_DIR" "$ARTIFACTS_DIR" "$PROFILES_DIR" "$REPORTS_DIR"

# Create seed corpus if it doesn't exist
STANDALONE_CORPUS="$CORPUS_DIR/alfha_standalone"
if [ ! -d "$STANDALONE_CORPUS" ] || [ ! "$(ls -A "$STANDALONE_CORPUS" 2>/dev/null)" ]; then
    echo "📦 Creating seed corpus..."
    mkdir -p "$STANDALONE_CORPUS"
    
    # Basic seeds
    echo "test" > "$STANDALONE_CORPUS/seed1"
    echo -e "\x00\x01\x02\x03" > "$STANDALONE_CORPUS/seed2"
    printf '\x78\x9c\x63\x00\x00\x00\x01\x00\x01' > "$STANDALONE_CORPUS/seed3"
    
    # Harness-specific seeds (first byte selects harness 0-10)
    for i in {0..10}; do
        printf "\\x$(printf '%02x' $i)" > "$STANDALONE_CORPUS/harness_${i}_base"
        printf "\\x$(printf '%02x' $i)Hello World!" > "$STANDALONE_CORPUS/harness_${i}_text"
        printf "\\x$(printf '%02x' $i)" > "$STANDALONE_CORPUS/harness_${i}_bin"
        for j in {1..50}; do
            printf "\\x$(printf '%02x' $((j % 256)))" >> "$STANDALONE_CORPUS/harness_${i}_bin"
        done
    done
    
    # Compression-specific seeds
    echo -e "\x00\x78\x9c\x01\x05\x00\xfa\xff\x48\x65\x6c\x6c\x6f\x00\x85\x11\x4a" > "$STANDALONE_CORPUS/deflate_sample"
    echo -e "\x01AAAAAAAAAAAAAAAAAAAAAA" > "$STANDALONE_CORPUS/repetitive"
    echo -e "\x02The quick brown fox jumps over the lazy dog" > "$STANDALONE_CORPUS/text_sample"
    printf '\x03' > "$STANDALONE_CORPUS/binary_sample"
    for i in {0..255}; do printf "\\x$(printf '%02x' $i)" >> "$STANDALONE_CORPUS/binary_sample"; done
    
    echo "✅ Created $(ls "$STANDALONE_CORPUS" | wc -l) seed files"
fi

echo "📊 Setup:"
echo "  📁 Corpus: $STANDALONE_CORPUS ($(ls "$STANDALONE_CORPUS" | wc -l) files)"
echo "  📁 Artifacts: $ARTIFACTS_DIR"
echo "  📁 Profiles: $PROFILES_DIR"
echo "  📁 Reports: $REPORTS_DIR"
echo ""

# Set up profile collection
PROFILE_FILE="$PROFILES_DIR/alfha_standalone.profraw"
export LLVM_PROFILE_FILE="$PROFILE_FILE"

# Run the fuzzer
echo "🚀 Starting alfha_standalone fuzzer..."
echo "   Binary: $BIN_DIR/alfha_standalone"
echo "   Duration: ${DURATION}s"
echo ""

timeout $((DURATION + 10)) \
    "$BIN_DIR/alfha_standalone" "$STANDALONE_CORPUS" \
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
    PROFDATA_FILE="$PROFILES_DIR/alfha_standalone.profdata"
    if llvm-profdata-14 merge -sparse "$PROFILE_FILE" -o "$PROFDATA_FILE" 2>/dev/null; then
        echo "   ✅ Profile indexed"
        
        # Generate text summary
        SUMMARY_FILE="$REPORTS_DIR/coverage_summary.txt"
        if llvm-cov-14 report "$BIN_DIR/alfha_standalone" \
                -instr-profile="$PROFDATA_FILE" \
                -ignore-filename-regex=".*/(out|corpus|artifacts)/.*" \
                > "$SUMMARY_FILE" 2>/dev/null; then
            echo "   ✅ Summary report: $SUMMARY_FILE"
        fi
        
        # Generate detailed text report
        DETAILED_FILE="$REPORTS_DIR/coverage_detailed.txt"
        if llvm-cov-14 show "$BIN_DIR/alfha_standalone" \
                -instr-profile="$PROFDATA_FILE" \
                -ignore-filename-regex=".*/(out|corpus|artifacts)/.*" \
                > "$DETAILED_FILE" 2>/dev/null; then
            echo "   ✅ Detailed report: $DETAILED_FILE"
        fi
        
        # Generate HTML report
        HTML_DIR="$REPORTS_DIR/html"
        mkdir -p "$HTML_DIR"
        if llvm-cov-14 show "$BIN_DIR/alfha_standalone" \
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
echo "✨ ALFHA fuzzing session completed!"
echo ""
echo "📁 Output files:"
echo "   📊 Coverage reports: $REPORTS_DIR/"
echo "   🐛 Crash artifacts: $ARTIFACTS_DIR/"
echo "   📈 Profile data: $PROFILES_DIR/"
echo ""
if [ -f "$HTML_DIR/index.html" ]; then
    echo "🌐 View HTML report: file://$HTML_DIR/index.html"
fi
#!/bin/bash

# Quick test of coverage functionality
set -e

REPORTS_DIR="./reports"
COV_BUILD_DIR="./build_coverage"

echo "Creating directories..."
mkdir -p "$COV_BUILD_DIR" "$REPORTS_DIR"

echo "Building a few harnesses with coverage..."
CC=/usr/bin/clang-18
COV_FLAGS="-fprofile-instr-generate -fcoverage-mapping -O0 -g"
STANDALONE_FLAGS="-DSTANDALONE_BUILD"

# Build 2-3 harnesses
harnesses=("casefold_harness.c" "standalone_parse_harness.c" "utf8_rune_harness.c")
binaries=()

for harness in "${harnesses[@]}"; do
    harness_name=$(basename "$harness" .c)
    output_binary="$COV_BUILD_DIR/${harness_name}_cov"
    
    echo "Building: $harness_name"
    if $CC $COV_FLAGS $STANDALONE_FLAGS "harnesses/$harness" -o "$output_binary"; then
        echo "✓ Built: $output_binary"
        binaries+=("$output_binary")
    else
        echo "✗ Failed: $harness_name"
    fi
done

echo "Running coverage collection..."
export LLVM_PROFILE_FILE="$COV_BUILD_DIR/coverage_%p_%m.profraw"

# Run each binary
for binary in "${binaries[@]}"; do
    echo "Running: $(basename $binary)"
    # Run with corpus files
    for corpus_file in corpus/*; do
        if [ -f "$corpus_file" ]; then
            timeout 10s "$binary" "$corpus_file" 2>/dev/null || true
        fi
    done
    # Run without input
    timeout 10s "$binary" 2>/dev/null || true
done

echo "Merging coverage data..."
profraw_files=$(find "$COV_BUILD_DIR" -name "*.profraw")
if [ -n "$profraw_files" ]; then
    merged_profdata="$COV_BUILD_DIR/merged.profdata"
    if llvm-profdata merge -sparse $profraw_files -o "$merged_profdata"; then
        echo "✓ Coverage data merged"
        
        echo "Generating HTML report..."
        timestamp=$(date +"%Y%m%d_%H%M%S")
        report_dir="$REPORTS_DIR/coverage_$timestamp"
        mkdir -p "$report_dir"
        
        # Create object args
        object_args=""
        for binary in "${binaries[@]}"; do
            object_args="$object_args -object $binary"
        done
        
        if llvm-cov show $object_args \
            -instr-profile="$merged_profdata" \
            -format=html \
            -output-dir="$report_dir/html" \
            -show-line-counts \
            -show-regions; then
            echo "✓ HTML report generated: $report_dir/html/index.html"
        else
            echo "✗ Failed to generate HTML report"
        fi
        
        # Generate text summary
        if llvm-cov report $object_args \
            -instr-profile="$merged_profdata" \
            -show-functions > "$report_dir/summary.txt"; then
            echo "✓ Text summary generated: $report_dir/summary.txt"
            echo "Coverage Summary:"
            head -10 "$report_dir/summary.txt"
        else
            echo "✗ Failed to generate text summary"
        fi
        
    else
        echo "✗ Failed to merge coverage data"
    fi
else
    echo "✗ No coverage data found"
fi

echo "Coverage test completed!"
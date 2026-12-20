#!/usr/bin/env bash
set -euo pipefail

# Baseline Fuzzer Runner
# Runs baseline fuzzers with coverage collection and generates llvm-cov reports

ROOT="$(cd "$(dirname "$0")" && pwd)"
OUT_COV_DIR="$ROOT/out_cov"
REPORTS_DIR="$ROOT/reports"
JSONCPP_SRC="/home/minseo/alfha/targets/jsoncpp/target"

# Configuration
DEFAULT_DURATION=600
DURATION="${1:-$DEFAULT_DURATION}"
FUZZER_NAME="${2:-}"

echo "[RUN] Baseline Fuzzer Suite"
echo "[INFO] Duration: ${DURATION}s"

# Create reports directory
mkdir -p "$REPORTS_DIR"

# Function to run a single fuzzer
run_fuzzer() {
    local fuzzer_name="$1"
    local fuzzer_path="$OUT_COV_DIR/$fuzzer_name"
    local corpus_dir="$ROOT/corpus_${fuzzer_name}"
    local fuzzer_reports="$REPORTS_DIR/${fuzzer_name}"
    
    if [[ ! -f "$fuzzer_path" ]]; then
        echo "[SKIP] $fuzzer_name not found: $fuzzer_path"
        return 1
    fi
    
    echo ""
    echo "[RUN] Starting $fuzzer_name"
    
    # Create fuzzer-specific directories
    mkdir -p "$corpus_dir" "$fuzzer_reports"
    
    # Create appropriate seed files
    if [[ -z "$(ls -A "$corpus_dir" 2>/dev/null)" ]]; then
        echo "[*] Creating seed files for $fuzzer_name..."
        
        if [[ "$fuzzer_name" == "alfha_fuzzer" ]]; then
            # ALFHA fuzzer uses 1 byte selector + JSON data
            printf '\x00{"test": 123}' > "$corpus_dir/basic.json"
            printf '\x01[1, 2, 3]' > "$corpus_dir/array.json" 
            printf '\x02{"nested": {"key": "value"}}' > "$corpus_dir/nested.json"
            printf '\x03"string value"' > "$corpus_dir/string.json"
            printf '\x04true' > "$corpus_dir/boolean.json"
            printf '\x05null' > "$corpus_dir/null.json"
            printf '\x00{}' > "$corpus_dir/empty_obj.json"
            printf '\x01[]' > "$corpus_dir/empty_arr.json"
        else
            # Baseline fuzzer uses 4 bytes settings + JSON data
            printf '\x00\x00\x00\x00{"test": 123}' > "$corpus_dir/basic.json"
            printf '\x01\x00\x00\x00[1, 2, 3]' > "$corpus_dir/array.json"
            printf '\x02\x00\x00\x00{"nested": {"key": "value"}}' > "$corpus_dir/nested.json"
            printf '\x00\x00\x00\x00"string value"' > "$corpus_dir/string.json"
            printf '\x00\x00\x00\x00true' > "$corpus_dir/boolean.json"
            printf '\x00\x00\x00\x00null' > "$corpus_dir/null.json"
            printf '\x00\x00\x00\x00{}' > "$corpus_dir/empty_obj.json"
            printf '\x00\x00\x00\x00[]' > "$corpus_dir/empty_arr.json"
            printf '\x04\x00\x00\x00{"complex": [{"a": 1}, {"b": 2}]}' > "$corpus_dir/complex.json"
        fi
        
        echo "[*] Created $(find "$corpus_dir" -type f | wc -l) seed files"
    fi
    
    # Set up coverage environment
    export LLVM_PROFILE_FILE="$fuzzer_reports/${fuzzer_name}_%p.profraw"
    
    echo "[*] Running $fuzzer_name for ${DURATION}s..."
    START_TIME=$(date +%s)
    
    # Run fuzzer
    local fuzz_cmd="$fuzzer_path $corpus_dir"
    fuzz_cmd="$fuzz_cmd -max_total_time=$DURATION"
    fuzz_cmd="$fuzz_cmd -print_final_stats=1"
    fuzz_cmd="$fuzz_cmd -artifact_prefix=$fuzzer_reports/"
    
    echo "[EXEC] $fuzz_cmd"
    timeout $((DURATION + 60))s $fuzz_cmd 2>&1 | tee "$fuzzer_reports/fuzzing_log.txt" || {
        exit_code=$?
        if [[ $exit_code -eq 124 ]]; then
            echo "[*] $fuzzer_name completed (timeout)"
        else
            echo "[WARNING] $fuzzer_name exited with code $exit_code"
        fi
    }
    
    END_TIME=$(date +%s)
    ACTUAL_DURATION=$((END_TIME - START_TIME))
    
    echo "[*] $fuzzer_name completed after ${ACTUAL_DURATION}s"
    
    # Generate coverage report
    echo "[*] Generating coverage report for $fuzzer_name..."
    local timestamp=$(date +"%y%m%d_%H%M")
    
    # Merge profile data
    local merged_profile="$fuzzer_reports/merged_${timestamp}.profdata"
    if find "$fuzzer_reports" -name "${fuzzer_name}_*.profraw" -type f | head -20 | \
       xargs llvm-profdata-14 merge -sparse -o "$merged_profile" 2>/dev/null; then
        
        echo "[*] Profile data merged successfully"
        
        # Generate text report
        local report_txt="$fuzzer_reports/coverage_${timestamp}.txt"
        if llvm-cov-14 report "$fuzzer_path" -instr-profile="$merged_profile" \
           "$JSONCPP_SRC" > "$report_txt" 2>/dev/null; then
            echo "[SUCCESS] Text report: $report_txt"
        fi
        
        # Generate HTML report
        local html_dir="$fuzzer_reports/html_${timestamp}"
        if llvm-cov-14 show "$fuzzer_path" -instr-profile="$merged_profile" \
           -format=html -output-dir="$html_dir" \
           "$JSONCPP_SRC" 2>/dev/null; then
            echo "[SUCCESS] HTML report: $html_dir/index.html"
        fi
        
        # Clean up raw profiles
        rm -f "$fuzzer_reports"/${fuzzer_name}_*.profraw
    else
        echo "[WARNING] No profile data found for $fuzzer_name"
        report_txt=""
        html_dir=""
    fi
    
    # Generate summary
    local summary_file="$fuzzer_reports/summary_${timestamp}.txt"
    local crashes=$(find "$fuzzer_reports" -name "crash-*" 2>/dev/null | wc -l)
    local timeouts=$(find "$fuzzer_reports" -name "timeout-*" 2>/dev/null | wc -l)
    local corpus_size=$(find "$corpus_dir" -type f | wc -l)
    
    cat > "$summary_file" << EOF
=== $fuzzer_name Report ===
Date: $(date)
Duration: ${ACTUAL_DURATION}s (requested: ${DURATION}s)
Corpus: $corpus_size files
Crashes: $crashes
Timeouts: $timeouts

Reports:
- Log: $fuzzer_reports/fuzzing_log.txt
- Coverage Text: $report_txt
- Coverage HTML: $html_dir/index.html
- Summary: $summary_file
EOF
    
    # Show coverage summary if available
    if [[ -f "$report_txt" ]]; then
        echo "" >> "$summary_file"
        echo "Coverage Summary:" >> "$summary_file"
        grep "TOTAL" "$report_txt" >> "$summary_file" 2>/dev/null || echo "No coverage data" >> "$summary_file"
    fi
    
    echo "[SUCCESS] $fuzzer_name completed - Summary: $summary_file"
    
    # Return coverage percentage for comparison
    if [[ -f "$report_txt" ]]; then
        grep "TOTAL" "$report_txt" | awk '{print $4}' | sed 's/%//' 2>/dev/null || echo "0"
    else
        echo "0"
    fi
}

# Build fuzzers if needed
if [[ ! -f "$OUT_COV_DIR/baseline_fuzzer" ]] || [[ ! -f "$OUT_COV_DIR/alfha_fuzzer" ]]; then
    echo "[BUILD] Building fuzzers..."
    "$ROOT/build_baseline_fuzzer.sh"
fi

# Run specific fuzzer or all fuzzers
if [[ -n "$FUZZER_NAME" ]]; then
    echo "[INFO] Running specific fuzzer: $FUZZER_NAME"
    coverage=$(run_fuzzer "$FUZZER_NAME")
    echo "[RESULT] $FUZZER_NAME Coverage: ${coverage}%"
else
    echo "[INFO] Running all available fuzzers"
    
    # Find all available fuzzers
    fuzzers=($(find "$OUT_COV_DIR" -maxdepth 1 -type f -executable -name "*fuzzer" | xargs -I {} basename {}))
    
    if [[ ${#fuzzers[@]} -eq 0 ]]; then
        echo "[ERROR] No fuzzers found in $OUT_COV_DIR"
        exit 1
    fi
    
    echo "[INFO] Found ${#fuzzers[@]} fuzzers: ${fuzzers[*]}"
    
    # Run all fuzzers and collect results
    declare -A results
    for fuzzer in "${fuzzers[@]}"; do
        coverage=$(run_fuzzer "$fuzzer")
        results["$fuzzer"]="$coverage"
    done
    
    # Generate comparison report
    comparison_file="$REPORTS_DIR/comparison_$(date +%y%m%d_%H%M).txt"
    
    cat > "$comparison_file" << EOF
=== Baseline Fuzzer Comparison ===
Date: $(date)
Duration: ${DURATION}s per fuzzer

Results:
EOF
    
    echo ""
    echo "[COMPARISON] Fuzzer Performance Summary:"
    for fuzzer in "${fuzzers[@]}"; do
        coverage="${results[$fuzzer]}"
        echo "  $fuzzer: ${coverage}% coverage"
        echo "- $fuzzer: ${coverage}% coverage" >> "$comparison_file"
    done
    
    echo ""
    echo "[SUCCESS] All fuzzers completed"
    echo "[INFO] Comparison report: $comparison_file"
    echo "[INFO] Individual reports available in: $REPORTS_DIR"
fi
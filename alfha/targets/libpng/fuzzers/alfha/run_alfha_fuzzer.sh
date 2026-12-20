#!/bin/bash

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# ASCII Art Banner
echo -e "${BLUE}"
cat << "EOF"
    _    _     _____ _   _    _      
   / \  | |   |  ___| | | |  / \     
  / _ \ | |   | |_  | |_| | / _ \    
 / ___ \| |___|  _| |  _  |/ ___ \   
/_/   \_\_____|_|   |_| |_/_/   \_\  
                                     
LibPNG Vulnerability Fuzzer
EOF
echo -e "${NC}"

echo -e "${CYAN}Advanced LibPNG Fuzzing for Vulnerability Discovery${NC}"
echo -e "${PURPLE}Target: libpng 1.8.0.git | Crash-Tolerant Mode${NC}"
echo

# Configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

FUZZING_DURATION=600  # 10 minutes default
BUILD_REQUIRED=true
CORPUS_REQUIRED=true

# Check system requirements
check_system() {
    echo -e "${YELLOW}🔍 Checking system requirements...${NC}"
    
    # Check for clang
    if ! command -v clang &> /dev/null; then
        echo -e "${RED}❌ Error: clang not found${NC}"
        echo -e "Install with: sudo apt install clang"
        exit 1
    fi
    
    # Check for cmake
    if ! command -v cmake &> /dev/null; then
        echo -e "${RED}❌ Error: cmake not found${NC}"
        echo -e "Install with: sudo apt install cmake"
        exit 1
    fi
    
    # Check for zlib
    if ! ldconfig -p | grep -q libz.so; then
        echo -e "${RED}❌ Error: zlib development libraries not found${NC}"
        echo -e "Install with: sudo apt install zlib1g-dev"
        exit 1
    fi
    
    # Check available memory
    local available_mem=$(free -m | awk 'NR==2{printf "%.0f", $7}')
    if [[ $available_mem -lt 2048 ]]; then
        echo -e "${YELLOW}⚠️  Warning: Low available memory (${available_mem}MB). Fuzzing may be slow.${NC}"
    fi
    
    # Check disk space
    local available_space=$(df . | awk 'NR==2{print $4}')
    if [[ $available_space -lt 1048576 ]]; then  # 1GB in KB
        echo -e "${YELLOW}⚠️  Warning: Low disk space. Consider freeing up space.${NC}"
    fi
    
    echo -e "${GREEN}✅ System requirements met${NC}"
    echo
}

# Check if build is needed
check_build_status() {
    if [[ ! -f "build/fuzzers/alfha_standalone" ]] || [[ ! -x "build/fuzzers/alfha_standalone" ]]; then
        echo -e "${YELLOW}🔧 Standalone fuzzer not built. Building required.${NC}"
        BUILD_REQUIRED=true
    else
        echo -e "${GREEN}✅ Found alfha_standalone fuzzer binary${NC}"
        BUILD_REQUIRED=false
    fi
}

# Check corpus status
check_corpus_status() {
    if [[ ! -d "corpus" ]] || [[ -z "$(find corpus -type f 2>/dev/null)" ]]; then
        echo -e "${YELLOW}📁 Corpus not found. Preparation required.${NC}"
        CORPUS_REQUIRED=true
    else
        local corpus_count=$(find corpus -type f | wc -l)
        echo -e "${GREEN}✅ Found corpus with $corpus_count files${NC}"
        CORPUS_REQUIRED=false
    fi
}

# Execute build process
execute_build() {
    echo -e "${BLUE}🔨 Building LibPNG fuzzers...${NC}"
    echo
    
    if [[ ! -x "./build_fuzzers.sh" ]]; then
        echo -e "${RED}❌ Build script not found or not executable${NC}"
        exit 1
    fi
    
    chmod +x ./build_fuzzers.sh
    ./build_fuzzers.sh
    
    if [[ $? -eq 0 ]]; then
        echo -e "${GREEN}✅ Build completed successfully${NC}"
    else
        echo -e "${RED}❌ Build failed${NC}"
        exit 1
    fi
    echo
}

# Execute corpus preparation
execute_corpus_prep() {
    echo -e "${BLUE}📁 Preparing fuzzing corpus...${NC}"
    echo
    
    if [[ ! -x "./prepare_corpus.sh" ]]; then
        echo -e "${RED}❌ Corpus preparation script not found${NC}"
        exit 1
    fi
    
    chmod +x ./prepare_corpus.sh
    ./prepare_corpus.sh
    
    if [[ $? -eq 0 ]]; then
        echo -e "${GREEN}✅ Corpus preparation completed${NC}"
    else
        echo -e "${RED}❌ Corpus preparation failed${NC}"
        exit 1
    fi
    echo
}

# Execute fuzzing campaign with crash tolerance
execute_fuzzing() {
    echo -e "${BLUE}🚀 Starting crash-tolerant fuzzing campaign...${NC}"
    echo
    
    if [[ ! -x "build/fuzzers/alfha_standalone" ]]; then
        echo -e "${RED}❌ Standalone fuzzer not found${NC}"
        exit 1
    fi
    
    # Create output directory
    mkdir -p fuzzing_output
    
    echo -e "${PURPLE}⏰ Fuzzing duration: $((FUZZING_DURATION/60)) minutes${NC}"
    echo -e "${PURPLE}🎯 Target: LibPNG vulnerability discovery${NC}"
    echo -e "${PURPLE}🛠️  Instrumentation: AddressSanitizer + LibFuzzer${NC}"
    echo -e "${PURPLE}🔧 Binary: alfha_standalone (20 integrated harnesses)${NC}"
    echo -e "${PURPLE}🛡️  Mode: Crash-tolerant continuous fuzzing${NC}"
    echo
    
    # Prepare corpus directory if it exists
    local corpus_args=""
    if [[ -d "corpus" ]]; then
        corpus_args="corpus"
    fi
    
    echo -e "${CYAN}Starting LibFuzzer with crash tolerance...${NC}"
    echo -e "${YELLOW}Output directory: fuzzing_output/${NC}"
    echo -e "${YELLOW}Crashes will be saved but fuzzing will continue...${NC}"
    echo
    
    # Start time tracking
    local start_time=$(date +%s)
    echo -e "${GREEN}🕐 Fuzzing started at $(date)${NC}"
    
    # Run the standalone fuzzer with crash tolerance
    cd build/fuzzers
    
    # Create a robust wrapper script with fork mode and crash recovery
    cat > run_with_crash_recovery.sh << 'EOF'
#!/bin/bash
DURATION=$1
CORPUS=$2
OUTPUT_DIR=$3

END_TIME=$(($(date +%s) + DURATION))
RESTART_COUNT=0
TOTAL_CRASHES=0
TOTAL_RUNS=0

# Signal handler for cleanup
cleanup() {
    echo "[$(date)] Cleaning up fuzzer processes..."
    pkill -f "alfha_standalone" 2>/dev/null || true
    exit 0
}
trap cleanup SIGINT SIGTERM

echo "[$(date)] Starting continuous fuzzing session for ${DURATION}s"
echo "Output directory: $OUTPUT_DIR"
echo "Corpus: $CORPUS"

while [[ $(date +%s) -lt $END_TIME ]]; do
    REMAINING_TIME=$((END_TIME - $(date +%s)))
    if [[ $REMAINING_TIME -le 5 ]]; then
        echo "[$(date)] Less than 5 seconds remaining, stopping"
        break
    fi
    
    echo "[$(date)] Starting fuzzer instance #$RESTART_COUNT (${REMAINING_TIME}s remaining)"
    
    # Try fork mode first for better crash isolation
    FORK_EXIT_CODE=0
    timeout $REMAINING_TIME ./alfha_standalone \
        -fork=1 \
        -ignore_crashes=1 \
        -ignore_timeouts=1 \
        -ignore_ooms=1 \
        -max_total_time=$REMAINING_TIME \
        -print_final_stats=1 \
        -artifact_prefix="$OUTPUT_DIR/crash-" \
        -verbosity=1 \
        $CORPUS $OUTPUT_DIR 2>&1 | tee -a "$OUTPUT_DIR/fuzzer.log" || FORK_EXIT_CODE=$?
    
    # If fork mode failed, fall back to regular mode with process restart
    if [[ $FORK_EXIT_CODE -ne 0 ]] && [[ $(date +%s) -lt $((END_TIME - 10)) ]]; then
        echo "[$(date)] Fork mode failed (exit $FORK_EXIT_CODE), trying regular mode"
        
        REGULAR_EXIT_CODE=0
        timeout 30 ./alfha_standalone \
            -max_total_time=25 \
            -print_final_stats=1 \
            -artifact_prefix="$OUTPUT_DIR/crash-" \
            -verbosity=1 \
            $CORPUS $OUTPUT_DIR 2>&1 | tee -a "$OUTPUT_DIR/fuzzer.log" || REGULAR_EXIT_CODE=$?
        
        if [[ $REGULAR_EXIT_CODE -ne 0 ]]; then
            echo "[$(date)] Regular mode also failed (exit $REGULAR_EXIT_CODE), likely crash detected"
            TOTAL_CRASHES=$((TOTAL_CRASHES + 1))
        fi
    fi
    
    RESTART_COUNT=$((RESTART_COUNT + 1))
    TOTAL_RUNS=$((TOTAL_RUNS + 1))
    
    # Brief pause to prevent tight restart loops
    sleep 2
    
    # Progress report every 10 restarts
    if [[ $((RESTART_COUNT % 10)) -eq 0 ]]; then
        ELAPSED=$(($(date +%s) - (END_TIME - DURATION)))
        echo "[$(date)] Progress: ${RESTART_COUNT} restarts, ${TOTAL_CRASHES} crashes detected, ${ELAPSED}s elapsed"
        
        # Count actual crash files
        CRASH_FILES=$(find "$OUTPUT_DIR" -name "crash-*" -type f 2>/dev/null | wc -l)
        echo "  Crash files found: $CRASH_FILES"
    fi
done

echo "[$(date)] Fuzzing session completed"
echo "  Total restarts: $RESTART_COUNT"
echo "  Detected crashes: $TOTAL_CRASHES" 
echo "  Session duration: ${DURATION}s"

# Final crash file count
FINAL_CRASHES=$(find "$OUTPUT_DIR" -name "crash-*" -type f 2>/dev/null | wc -l)
echo "  Final crash files: $FINAL_CRASHES"
EOF
    
    chmod +x run_with_crash_recovery.sh
    ./run_with_crash_recovery.sh $FUZZING_DURATION "../../$corpus_args" "../../fuzzing_output"
    
    cd ../..
    
    local end_time=$(date +%s)
    local elapsed=$((end_time - start_time))
    echo
    echo -e "${GREEN}🏁 Fuzzing completed at $(date)${NC}"
    echo -e "${CYAN}Total runtime: $((elapsed/60)) minutes and $((elapsed%60)) seconds${NC}"
}

# Display final summary
display_summary() {
    echo
    echo -e "${BLUE}📊 ALFHA LibPNG Fuzzing Summary${NC}"
    echo -e "${BLUE}================================${NC}"
    
    if [[ -d "fuzzing_output" ]]; then
        local total_crashes=$(find fuzzing_output -name "crash-*" -type f 2>/dev/null | wc -l || echo "0")
        local total_hangs=$(find fuzzing_output -name "timeout-*" -type f 2>/dev/null | wc -l || echo "0")
        local total_fuzzers="1 (20 integrated harnesses)"
        
        # Check log for restart count
        local restart_count="0"
        if [[ -f "fuzzing_output/fuzzer.log" ]]; then
            restart_count=$(grep -c "Starting/Restarting fuzzer" fuzzing_output/fuzzer.log 2>/dev/null || echo "0")
        fi
        
        echo -e "${CYAN}Results:${NC}"
        echo -e "  🔍 Fuzzers executed: $total_fuzzers"
        echo -e "  💥 Crashes found: ${RED}$total_crashes${NC}"
        echo -e "  🐌 Hangs/Timeouts found: ${YELLOW}$total_hangs${NC}"
        echo -e "  🔄 Fuzzer restarts: ${CYAN}$restart_count${NC}"
        echo -e "  ⏱️  Duration: $((FUZZING_DURATION/60)) minutes"
        echo
        
        if [[ $total_crashes -gt 0 ]]; then
            echo -e "${RED}🚨 POTENTIAL VULNERABILITIES DETECTED!${NC}"
            echo -e "  Check fuzzing_output/crash-* for crash files"
            echo
            
            # Show some crash details
            echo -e "${YELLOW}Recent crash files:${NC}"
            find fuzzing_output -name "crash-*" -type f -printf "  %f (%s bytes)\n" | head -5
            if [[ $total_crashes -gt 5 ]]; then
                echo -e "  ... and $((total_crashes - 5)) more"
            fi
            echo
        fi
        
        echo -e "${GREEN}✅ Fuzzing campaign completed successfully${NC}"
        echo -e "📁 Full results available in: ${YELLOW}./fuzzing_output/${NC}"
        echo -e "📋 Fuzzer log available in: ${YELLOW}./fuzzing_output/fuzzer.log${NC}"
    else
        echo -e "${RED}❌ No fuzzing output found${NC}"
    fi
    
    echo
}

# Cleanup function
cleanup() {
    echo -e "\n${YELLOW}🛑 Interrupted. Cleaning up...${NC}"
    
    # Kill any running fuzzers
    pkill -f "alfha_standalone" || true
    pkill -f "run_with_restarts.sh" || true
    
    echo -e "${GREEN}✅ Cleanup completed${NC}"
    exit 1
}

# Set up signal handlers
trap cleanup SIGINT SIGTERM

# Help function
show_help() {
    echo -e "${BLUE}ALFHA LibPNG Fuzzer${NC}"
    echo
    echo -e "${YELLOW}Usage:${NC}"
    echo -e "  $0 [options]"
    echo
    echo -e "${YELLOW}Options:${NC}"
    echo -e "  -h, --help     Show this help message"
    echo -e "  -d, --duration MINUTES  Set fuzzing duration (default: 10)"
    echo -e "  --rebuild      Force rebuild even if fuzzers exist"
    echo -e "  --no-corpus    Skip corpus preparation"
    echo
    echo -e "${YELLOW}Examples:${NC}"
    echo -e "  $0                    # Run with defaults (10 minutes)"
    echo -e "  $0 -d 30             # Run for 30 minutes"
    echo -e "  $0 --rebuild         # Force rebuild and run"
    echo
    echo -e "${CYAN}Features:${NC}"
    echo -e "  • Crash-tolerant: Continues fuzzing after crashes"
    echo -e "  • Integrated harnesses: 20 libpng functions in one binary"
    echo -e "  • Automatic restarts: Fuzzer restarts on fatal errors"
    echo -e "  • Comprehensive logging: All activity logged"
    echo
}

# Parse command line arguments
parse_args() {
    while [[ $# -gt 0 ]]; do
        case $1 in
            -h|--help)
                show_help
                exit 0
                ;;
            -d|--duration)
                FUZZING_DURATION=$((${2} * 60))
                shift 2
                ;;
            --rebuild)
                BUILD_REQUIRED=true
                shift
                ;;
            --no-corpus)
                CORPUS_REQUIRED=false
                shift
                ;;
            *)
                echo -e "${RED}Unknown option: $1${NC}"
                show_help
                exit 1
                ;;
        esac
    done
}

# Main execution flow
main() {
    echo -e "${YELLOW}🎯 Initializing ALFHA LibPNG Fuzzer...${NC}"
    echo
    
    # System checks
    check_system
    
    # Status checks
    check_build_status
    check_corpus_status
    
    echo
    
    # Execute required preparations
    if [[ "$BUILD_REQUIRED" == "true" ]]; then
        execute_build
    fi
    
    if [[ "$CORPUS_REQUIRED" == "true" ]]; then
        execute_corpus_prep
    fi
    
    # Start fuzzing
    execute_fuzzing
    
    # Show summary
    display_summary
}

# Script entry point
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    parse_args "$@"
    main
fi
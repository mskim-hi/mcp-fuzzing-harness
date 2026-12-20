#!/bin/bash

# RE2 Coverage Wrapper Script
# Complete workflow for coverage analysis

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

show_help() {
    echo "RE2 Coverage Analysis Wrapper"
    echo ""
    echo "This script provides a complete workflow for RE2 coverage analysis."
    echo ""
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Options:"
    echo "  --build-only         Only build coverage binaries"
    echo "  --run-only          Only run coverage (requires existing binaries)"
    echo "  --quick             Quick analysis (10s per harness)"
    echo "  --full              Full analysis (30s per harness) [default]"
    echo "  --extended          Extended analysis (60s per harness)"
    echo "  --list              List previous coverage reports"
    echo "  --analyze [DIR]     Analyze specific coverage report"
    echo "  -h, --help          Show this help"
    echo ""
    echo "Examples:"
    echo "  $0                  # Full coverage workflow"
    echo "  $0 --quick          # Quick coverage analysis"
    echo "  $0 --build-only     # Only build binaries"
    echo "  $0 --analyze        # Analyze latest report"
}

run_build_only() {
    echo -e "${BLUE}Building coverage binaries only...${NC}"
    ./build_coverage.sh
    echo -e "${GREEN}Coverage binaries built successfully!${NC}"
    echo -e "\nNext steps:"
    echo -e "  Run coverage: ./run_coverage.sh"
    echo -e "  Or use: $0 --run-only"
}

run_coverage_only() {
    echo -e "${BLUE}Running coverage analysis only...${NC}"
    if [ ! -d "./build_coverage" ] || [ -z "$(find ./build_coverage -name '*_cov' -executable 2>/dev/null)" ]; then
        echo -e "${RED}Coverage binaries not found!${NC}"
        echo -e "Please run: $0 --build-only first"
        exit 1
    fi
    
    ./run_coverage.sh
    
    # Show quick analysis
    ./analyze_coverage.sh -s
}

run_full_workflow() {
    local runtime_mode="$1"
    
    echo -e "${BLUE}======================================${NC}"
    echo -e "${BLUE}RE2 Complete Coverage Analysis${NC}"
    echo -e "${BLUE}======================================${NC}"
    
    # Step 1: Build coverage binaries
    echo -e "\n${YELLOW}Step 1: Building coverage binaries...${NC}"
    ./build_coverage.sh
    
    # Step 2: Set runtime based on mode
    case "$runtime_mode" in
        "quick")
            echo -e "\n${YELLOW}Step 2: Running quick coverage analysis (10s per harness)...${NC}"
            sed -i 's/RUNTIME_SECONDS=.*/RUNTIME_SECONDS=10/' ./run_coverage.sh
            ;;
        "extended")
            echo -e "\n${YELLOW}Step 2: Running extended coverage analysis (60s per harness)...${NC}"
            sed -i 's/RUNTIME_SECONDS=.*/RUNTIME_SECONDS=60/' ./run_coverage.sh
            ;;
        *)
            echo -e "\n${YELLOW}Step 2: Running full coverage analysis (30s per harness)...${NC}"
            sed -i 's/RUNTIME_SECONDS=.*/RUNTIME_SECONDS=30/' ./run_coverage.sh
            ;;
    esac
    
    # Run coverage
    ./run_coverage.sh
    
    # Step 3: Analyze results
    echo -e "\n${YELLOW}Step 3: Analyzing results...${NC}"
    sleep 1
    ./analyze_coverage.sh -s
    
    echo -e "\n${BLUE}======================================${NC}"
    echo -e "${BLUE}Coverage Analysis Complete!${NC}"
    echo -e "${BLUE}======================================${NC}"
    
    # Show available commands
    echo -e "\n${GREEN}Available analysis commands:${NC}"
    echo -e "  ./analyze_coverage.sh -l         # List all reports"
    echo -e "  ./analyze_coverage.sh -f         # Function coverage"
    echo -e "  ./analyze_coverage.sh -u         # Uncovered areas"
    echo -e "  ./analyze_coverage.sh -t 10      # Top 10 files"
    
    # Show latest report location
    latest_report=$(find ./reports -name "coverage_*" -type d | sort -r | head -1)
    if [ -n "$latest_report" ]; then
        echo -e "\n${YELLOW}Latest report:${NC}"
        echo -e "  HTML: file://$PWD/$latest_report/html/index.html"
        echo -e "  Text: cat $latest_report/coverage_summary.txt"
    fi
}

# Check dependencies
check_dependencies() {
    local missing_deps=()
    
    # Check for required tools
    if ! command -v clang-18 &> /dev/null; then
        missing_deps+=("clang-18")
    fi
    
    if ! command -v llvm-profdata &> /dev/null; then
        missing_deps+=("llvm-profdata")
    fi
    
    if ! command -v llvm-cov &> /dev/null; then
        missing_deps+=("llvm-cov")
    fi
    
    if [ ${#missing_deps[@]} -ne 0 ]; then
        echo -e "${RED}Missing dependencies:${NC}"
        for dep in "${missing_deps[@]}"; do
            echo -e "  - $dep"
        done
        echo -e "\nInstall with:"
        echo -e "  sudo apt install clang-18 llvm-18"
        exit 1
    fi
}

# Make scripts executable
chmod +x ./build_coverage.sh ./run_coverage.sh ./analyze_coverage.sh 2>/dev/null || true

# Check dependencies first
check_dependencies

# Parse command line arguments
case "${1:-}" in
    --build-only)
        run_build_only
        ;;
    --run-only)
        run_coverage_only
        ;;
    --quick)
        run_full_workflow "quick"
        ;;
    --full)
        run_full_workflow "full"
        ;;
    --extended)
        run_full_workflow "extended"
        ;;
    --list)
        ./analyze_coverage.sh -l
        ;;
    --analyze)
        ./analyze_coverage.sh -s "$2"
        ;;
    -h|--help)
        show_help
        ;;
    "")
        # Default: full workflow
        run_full_workflow "full"
        ;;
    *)
        echo -e "${RED}Unknown option: $1${NC}"
        show_help
        exit 1
        ;;
esac
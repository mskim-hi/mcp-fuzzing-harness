#!/bin/bash

# RE2 Coverage Analysis Utility
# Analyzes coverage reports and provides detailed insights

set -e

# Configuration
REPORTS_DIR="./reports"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

show_help() {
    echo "RE2 Coverage Analysis Utility"
    echo ""
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Options:"
    echo "  -l, --list           List available coverage reports"
    echo "  -s, --summary [DIR]  Show summary of specific or latest report"
    echo "  -c, --compare DIR1 DIR2  Compare two coverage reports"
    echo "  -f, --functions [DIR]    Show function coverage details"
    echo "  -u, --uncovered [DIR]    Show uncovered lines/functions"
    echo "  -t, --top [N] [DIR]      Show top N covered files (default: 10)"
    echo "  -h, --help          Show this help"
    echo ""
    echo "Examples:"
    echo "  $0 -l                    # List all reports"
    echo "  $0 -s                    # Show latest report summary"
    echo "  $0 -f reports/coverage_20240101_120000  # Function coverage for specific report"
    echo "  $0 -u                    # Show uncovered areas in latest report"
    echo "  $0 -t 5                  # Show top 5 covered files"
}

list_reports() {
    echo -e "${BLUE}Available Coverage Reports:${NC}"
    echo ""
    if [ ! -d "$REPORTS_DIR" ]; then
        echo -e "${YELLOW}No reports directory found${NC}"
        return
    fi
    
    reports=($(find "$REPORTS_DIR" -name "coverage_*" -type d | sort -r))
    if [ ${#reports[@]} -eq 0 ]; then
        echo -e "${YELLOW}No coverage reports found${NC}"
        return
    fi
    
    for i in "${!reports[@]}"; do
        report_dir="${reports[i]}"
        report_name=$(basename "$report_dir")
        timestamp=$(echo "$report_name" | sed 's/coverage_//')
        formatted_time=$(echo "$timestamp" | sed 's/_/ /' | sed 's/\(.*\) \(.*\)/\1 \2/')
        
        # Check if report has HTML
        if [ -f "$report_dir/html/index.html" ]; then
            html_status="${GREEN}✓ HTML${NC}"
        else
            html_status="${RED}✗ HTML${NC}"
        fi
        
        # Check if report has summary
        if [ -f "$report_dir/coverage_summary.txt" ]; then
            summary_status="${GREEN}✓ Summary${NC}"
        else
            summary_status="${RED}✗ Summary${NC}"
        fi
        
        # Get coverage percentage if available
        coverage_pct=""
        if [ -f "$report_dir/coverage_summary.txt" ]; then
            coverage_pct=$(grep -E "TOTAL.*%" "$report_dir/coverage_summary.txt" | awk '{print $NF}' | head -1)
            if [ -n "$coverage_pct" ]; then
                coverage_pct=" (${YELLOW}$coverage_pct${NC})"
            fi
        fi
        
        echo -e "  $((i+1)). ${BLUE}$report_name${NC}$coverage_pct"
        echo -e "     Time: $formatted_time"
        echo -e "     Status: $html_status $summary_status"
        echo ""
    done
}

get_latest_report() {
    latest=$(find "$REPORTS_DIR" -name "coverage_*" -type d | sort -r | head -1)
    echo "$latest"
}

show_summary() {
    local report_dir="$1"
    
    if [ -z "$report_dir" ]; then
        report_dir=$(get_latest_report)
        if [ -z "$report_dir" ]; then
            echo -e "${RED}No coverage reports found${NC}"
            return 1
        fi
        echo -e "${BLUE}Using latest report: $(basename $report_dir)${NC}"
    fi
    
    if [ ! -d "$report_dir" ]; then
        echo -e "${RED}Report directory not found: $report_dir${NC}"
        return 1
    fi
    
    echo -e "\n${BLUE}Coverage Summary Report${NC}"
    echo -e "Report: $(basename $report_dir)"
    echo ""
    
    if [ -f "$report_dir/coverage_summary.txt" ]; then
        echo -e "${YELLOW}Overall Coverage:${NC}"
        head -20 "$report_dir/coverage_summary.txt"
        
        echo -e "\n${YELLOW}Total Statistics:${NC}"
        grep -E "(TOTAL|Totals)" "$report_dir/coverage_summary.txt" | head -5
        
    else
        echo -e "${RED}Summary file not found${NC}"
    fi
    
    if [ -f "$report_dir/html/index.html" ]; then
        echo -e "\n${GREEN}HTML Report Available:${NC}"
        echo -e "file://$PWD/$report_dir/html/index.html"
    fi
}

show_functions() {
    local report_dir="$1"
    
    if [ -z "$report_dir" ]; then
        report_dir=$(get_latest_report)
        if [ -z "$report_dir" ]; then
            echo -e "${RED}No coverage reports found${NC}"
            return 1
        fi
    fi
    
    if [ ! -f "$report_dir/function_coverage.txt" ]; then
        echo -e "${RED}Function coverage file not found in $report_dir${NC}"
        return 1
    fi
    
    echo -e "${BLUE}Function Coverage Analysis${NC}"
    echo -e "Report: $(basename $report_dir)"
    echo ""
    
    echo -e "${YELLOW}Top 20 Functions by Coverage:${NC}"
    grep -v "^-" "$report_dir/function_coverage.txt" | grep -v "^Filename" | sort -k4 -nr | head -20
    
    echo -e "\n${YELLOW}Functions with 0% Coverage:${NC}"
    grep "0.00%" "$report_dir/function_coverage.txt" | head -10
    
    echo -e "\n${YELLOW}Coverage Statistics:${NC}"
    total_functions=$(grep -v "^-" "$report_dir/function_coverage.txt" | grep -v "^Filename" | wc -l)
    covered_functions=$(grep -v "0.00%" "$report_dir/function_coverage.txt" | grep -v "^-" | grep -v "^Filename" | wc -l)
    zero_coverage=$(grep "0.00%" "$report_dir/function_coverage.txt" | wc -l)
    
    echo -e "Total Functions: $total_functions"
    echo -e "Covered Functions: $covered_functions"
    echo -e "Zero Coverage Functions: $zero_coverage"
    echo -e "Coverage Ratio: $(echo "scale=2; $covered_functions * 100 / $total_functions" | bc)%"
}

show_uncovered() {
    local report_dir="$1"
    
    if [ -z "$report_dir" ]; then
        report_dir=$(get_latest_report)
        if [ -z "$report_dir" ]; then
            echo -e "${RED}No coverage reports found${NC}"
            return 1
        fi
    fi
    
    echo -e "${BLUE}Uncovered Code Analysis${NC}"
    echo -e "Report: $(basename $report_dir)"
    echo ""
    
    if [ -f "$report_dir/function_coverage.txt" ]; then
        echo -e "${YELLOW}Functions with No Coverage:${NC}"
        grep "0.00%" "$report_dir/function_coverage.txt" | head -15
        
        echo -e "\n${YELLOW}Low Coverage Functions (<10%):${NC}"
        awk '$4 ~ /^[0-9]\./ && $4+0 < 10 && $4+0 > 0 {print}' "$report_dir/function_coverage.txt" | head -10
    fi
    
    if [ -f "$report_dir/coverage_summary.txt" ]; then
        echo -e "\n${YELLOW}Files with Low Coverage:${NC}"
        awk '$5 ~ /^[0-9]/ && $5+0 < 20 && $5+0 > 0 {print $1, $5}' "$report_dir/coverage_summary.txt" | head -10
    fi
}

show_top_files() {
    local n=${1:-10}
    local report_dir="$2"
    
    if [ -z "$report_dir" ]; then
        report_dir=$(get_latest_report)
        if [ -z "$report_dir" ]; then
            echo -e "${RED}No coverage reports found${NC}"
            return 1
        fi
    fi
    
    echo -e "${BLUE}Top $n Covered Files${NC}"
    echo -e "Report: $(basename $report_dir)"
    echo ""
    
    if [ -f "$report_dir/coverage_summary.txt" ]; then
        echo -e "${YELLOW}Files by Coverage Percentage:${NC}"
        grep -v "^-" "$report_dir/coverage_summary.txt" | grep -v "^Filename" | sort -k5 -nr | head -$n
    else
        echo -e "${RED}Coverage summary not found${NC}"
    fi
}

# Parse command line arguments
case "${1:-}" in
    -l|--list)
        list_reports
        ;;
    -s|--summary)
        show_summary "$2"
        ;;
    -f|--functions)
        show_functions "$2"
        ;;
    -u|--uncovered)
        show_uncovered "$2"
        ;;
    -t|--top)
        show_top_files "$2" "$3"
        ;;
    -h|--help)
        show_help
        ;;
    "")
        echo -e "${YELLOW}No command specified. Use -h for help.${NC}"
        echo ""
        list_reports
        ;;
    *)
        echo -e "${RED}Unknown option: $1${NC}"
        show_help
        exit 1
        ;;
esac
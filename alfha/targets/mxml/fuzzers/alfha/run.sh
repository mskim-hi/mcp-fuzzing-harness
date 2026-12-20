#!/bin/bash

# MXML Priority-Based Vulnerability Discovery Script
# Runs fuzzing harnesses in priority order for maximum vulnerability discovery

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}=================================================${NC}"
echo -e "${BLUE}  MXML Priority Vulnerability Discovery${NC}"
echo -e "${BLUE}  Critical Security Testing Suite${NC}"
echo -e "${BLUE}=================================================${NC}"

BUILD_DIR="./build"
RESULTS_DIR="./results"
TIMEOUT=${TIMEOUT:-3600}  # 1 hour per harness
WORKERS=${WORKERS:-4}

# Ensure build directory exists
if [ ! -d "$BUILD_DIR" ]; then
    echo -e "${RED}Build directory not found. Run ./build.sh first.${NC}"
    exit 1
fi

# Create results directory
mkdir -p "$RESULTS_DIR"

# Define harnesses in critical priority order
CRITICAL_HARNESSES=(
    "mxmlLoadString_harness:XML String Parsing:65536"
    "format_string_comprehensive_harness:All Format String Attacks:8192"
    "mxmlLoadIO_harness:I/O Callback Injection:32768" 
    "mxmlLoadFd_harness:File Descriptor Manipulation:1048576"
    "mxmlElementSetAttrf_harness:Format String Vulnerability:4096"  
    "mxmlNewTextf_harness:Format String in Text:4096"
)

HIGH_HARNESSES=(
    "mxmlLoadFile_harness:File-based XXE:1048576"
    "mxmlLoadFilename_harness:Path Traversal + XXE:1024"
    "node_manipulation_harness:Node Operations + XPath Injection:16384"
    "memory_management_harness:Memory Safety:1024"
)

MEDIUM_HARNESSES=(
    "search_index_harness:Search/Index Manipulation:8192"
    "serializer_harness:Serialization + I/O Callbacks:32768"  
    "node_creation_harness:Node Creation + Content Injection:4096"
)

# Function to run a single harness
run_harness() {
    local harness_info="$1"
    local priority="$2"
    
    IFS=':' read -r harness_name description max_len <<< "$harness_info"
    
    echo -e "\n${BLUE}=== Running ${priority} Priority: ${harness_name} ===${NC}"
    echo -e "${YELLOW}Target: ${description}${NC}"
    echo -e "${YELLOW}Max Length: ${max_len} bytes${NC}"
    
    local harness_path="$BUILD_DIR/$harness_name"
    local corpus_path="$BUILD_DIR/corpus_$harness_name"
    local output_dir="$RESULTS_DIR/$harness_name"
    local log_file="$RESULTS_DIR/${harness_name}.log"
    
    if [ ! -f "$harness_path" ]; then
        echo -e "${RED}✗ Harness not found: $harness_path${NC}"
        return 1
    fi
    
    mkdir -p "$output_dir"
    
    echo -e "${GREEN}Starting fuzzing...${NC}"
    echo "Command: $harness_path -workers=$WORKERS -max_len=$max_len -timeout=$TIMEOUT -artifact_prefix=$output_dir/ $corpus_path"
    
    # Run the harness with timeout
    timeout $TIMEOUT "$harness_path" \
        -workers=$WORKERS \
        -max_len=$max_len \
        -print_stats=1 \
        -print_final_stats=1 \
        -artifact_prefix="$output_dir/" \
        -dict="./dict/xml.dict" \
        "$corpus_path" > "$log_file" 2>&1 &
    
    local pid=$!
    echo "Fuzzing PID: $pid"
    
    # Monitor progress
    sleep 5
    if kill -0 $pid 2>/dev/null; then
        echo -e "${GREEN}✓ Fuzzing started successfully${NC}"
        
        # Monitor for a short time to catch immediate crashes
        for i in {1..10}; do
            sleep 6
            if ! kill -0 $pid 2>/dev/null; then
                echo -e "${RED}⚠ Harness finished early - possible crash found!${NC}"
                break
            fi
            
            # Check for artifacts
            if [ $(find "$output_dir" -name "crash-*" -o -name "leak-*" -o -name "oom-*" | wc -l) -gt 0 ]; then
                echo -e "${RED}🎯 VULNERABILITY FOUND! Stopping harness...${NC}"
                kill $pid 2>/dev/null || true
                break
            fi
            
            echo -e "${BLUE}  Running... (${i}0s elapsed)${NC}"
        done
        
        # Let it run for the remaining time if no immediate issues
        if kill -0 $pid 2>/dev/null; then
            echo -e "${YELLOW}  Continuing fuzzing in background...${NC}"
            wait $pid 2>/dev/null || true
        fi
    else
        echo -e "${RED}✗ Failed to start fuzzing${NC}"
        return 1
    fi
    
    # Check results
    echo -e "${BLUE}Analyzing results...${NC}"
    
    local crash_count=$(find "$output_dir" -name "crash-*" 2>/dev/null | wc -l)
    local leak_count=$(find "$output_dir" -name "leak-*" 2>/dev/null | wc -l) 
    local oom_count=$(find "$output_dir" -name "oom-*" 2>/dev/null | wc -l)
    local timeout_count=$(find "$output_dir" -name "timeout-*" 2>/dev/null | wc -l)
    
    if [ $crash_count -gt 0 ] || [ $leak_count -gt 0 ] || [ $oom_count -gt 0 ]; then
        echo -e "${RED}🚨 VULNERABILITIES DISCOVERED! 🚨${NC}"
        echo -e "${RED}  Crashes: $crash_count${NC}"
        echo -e "${RED}  Memory Leaks: $leak_count${NC}"
        echo -e "${RED}  OOM: $oom_count${NC}"
        echo -e "${RED}  Timeouts: $timeout_count${NC}"
        
        # Analyze crash files
        if [ $crash_count -gt 0 ]; then
            echo -e "${YELLOW}Crash files found:${NC}"
            find "$output_dir" -name "crash-*" | head -5 | while read crash_file; do
                echo -e "${RED}  $crash_file${NC}"
                echo "    Size: $(stat -c%s "$crash_file") bytes"
                echo "    Type: $(file -b "$crash_file")"
            done
        fi
    else
        echo -e "${GREEN}✓ No immediate crashes found${NC}"
    fi
    
    # Show coverage info if available
    if [ -f "$log_file" ]; then
        echo -e "${BLUE}Coverage Information:${NC}"
        grep -E "(cov:|exec/s:|total:)" "$log_file" | tail -3 || echo "  Coverage info not available"
    fi
    
    echo -e "${GREEN}✓ Completed: $harness_name${NC}"
    return 0
}

# Create XML dictionary for better mutations
mkdir -p ./dict
cat > ./dict/xml.dict << 'EOF'
# XML Fuzzing Dictionary - Critical Vulnerability Patterns

# XML Structure
"<?xml"
"<root>"
"</root>"
"<element"
"</element>"

# XXE Payloads
"<!DOCTYPE"
"<!ENTITY"
"SYSTEM"
"file://"
"http://"
"&xxe;"

# Format String Payloads  
"%s"
"%x" 
"%n"
"%p"
"%%%s"
"%1000000s"

# Path Traversal
"../"
"../../"
"../../../etc/passwd"
"/etc/passwd"
"/dev/zero"

# XML Bombs
"<!ENTITY lol \"lol\">"
"<!ENTITY lol1 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">"

# Large values
"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
"1111111111111111111111111111111"

# Special characters
"\x00\x01\x02\x03"
"\xff\xfe\xfd\xfc"
EOF

echo -e "\n${YELLOW}Starting Critical Priority Harnesses...${NC}"

# Run critical priority harnesses first
for harness in "${CRITICAL_HARNESSES[@]}"; do
    run_harness "$harness" "CRITICAL"
    echo -e "${BLUE}----------------------------------------${NC}"
done

echo -e "\n${YELLOW}Starting High Priority Harnesses...${NC}"

# Run high priority harnesses  
for harness in "${HIGH_HARNESSES[@]}"; do
    run_harness "$harness" "HIGH"
    echo -e "${BLUE}----------------------------------------${NC}"
done

echo -e "\n${YELLOW}Starting Medium Priority Harnesses...${NC}"

# Run medium priority harnesses
for harness in "${MEDIUM_HARNESSES[@]}"; do
    run_harness "$harness" "MEDIUM"
    echo -e "${BLUE}----------------------------------------${NC}"
done

# Final summary
echo -e "\n${BLUE}=================================================${NC}"
echo -e "${GREEN}  Vulnerability Discovery Complete!${NC}"
echo -e "${BLUE}=================================================${NC}"

echo -e "\n${YELLOW}Summary of Results:${NC}"
total_crashes=0
total_leaks=0
total_ooms=0

for harness_info in "${CRITICAL_HARNESSES[@]}" "${HIGH_HARNESSES[@]}" "${MEDIUM_HARNESSES[@]}"; do
    harness_name=$(echo "$harness_info" | cut -d':' -f1)
    output_dir="$RESULTS_DIR/$harness_name"
    
    if [ -d "$output_dir" ]; then
        crashes=$(find "$output_dir" -name "crash-*" 2>/dev/null | wc -l)
        leaks=$(find "$output_dir" -name "leak-*" 2>/dev/null | wc -l)
        ooms=$(find "$output_dir" -name "oom-*" 2>/dev/null | wc -l)
        
        total_crashes=$((total_crashes + crashes))
        total_leaks=$((total_leaks + leaks))
        total_ooms=$((total_ooms + ooms))
        
        if [ $crashes -gt 0 ] || [ $leaks -gt 0 ] || [ $ooms -gt 0 ]; then
            echo -e "${RED}  $harness_name: $crashes crashes, $leaks leaks, $ooms OOMs${NC}"
        else
            echo -e "${GREEN}  $harness_name: No issues found${NC}"
        fi
    fi
done

echo -e "\n${YELLOW}Total Vulnerabilities Found:${NC}"
echo -e "${RED}  Total Crashes: $total_crashes${NC}"
echo -e "${RED}  Total Memory Leaks: $total_leaks${NC}"
echo -e "${RED}  Total OOM: $total_ooms${NC}"

if [ $total_crashes -gt 0 ] || [ $total_leaks -gt 0 ] || [ $total_ooms -gt 0 ]; then
    echo -e "\n${RED}🎯 VULNERABILITY DISCOVERY SUCCESSFUL! 🎯${NC}"
    echo -e "${YELLOW}Check $RESULTS_DIR/ for detailed vulnerability artifacts${NC}"
else
    echo -e "\n${GREEN}No vulnerabilities found in initial run.${NC}"
    echo -e "${YELLOW}Consider longer fuzzing runs or different test cases.${NC}"
fi

echo -e "\n${BLUE}All results stored in: $RESULTS_DIR/${NC}"
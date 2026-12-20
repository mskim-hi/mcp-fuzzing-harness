#!/bin/bash

# MXML Vulnerability-Focused Fuzzing Build Script
# Builds fuzzing harnesses in priority order for maximum vulnerability discovery

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}=================================================${NC}"
echo -e "${BLUE}  MXML Vulnerability-Focused Fuzzing Build${NC}"
echo -e "${BLUE}  Priority: Critical Vulnerability Discovery${NC}"
echo -e "${BLUE}=================================================${NC}"

# Configuration
TARGET_DIR="../../target"
HARNESS_DIR="harnesses"
BUILD_DIR="./build"
FUZZ_ENGINE=${FUZZ_ENGINE:-libFuzzer}

# Compiler settings for maximum vulnerability detection
CC=${CC:-clang}
CXX=${CXX:-clang++}

# Critical security flags for vulnerability detection
CFLAGS="-g -O1 -fno-omit-frame-pointer"
CFLAGS="$CFLAGS -fsanitize=address,undefined,fuzzer"  # AddressSanitizer + UBSan + LibFuzzer
CFLAGS="$CFLAGS -fsanitize-address-use-after-scope"   # Enhanced UAF detection
CFLAGS="$CFLAGS -fno-sanitize-recover=all"            # Crash on any sanitizer error
CFLAGS="$CFLAGS -DMXML_DEBUG=1"                       # Enable debug mode
CFLAGS="$CFLAGS -fstack-protector-all"                # Stack protection
CFLAGS="$CFLAGS -D_FORTIFY_SOURCE=2"                  # Buffer overflow detection

LDFLAGS="-fsanitize=address,undefined,fuzzer"

# Create build directory
mkdir -p "$BUILD_DIR"

echo -e "${YELLOW}Building MXML library with security instrumentation...${NC}"

# Build MXML library with instrumentation
if [ ! -f "$BUILD_DIR/libmxml.a" ]; then
    echo "Building instrumented MXML library..."
    
    # Copy source files one by one to build dir
    cp "$TARGET_DIR/mxml-attr.c" "$BUILD_DIR/"
    cp "$TARGET_DIR/mxml-file.c" "$BUILD_DIR/"
    cp "$TARGET_DIR/mxml-get.c" "$BUILD_DIR/"
    cp "$TARGET_DIR/mxml-index.c" "$BUILD_DIR/"
    cp "$TARGET_DIR/mxml-node.c" "$BUILD_DIR/"
    cp "$TARGET_DIR/mxml-options.c" "$BUILD_DIR/"
    cp "$TARGET_DIR/mxml-private.c" "$BUILD_DIR/"
    cp "$TARGET_DIR/mxml-search.c" "$BUILD_DIR/"
    cp "$TARGET_DIR/mxml-set.c" "$BUILD_DIR/"
    cp "$TARGET_DIR/mxml.h" "$BUILD_DIR/"
    cp "$TARGET_DIR/mxml-private.h" "$BUILD_DIR/"
    cp "$TARGET_DIR/linux/config.h" "$BUILD_DIR/"
    
    # Compile all MXML source files with security instrumentation
    MXML_SOURCES="mxml-attr.c mxml-file.c mxml-get.c mxml-index.c mxml-node.c mxml-options.c mxml-private.c mxml-search.c mxml-set.c"
    
    echo "Compiling MXML sources with security flags..."
    for src in $MXML_SOURCES; do
        echo "  Compiling $src..."
        $CC $CFLAGS -I"$BUILD_DIR" -c "$BUILD_DIR/$src" -o "$BUILD_DIR/${src%.c}.o"
    done
    
    # Create static library
    (cd "$BUILD_DIR" && ar rcs libmxml.a *.o)
    echo -e "${GREEN}✓ MXML library built with security instrumentation${NC}"
else
    echo -e "${GREEN}✓ MXML library already exists${NC}"
fi

echo -e "${YELLOW}Building vulnerability-focused fuzzing harnesses...${NC}"

# Define harnesses in priority order (Critical vulnerabilities first)
declare -A HARNESSES
HARNESSES["mxmlLoadString_harness"]="CRITICAL - XML String Parsing (Buffer Overflow + XXE)"
HARNESSES["mxmlElementSetAttrf_harness"]="CRITICAL - Format String Vulnerability"
HARNESSES["mxmlNewTextf_harness"]="CRITICAL - Format String in Text Creation"
HARNESSES["format_string_comprehensive_harness"]="CRITICAL - All Format String Functions"
HARNESSES["mxmlLoadFile_harness"]="CRITICAL - File-based XXE Attacks"
HARNESSES["mxmlLoadFilename_harness"]="CRITICAL - Path Traversal + XXE"
HARNESSES["mxmlLoadFd_harness"]="CRITICAL - File Descriptor Manipulation"
HARNESSES["mxmlLoadIO_harness"]="CRITICAL - I/O Callback Injection"
HARNESSES["memory_management_harness"]="HIGH - Use-After-Free + Memory Corruption"
HARNESSES["node_manipulation_harness"]="HIGH - Node Operations + XPath Injection + Tree Corruption"

# Medium Priority Harnesses  
HARNESSES["search_index_harness"]="MEDIUM - Search Injection + Index Manipulation + Tree Traversal"
HARNESSES["serializer_harness"]="MEDIUM - XML Serialization + I/O Callback Injection"
HARNESSES["node_creation_harness"]="MEDIUM - Node Creation + XML Content Injection"

# Build each harness
for harness in "${!HARNESSES[@]}"; do
    description="${HARNESSES[$harness]}"
    echo -e "\n${BLUE}Building: ${harness}${NC}"
    echo -e "${YELLOW}Target: ${description}${NC}"
    
    if [ -f "$HARNESS_DIR/${harness}.c" ]; then
        echo "  Compiling ${harness}..."
        
        $CC $CFLAGS \
            -I"$TARGET_DIR" \
            -I"$BUILD_DIR" \
            "$HARNESS_DIR/${harness}.c" \
            "$BUILD_DIR/libmxml.a" \
            $LDFLAGS \
            -o "$BUILD_DIR/${harness}"
            
        if [ $? -eq 0 ]; then
            echo -e "${GREEN}  ✓ ${harness} built successfully${NC}"
            
            # Create initial corpus directory
            mkdir -p "$BUILD_DIR/corpus_${harness}"
            
            # Create minimal test cases for each harness
            case "$harness" in
                "mxmlLoadString_harness")
                    echo '<?xml version="1.0"?><root>test</root>' > "$BUILD_DIR/corpus_${harness}/basic.xml"
                    echo '<root><child attr="value">text</child></root>' > "$BUILD_DIR/corpus_${harness}/nested.xml"
                    echo '<!DOCTYPE root [<!ENTITY xxe "file:///etc/passwd">]><root>&xxe;</root>' > "$BUILD_DIR/corpus_${harness}/xxe.xml"
                    ;;
                "mxmlElementSetAttrf_harness"|"mxmlNewTextf_harness"|"format_string_comprehensive_harness")
                    echo '%s%s%s%s' > "$BUILD_DIR/corpus_${harness}/format_basic.txt"
                    echo '%n%n%n%n' > "$BUILD_DIR/corpus_${harness}/format_write.txt"
                    echo '%x%x%x%x' > "$BUILD_DIR/corpus_${harness}/format_read.txt"
                    ;;
                "mxmlLoadFile_harness"|"mxmlLoadFilename_harness"|"mxmlLoadFd_harness"|"mxmlLoadIO_harness")
                    echo '<?xml version="1.0"?><root><data>file content</data></root>' > "$BUILD_DIR/corpus_${harness}/file.xml"
                    echo '<!ENTITY % file SYSTEM "file:///etc/passwd">%file;' > "$BUILD_DIR/corpus_${harness}/entity.xml"
                    ;;
                "memory_management_harness"|"node_manipulation_harness"|"search_index_harness"|"node_creation_harness")
                    echo -en '\x01\x00\x00\x00test' > "$BUILD_DIR/corpus_${harness}/ops.bin"
                    echo -en '\xFF\xFF\xFF\xFFdata' > "$BUILD_DIR/corpus_${harness}/all_ops.bin"
                    echo -en '\x55\x55\x55\x55element_name' > "$BUILD_DIR/corpus_${harness}/node_ops.bin"
                    echo 'search_element' > "$BUILD_DIR/corpus_${harness}/search_term.txt"
                    echo 'attribute_name' > "$BUILD_DIR/corpus_${harness}/attr_name.txt"
                    echo '<script>alert(1)</script>' > "$BUILD_DIR/corpus_${harness}/injection.txt"
                    ;;
                "serializer_harness")
                    echo '<?xml version="1.0"?><root><data>serialize test</data></root>' > "$BUILD_DIR/corpus_${harness}/serialize.xml"
                    echo -en '\x01\x00\x00\x00' > "$BUILD_DIR/corpus_${harness}/serialize_ops.bin"
                    echo 'large data for serialization testing with special chars <>&"' > "$BUILD_DIR/corpus_${harness}/large_content.txt"
                    ;;
            esac
            
        else
            echo -e "${RED}  ✗ Failed to build ${harness}${NC}"
        fi
    else
        echo -e "${RED}  ✗ Source file not found: $HARNESS_DIR/${harness}.c${NC}"
    fi
done

echo -e "\n${BLUE}=================================================${NC}"
echo -e "${GREEN}  Build completed!${NC}"
echo -e "${BLUE}=================================================${NC}"

# Display built harnesses and their purposes
echo -e "\n${YELLOW}Built Harnesses (Priority Order):${NC}"
for harness in "${!HARNESSES[@]}"; do
    if [ -f "$BUILD_DIR/${harness}" ]; then
        description="${HARNESSES[$harness]}"
        echo -e "${GREEN}  ✓ ${harness}${NC} - ${description}"
    fi
done

echo -e "\n${YELLOW}Usage Examples:${NC}"
echo -e "${BLUE}  Run highest priority (mxmlLoadString):${NC}"
echo "    ./$BUILD_DIR/mxmlLoadString_harness -workers=4 -max_len=65536 ./corpus_mxmlLoadString_harness/"

echo -e "${BLUE}  Run format string harness:${NC}"
echo "    ./$BUILD_DIR/mxmlElementSetAttrf_harness -workers=4 -max_len=4096 ./corpus_mxmlElementSetAttrf_harness/"

echo -e "${BLUE}  Run memory safety harness:${NC}"
echo "    ./$BUILD_DIR/memory_management_harness -workers=4 -max_len=1024 ./corpus_memory_management_harness/"

echo -e "\n${YELLOW}Security Features Enabled:${NC}"
echo -e "${GREEN}  ✓ AddressSanitizer (UAF, buffer overflows)${NC}"
echo -e "${GREEN}  ✓ UndefinedBehaviorSanitizer (integer overflows, type confusion)${NC}"
echo -e "${GREEN}  ✓ Use-after-scope detection${NC}"
echo -e "${GREEN}  ✓ Stack protection${NC}"
echo -e "${GREEN}  ✓ FORTIFY_SOURCE (buffer overflow detection)${NC}"
echo -e "${GREEN}  ✓ Debug mode enabled${NC}"

echo -e "\n${RED}Priority Vulnerability Targets Covered:${NC}"
echo -e "${RED}  🎯 XML Parsing (XXE, Buffer Overflow, Entity Expansion)${NC}"
echo -e "${RED}  🎯 Format String Attacks (All *f functions)${NC}" 
echo -e "${RED}  🎯 I/O Callback Injection (Custom callbacks)${NC}"
echo -e "${RED}  🎯 File Descriptor Manipulation${NC}"
echo -e "${RED}  🎯 XPath Injection + Tree Traversal${NC}"
echo -e "${RED}  🎯 Node Manipulation + Tree Corruption${NC}"
echo -e "${RED}  🎯 Path Traversal + Buffer Overflow${NC}"
echo -e "${RED}  🎯 Memory Safety (UAF, Double-Free, Type Confusion)${NC}"

echo -e "\n${GREEN}Total Harnesses Built: $(ls $BUILD_DIR/*_harness 2>/dev/null | wc -l)${NC}"
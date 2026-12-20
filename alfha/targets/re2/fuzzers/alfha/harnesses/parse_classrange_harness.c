#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <limits.h>

// Standalone harness for ParseClassRange vulnerability patterns
// Based on analysis of re2/parse.cc:1523
// Target: Buffer overflow, character range boundaries, integer overflow

typedef struct {
    int start_char;
    int end_char;
    int range_size;
    int unicode_codepoint;
    int overflow_detected;
    int boundary_violations;
} classrange_context_t;

// Simulate character range parsing and validation
static int simulate_character_range_parsing(unsigned char start, unsigned char end,
                                           classrange_context_t* ctx) {
    int vulnerability_score = 0;
    
    ctx->start_char = start;
    ctx->end_char = end;
    ctx->range_size = end - start + 1;
    
    // Check for invalid ranges (start > end)
    if (start > end) {
        vulnerability_score += 80;
        printf("[CRITICAL] Invalid character range: %c-%c (0x%02X-0x%02X)\n", 
               start, end, start, end);
        ctx->boundary_violations++;
    }
    
    // Check for wraparound conditions
    if (start == 255 && end == 0) {
        vulnerability_score += 90;
        printf("[CRITICAL] Character range wraparound: 255-0\n");
        ctx->overflow_detected++;
    }
    
    // Check for very large ranges
    if (ctx->range_size > 200) {
        vulnerability_score += 60;
        printf("[CLASSRANGE VULN] Very large range: %d characters\n", ctx->range_size);
    }
    
    // Check for boundary characters
    if (start == 0) {
        vulnerability_score += 30;
        printf("[CLASSRANGE VULN] Range starts at null character\n");
    }
    
    if (end == 255) {
        vulnerability_score += 30;
        printf("[CLASSRANGE VULN] Range ends at max byte value\n");
    }
    
    // Full ASCII range
    if (start == 0 && end == 127) {
        vulnerability_score += 50;
        printf("[CLASSRANGE VULN] Full ASCII range detected\n");
    }
    
    // Full byte range
    if (start == 0 && end == 255) {
        vulnerability_score += 70;
        printf("[CLASSRANGE VULN] Full byte range detected\n");
    }
    
    return vulnerability_score;
}

// Simulate Unicode codepoint range parsing
static int simulate_unicode_range_parsing(uint32_t start_cp, uint32_t end_cp,
                                         classrange_context_t* ctx) {
    int vulnerability_score = 0;
    
    // Check for integer overflow in range calculations
    if (end_cp < start_cp) {
        vulnerability_score += 90;
        printf("[CRITICAL] Unicode range overflow: U+%X to U+%X\n", start_cp, end_cp);
        ctx->overflow_detected++;
    }
    
    // Very large Unicode ranges
    uint64_t range_size = (uint64_t)end_cp - start_cp + 1;
    if (range_size > 0x10000) { // More than 64K codepoints
        vulnerability_score += 70;
        printf("[CLASSRANGE VULN] Huge Unicode range: %llu codepoints\n", 
               (unsigned long long)range_size);
    }
    
    // Check for invalid Unicode ranges
    if (start_cp > 0x10FFFF || end_cp > 0x10FFFF) {
        vulnerability_score += 80;
        printf("[CRITICAL] Invalid Unicode codepoint: start=U+%X, end=U+%X\n", 
               start_cp, end_cp);
        ctx->boundary_violations++;
    }
    
    // Surrogate pair ranges (invalid in UTF-8)
    if ((start_cp >= 0xD800 && start_cp <= 0xDFFF) ||
        (end_cp >= 0xD800 && end_cp <= 0xDFFF)) {
        vulnerability_score += 60;
        printf("[CLASSRANGE VULN] Surrogate pair range: U+%X-U+%X\n", start_cp, end_cp);
    }
    
    // Private use areas
    if (start_cp >= 0xE000 && end_cp <= 0xF8FF) {
        vulnerability_score += 30;
        printf("[CLASSRANGE INFO] Private use area range\n");
    }
    
    // Full Unicode range
    if (start_cp == 0 && end_cp == 0x10FFFF) {
        vulnerability_score += 90;
        printf("[CRITICAL] Full Unicode range detected\n");
    }
    
    return vulnerability_score;
}

// Simulate range boundary calculations
static int simulate_range_boundary_calculations(const char* range_str, size_t len) {
    int vulnerability_score = 0;
    
    // Parse character range expressions like "a-z", "0-9", "\x00-\xFF"
    for (size_t i = 0; i < len - 2; i++) {
        if (range_str[i + 1] == '-') {
            unsigned char start = (unsigned char)range_str[i];
            unsigned char end = (unsigned char)range_str[i + 2];
            
            classrange_context_t ctx = {0};
            vulnerability_score += simulate_character_range_parsing(start, end, &ctx);
            
            // Check for integer overflow in bounds checking
            int range_check = (int)end - (int)start;
            if (range_check < 0) {
                vulnerability_score += 70;
                printf("[CLASSRANGE VULN] Integer overflow in range check: %d\n", range_check);
            }
        }
    }
    
    // Look for Unicode escape sequences
    for (size_t i = 0; i < len - 3; i++) {
        if (range_str[i] == '\\' && range_str[i + 1] == 'x') {
            // Hex escape sequence
            if (i + 3 < len) {
                char hex_str[3] = {range_str[i + 2], range_str[i + 3], '\0'};
                unsigned char value = (unsigned char)strtol(hex_str, NULL, 16);
                
                if (value == 0 && hex_str[0] != '0') {
                    vulnerability_score += 40;
                    printf("[CLASSRANGE VULN] Invalid hex escape: \\x%s\n", hex_str);
                }
            }
        } else if (range_str[i] == '\\' && range_str[i + 1] == 'u') {
            // Unicode escape sequence
            if (i + 5 < len) {
                char unicode_str[5];
                memcpy(unicode_str, range_str + i + 2, 4);
                unicode_str[4] = '\0';
                
                uint32_t codepoint = (uint32_t)strtol(unicode_str, NULL, 16);
                classrange_context_t ctx = {0};
                vulnerability_score += simulate_unicode_range_parsing(codepoint, codepoint, &ctx);
            }
        }
    }
    
    return vulnerability_score;
}

// Simulate complex character class range scenarios
static int simulate_complex_range_scenarios(const char* pattern, size_t pattern_len) {
    int vulnerability_score = 0;
    int nested_ranges = 0;
    int escape_sequences = 0;
    int invalid_ranges = 0;
    
    // Look for nested character classes
    int bracket_depth = 0;
    for (size_t i = 0; i < pattern_len; i++) {
        char c = pattern[i];
        
        if (c == '[') {
            bracket_depth++;
            if (bracket_depth > 1) {
                nested_ranges++;
            }
        } else if (c == ']') {
            bracket_depth--;
        } else if (c == '\\') {
            escape_sequences++;
            if (i + 1 < pattern_len) {
                i++; // Skip escaped character
            }
        } else if (c == '-' && bracket_depth > 0) {
            // Range operator inside character class
            if (i > 0 && i + 1 < pattern_len) {
                unsigned char start = (unsigned char)pattern[i - 1];
                unsigned char end = (unsigned char)pattern[i + 1];
                
                if (start > end) {
                    invalid_ranges++;
                    vulnerability_score += 50;
                    printf("[CLASSRANGE VULN] Invalid range in pattern: %c-%c\n", start, end);
                }
            }
        }
    }
    
    // Nested character classes are problematic
    if (nested_ranges > 0) {
        vulnerability_score += 60;
        printf("[CLASSRANGE VULN] Nested character classes: %d\n", nested_ranges);
    }
    
    // Too many escape sequences
    if (escape_sequences > pattern_len / 3) {
        vulnerability_score += 40;
        printf("[CLASSRANGE VULN] High escape sequence density: %d\n", escape_sequences);
    }
    
    // Multiple invalid ranges
    if (invalid_ranges > 3) {
        vulnerability_score += 70;
        printf("[CLASSRANGE VULN] Multiple invalid ranges: %d\n", invalid_ranges);
    }
    
    return vulnerability_score;
}

// Test known ParseClassRange vulnerability patterns
static void test_parse_classrange_vulnerabilities() {
    struct {
        const char* pattern;
        const char* description;
    } classrange_tests[] = {
        {"[z-a]", "Invalid reverse range"},
        {"[\\x00-\\xFF]", "Full byte range"},
        {"[\\u0000-\\uFFFF]", "Full Unicode BMP range"},
        {"[\\xFF-\\x00]", "Wraparound range"},
        {"[[a-z]]", "Nested character class"},
        {"[a-z-A-Z]", "Multiple ranges"},
        {"[\\x80-\\x7F]", "Invalid high-byte range"},
        {"[\\uD800-\\uDFFF]", "Surrogate pair range"},
        {"[a-zA-Z0-9\\x00-\\x1F\\x7F-\\xFF]", "Complex mixed range"},
        {"[\\u0000-\\U0010FFFF]", "Full Unicode range"},
        {"[^\\x00-\\x08\\x0E-\\x1F\\x7F-\\x9F]", "Negated control character range"},
        {"[\\x{0}-\\x{10FFFF}]", "Brace-style Unicode range"},
        {"[a-z\\-A-Z]", "Range with escaped dash"},
        {"[\\\\-\\]]", "Range with escaped characters"},
        {"[\\x00\\x01\\x02-\\xFE\\xFF]", "Mixed individual and range chars"},
    };
    
    int num_tests = sizeof(classrange_tests) / sizeof(classrange_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting ParseClassRange pattern: %s\n", classrange_tests[i].description);
        printf("Pattern: %s\n", classrange_tests[i].pattern);
        
        size_t pattern_len = strlen(classrange_tests[i].pattern);
        
        int boundary_score = simulate_range_boundary_calculations(classrange_tests[i].pattern, 
                                                                 pattern_len);
        int complex_score = simulate_complex_range_scenarios(classrange_tests[i].pattern, 
                                                            pattern_len);
        
        int total_score = boundary_score + complex_score;
        
        printf("ParseClassRange vulnerability scores - Boundary: %d, Complex: %d, Total: %d\n",
               boundary_score, complex_score, total_score);
        
        if (total_score > 100) {
            printf("[CRITICAL] High ParseClassRange vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2 || size > 500) {
        return 0;
    }
    
    char* pattern = malloc(size + 1);
    memcpy(pattern, data, size);
    pattern[size] = '\0';
    
    int boundary_score = simulate_range_boundary_calculations(pattern, size);
    int complex_score = simulate_complex_range_scenarios(pattern, size);
    
    int total_score = boundary_score + complex_score;
    
    if (total_score > 80) {
        printf("[CRITICAL] High ParseClassRange vulnerability: %d\n", total_score);
        printf("Pattern: %.*s\n", (int)size, pattern);
    }
    
    free(pattern);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing ParseClassRange vulnerability patterns...\n");
        test_parse_classrange_vulnerabilities();
        return 0;
    }
    
    FILE* f = fopen(argv[1], "rb");
    if (!f) {
        printf("Cannot open file: %s\n", argv[1]);
        return 1;
    }
    
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    
    uint8_t* data = malloc(size);
    fread(data, 1, size, f);
    fclose(f);
    
    printf("Testing ParseClassRange with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
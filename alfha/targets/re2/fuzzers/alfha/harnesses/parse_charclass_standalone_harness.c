#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Standalone harness for ParseCharClass vulnerability patterns
// Based on analysis of re2/parse.cc:1432
// Target: Character class parsing, range processing, Unicode handling

typedef struct {
    int depth;
    int range_count;
    int unicode_escapes;
    int invalid_ranges;
    int buffer_position;
    char buffer[1024];
} charclass_parser_t;

// Simulate character class range validation
static int validate_char_range(unsigned char start, unsigned char end, charclass_parser_t* parser) {
    int vulnerability_score = 0;
    
    // Check for invalid ranges (start > end)
    if (start > end) {
        vulnerability_score += 60;
        parser->invalid_ranges++;
        printf("[CHARCLASS VULN] Invalid range: %c-%c (0x%02X-0x%02X)\n", 
               start, end, start, end);
    }
    
    // Check for potentially problematic ranges
    if (start == 0 && end == 255) {
        vulnerability_score += 50;
        printf("[CHARCLASS VULN] Full byte range detected\n");
    }
    
    // Check for Unicode-related ranges that could cause issues
    if (start >= 0x80 || end >= 0x80) {
        vulnerability_score += 30;
        printf("[CHARCLASS VULN] High-byte range: 0x%02X-0x%02X\n", start, end);
    }
    
    parser->range_count++;
    return vulnerability_score;
}

// Simulate Unicode escape sequence processing
static int process_unicode_escape(const char* seq, size_t len, charclass_parser_t* parser) {
    int vulnerability_score = 0;
    parser->unicode_escapes++;
    
    if (len > 10) {
        vulnerability_score += 40;
        printf("[CHARCLASS VULN] Overlong Unicode escape: length %zu\n", len);
    }
    
    // Check for invalid Unicode escape patterns
    if (strncmp(seq, "\\x{", 3) == 0) {
        // Hex escape validation
        for (size_t i = 3; i < len - 1; i++) {
            char c = seq[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
                vulnerability_score += 50;
                printf("[CHARCLASS VULN] Invalid hex character in Unicode escape: %c\n", c);
                break;
            }
        }
    } else if (strncmp(seq, "\\p{", 3) == 0) {
        // Unicode property validation
        if (len > 20) {
            vulnerability_score += 60;
            printf("[CHARCLASS VULN] Overlong Unicode property: %.*s\n", (int)len, seq);
        }
    }
    
    return vulnerability_score;
}

// Simulate character class buffer overflow scenarios
static int simulate_charclass_buffer_overflow(const char* pattern, size_t len) {
    charclass_parser_t parser = {0};
    int vulnerability_score = 0;
    int in_charclass = 0;
    int escape_next = 0;
    
    for (size_t i = 0; i < len; i++) {
        char c = pattern[i];
        
        if (escape_next) {
            escape_next = 0;
            
            // Process escape sequences
            if (c == 'x' && i + 1 < len) {
                // Start of hex escape
                size_t hex_start = i - 1; // Include the backslash
                size_t hex_end = i + 1;
                
                // Find end of hex escape
                while (hex_end < len && 
                       ((pattern[hex_end] >= '0' && pattern[hex_end] <= '9') ||
                        (pattern[hex_end] >= 'a' && pattern[hex_end] <= 'f') ||
                        (pattern[hex_end] >= 'A' && pattern[hex_end] <= 'F'))) {
                    hex_end++;
                }
                
                if (hex_end > hex_start + 10) { // Very long hex sequence
                    vulnerability_score += process_unicode_escape(
                        pattern + hex_start, hex_end - hex_start, &parser);
                }
                
                i = hex_end - 1; // Skip processed characters
            } else if (c == 'p' && i + 1 < len && pattern[i + 1] == '{') {
                // Unicode property escape
                size_t prop_start = i - 1;
                size_t prop_end = i + 1;
                
                // Find closing brace
                while (prop_end < len && pattern[prop_end] != '}') {
                    prop_end++;
                }
                
                if (prop_end < len) {
                    prop_end++; // Include closing brace
                    vulnerability_score += process_unicode_escape(
                        pattern + prop_start, prop_end - prop_start, &parser);
                }
                
                i = prop_end - 1;
            }
            continue;
        }
        
        switch (c) {
            case '[':
                if (!in_charclass) {
                    in_charclass = 1;
                    parser.depth++;
                    
                    if (parser.depth > 10) {
                        vulnerability_score += 70;
                        printf("[CHARCLASS VULN] Deep character class nesting: depth %d\n", 
                               parser.depth);
                    }
                } else {
                    // Nested character class
                    vulnerability_score += 40;
                    printf("[CHARCLASS VULN] Nested character class detected\n");
                }
                break;
                
            case ']':
                if (in_charclass) {
                    in_charclass = 0;
                    parser.depth--;
                } else {
                    vulnerability_score += 30;
                    printf("[CHARCLASS VULN] Unmatched closing bracket\n");
                }
                break;
                
            case '\\':
                escape_next = 1;
                break;
                
            case '-':
                if (in_charclass && i > 0 && i + 1 < len) {
                    // Character range
                    unsigned char start = (unsigned char)pattern[i - 1];
                    unsigned char end = (unsigned char)pattern[i + 1];
                    vulnerability_score += validate_char_range(start, end, &parser);
                }
                break;
                
            default:
                // Add character to buffer (simulate internal buffer)
                if (parser.buffer_position < sizeof(parser.buffer) - 1) {
                    parser.buffer[parser.buffer_position++] = c;
                } else {
                    vulnerability_score += 80;
                    printf("[CRITICAL] Character class buffer overflow\n");
                }
                break;
        }
        
        // Check for excessive range count
        if (parser.range_count > 100) {
            vulnerability_score += 60;
            printf("[CHARCLASS VULN] Excessive ranges: %d\n", parser.range_count);
        }
        
        // Check for excessive Unicode escapes
        if (parser.unicode_escapes > 50) {
            vulnerability_score += 50;
            printf("[CHARCLASS VULN] Excessive Unicode escapes: %d\n", 
                   parser.unicode_escapes);
        }
    }
    
    // Final validation
    if (in_charclass) {
        vulnerability_score += 40;
        printf("[CHARCLASS VULN] Unclosed character class\n");
    }
    
    if (parser.depth > 0) {
        vulnerability_score += 30;
        printf("[CHARCLASS VULN] Unbalanced character class depth: %d\n", parser.depth);
    }
    
    return vulnerability_score;
}

// Test known character class vulnerability patterns
static void test_charclass_vulnerabilities() {
    struct {
        const char* pattern;
        const char* description;
    } charclass_tests[] = {
        {"[\\x00-\\xFF]", "Full byte range"},
        {"[z-a]", "Invalid reverse range"},
        {"[[[[[nested]]]]]", "Deep nesting"},
        {"[\\p{L}\\p{N}\\p{S}\\p{M}\\p{Z}\\p{P}\\p{C}]", "Many Unicode properties"},
        {"[a-z", "Unclosed character class"},
        {"[\\xFFFFFFFFFFFFFFFF]", "Overlong hex escape"},
        {"[a-z][A-Z][0-9][!@#][\\s\\S][\\w\\W][\\d\\D]", "Multiple character classes"},
        {"[\\p{InBasicLatin}\\p{InLatin-1Supplement}\\p{InLatinExtended-A}]", "Long Unicode property names"},
        {"[^\\x00-\\x08\\x0E-\\x1F\\x7F-\\x9F]", "Complex negated class"},
        {"[a-zA-Z0-9_.-]{1000,}", "Large character class with quantifier"},
    };
    
    int num_tests = sizeof(charclass_tests) / sizeof(charclass_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting character class: %s\n", charclass_tests[i].description);
        printf("Pattern: %s\n", charclass_tests[i].pattern);
        
        int score = simulate_charclass_buffer_overflow(charclass_tests[i].pattern, 
                                                      strlen(charclass_tests[i].pattern));
        
        printf("Character class vulnerability score: %d\n", score);
        
        if (score > 100) {
            printf("[CRITICAL] High character class vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2 || size > 2000) {
        return 0;
    }
    
    char* pattern = malloc(size + 1);
    memcpy(pattern, data, size);
    pattern[size] = '\0';
    
    int vulnerability_score = simulate_charclass_buffer_overflow(pattern, size);
    
    if (vulnerability_score > 80) {
        printf("[CRITICAL] High ParseCharClass vulnerability: %d\n", vulnerability_score);
        printf("Pattern: %.*s\n", (int)size, pattern);
    }
    
    free(pattern);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing ParseCharClass vulnerability patterns...\n");
        test_charclass_vulnerabilities();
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
    
    printf("Testing ParseCharClass with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
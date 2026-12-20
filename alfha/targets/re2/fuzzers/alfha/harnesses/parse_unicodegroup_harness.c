#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Standalone harness for ParseUnicodeGroup vulnerability patterns
// Based on analysis of re2/parse.cc:1891
// Target: Input validation, Unicode property handling, invalid property names

typedef struct {
    char property_name[128];
    int property_length;
    int validation_failures;
    int lookup_failures;
    int memory_usage;
    int complexity_score;
} unicode_group_context_t;

// Simulate Unicode property name validation
static int validate_unicode_property_name(const char* prop_name, size_t len,
                                         unicode_group_context_t* ctx) {
    int vulnerability_score = 0;
    
    ctx->property_length = len;
    if (len < sizeof(ctx->property_name)) {
        memcpy(ctx->property_name, prop_name, len);
        ctx->property_name[len] = '\0';
    } else {
        vulnerability_score += 80;
        printf("[CRITICAL] Unicode property name too long: %zu characters\n", len);
        ctx->validation_failures++;
        return vulnerability_score;
    }
    
    // Check for empty property name
    if (len == 0) {
        vulnerability_score += 60;
        printf("[UNICODE VULN] Empty property name\n");
        ctx->validation_failures++;
    }
    
    // Check for extremely long property names
    if (len > 50) {
        vulnerability_score += 70;
        printf("[UNICODE VULN] Very long property name: %zu chars\n", len);
        ctx->validation_failures++;
    }
    
    // Check for invalid characters in property name
    for (size_t i = 0; i < len; i++) {
        char c = prop_name[i];
        
        // Valid characters: letters, numbers, underscore, hyphen
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-')) {
            vulnerability_score += 50;
            printf("[UNICODE VULN] Invalid character in property: '%c' (0x%02X)\n", c, (unsigned char)c);
            ctx->validation_failures++;
        }
        
        // Check for null bytes
        if (c == '\0') {
            vulnerability_score += 90;
            printf("[CRITICAL] Null byte in Unicode property name\n");
            ctx->validation_failures++;
            break;
        }
        
        // Check for control characters
        if (c < 32 && c != '\0') {
            vulnerability_score += 60;
            printf("[UNICODE VULN] Control character in property: 0x%02X\n", (unsigned char)c);
            ctx->validation_failures++;
        }
    }
    
    return vulnerability_score;
}

// Simulate Unicode property lookup complexity
static int simulate_property_lookup_complexity(const char* prop_name, size_t len,
                                              unicode_group_context_t* ctx) {
    int vulnerability_score = 0;
    
    // Estimate lookup complexity based on property name patterns
    ctx->memory_usage = len * 4; // Basic memory for property lookup
    ctx->complexity_score = len;
    
    // Known Unicode property categories that could be expensive
    struct {
        const char* prefix;
        int complexity_multiplier;
    } property_patterns[] = {
        {"In", 10},    // Block properties
        {"Is", 8},     // Category properties  
        {"gc=", 6},    // General Category
        {"sc=", 7},    // Script
        {"blk=", 9},   // Block
        {"age=", 5},   // Age
        {"bc=", 4},    // Bidi Class
        {"dt=", 4},    // Decomposition Type
        {"ea=", 3},    // East Asian Width
        {"lb=", 4},    // Line Break
        {"nt=", 3},    // Numeric Type
        {"sb=", 4},    // Sentence Break
        {"wb=", 4},    // Word Break
    };
    
    int num_patterns = sizeof(property_patterns) / sizeof(property_patterns[0]);
    
    for (int i = 0; i < num_patterns; i++) {
        if (strncmp(prop_name, property_patterns[i].prefix, 
                   strlen(property_patterns[i].prefix)) == 0) {
            ctx->complexity_score *= property_patterns[i].complexity_multiplier;
            ctx->memory_usage *= property_patterns[i].complexity_multiplier;
            
            if (ctx->complexity_score > 100) {
                vulnerability_score += 50;
                printf("[UNICODE VULN] High lookup complexity: %d\n", ctx->complexity_score);
            }
            break;
        }
    }
    
    // Check for potentially expensive block names
    if (strstr(prop_name, "Block") || strstr(prop_name, "block")) {
        vulnerability_score += 30;
        printf("[UNICODE VULN] Unicode block property detected\n");
    }
    
    // Check for script properties (can be expensive)
    if (strstr(prop_name, "Script") || strstr(prop_name, "script")) {
        vulnerability_score += 25;
        printf("[UNICODE VULN] Unicode script property detected\n");
    }
    
    // Very long property names increase lookup cost
    if (len > 20) {
        ctx->complexity_score += len;
        vulnerability_score += 40;
        printf("[UNICODE VULN] Long property increases lookup cost: %zu\n", len);
    }
    
    return vulnerability_score;
}

// Simulate property name fuzzing patterns
static int simulate_invalid_property_patterns(const char* prop_name, size_t len) {
    int vulnerability_score = 0;
    
    // Check for malformed property syntax
    if (len > 0) {
        // Properties that start with digits (usually invalid)
        if (prop_name[0] >= '0' && prop_name[0] <= '9') {
            vulnerability_score += 40;
            printf("[UNICODE VULN] Property starts with digit: %c\n", prop_name[0]);
        }
        
        // Properties that start with special characters
        if (!((prop_name[0] >= 'a' && prop_name[0] <= 'z') ||
              (prop_name[0] >= 'A' && prop_name[0] <= 'Z'))) {
            vulnerability_score += 35;
            printf("[UNICODE VULN] Property starts with special char: %c\n", prop_name[0]);
        }
        
        // Properties that end with special characters
        char last_char = prop_name[len - 1];
        if (last_char == '-' || last_char == '_' || last_char == '=') {
            vulnerability_score += 30;
            printf("[UNICODE VULN] Property ends with special char: %c\n", last_char);
        }
    }
    
    // Check for repeated characters (might indicate fuzzing)
    if (len >= 3) {
        for (size_t i = 0; i < len - 2; i++) {
            if (prop_name[i] == prop_name[i + 1] && prop_name[i + 1] == prop_name[i + 2]) {
                vulnerability_score += 25;
                printf("[UNICODE VULN] Repeated character pattern: %c%c%c\n", 
                       prop_name[i], prop_name[i + 1], prop_name[i + 2]);
                break;
            }
        }
    }
    
    // Check for suspicious Unicode property combinations
    if (strstr(prop_name, "\\") || strstr(prop_name, "/")) {
        vulnerability_score += 45;
        printf("[UNICODE VULN] Suspicious path-like characters in property\n");
    }
    
    // Check for format string patterns
    if (strstr(prop_name, "%") || strstr(prop_name, "$")) {
        vulnerability_score += 50;
        printf("[UNICODE VULN] Format string characters in property\n");
    }
    
    // Check for potential code injection patterns
    if (strstr(prop_name, ";") || strstr(prop_name, "&") || strstr(prop_name, "|")) {
        vulnerability_score += 55;
        printf("[UNICODE VULN] Command injection characters in property\n");
    }
    
    return vulnerability_score;
}

// Parse Unicode group patterns from input
static int parse_unicode_group_patterns(const char* input, size_t input_len) {
    int vulnerability_score = 0;
    
    // Look for \p{...} and \P{...} patterns
    for (size_t i = 0; i < input_len - 2; i++) {
        if (input[i] == '\\' && (input[i + 1] == 'p' || input[i + 1] == 'P')) {
            if (i + 2 < input_len && input[i + 2] == '{') {
                // Find the closing brace
                size_t prop_start = i + 3;
                size_t prop_end = prop_start;
                
                while (prop_end < input_len && input[prop_end] != '}') {
                    prop_end++;
                }
                
                if (prop_end < input_len && input[prop_end] == '}') {
                    // Found complete property
                    size_t prop_len = prop_end - prop_start;
                    const char* prop_name = input + prop_start;
                    
                    unicode_group_context_t ctx = {0};
                    
                    int validation_score = validate_unicode_property_name(prop_name, prop_len, &ctx);
                    int lookup_score = simulate_property_lookup_complexity(prop_name, prop_len, &ctx);
                    int pattern_score = simulate_invalid_property_patterns(prop_name, prop_len);
                    
                    vulnerability_score += validation_score + lookup_score + pattern_score;
                    
                    printf("Found Unicode property: \\%c{%.*s} (len=%zu, score=%d)\n",
                           input[i + 1], (int)prop_len, prop_name, prop_len,
                           validation_score + lookup_score + pattern_score);
                    
                    i = prop_end; // Skip past this property
                } else {
                    vulnerability_score += 40;
                    printf("[UNICODE VULN] Unclosed Unicode property brace\n");
                }
            }
        }
    }
    
    return vulnerability_score;
}

// Test known ParseUnicodeGroup vulnerability patterns
static void test_parse_unicodegroup_vulnerabilities() {
    struct {
        const char* pattern;
        const char* description;
    } unicode_tests[] = {
        {"\\p{L}", "Letter property"},
        {"\\p{}", "Empty property"},
        {"\\p{VeryLongPropertyNameThatExceedsReasonableLength}", "Very long property name"},
        {"\\p{Invalid@Character}", "Invalid character in property"},
        {"\\p{123}", "Numeric property name"},
        {"\\p{-starts-with-dash}", "Property starts with dash"},
        {"\\p{ends-with-dash-}", "Property ends with dash"},
        {"\\p{repeated-aaaaaa}", "Repeated characters"},
        {"\\p{path/like\\property}", "Path-like property"},
        {"\\p{format%string}", "Format string characters"},
        {"\\p{command;injection}", "Command injection pattern"},
        {"\\p{InBasicLatin}", "Unicode block property"},
        {"\\p{Script=Latin}", "Unicode script property"},
        {"\\p{gc=Letter}", "General category property"},
        {"\\p{blk=BasicLatin}", "Block property with blk prefix"},
        {"\\p{sc=Latn}", "Script property with sc prefix"},
        {"\\p{IsLatin}", "Is-style property"},
        {"\\P{^negated}", "Negated property with special char"},
        {"\\p{Unicode\\x00Null}", "Property with null byte"},
        {"\\p{Control\\x01Char}", "Property with control character"},
    };
    
    int num_tests = sizeof(unicode_tests) / sizeof(unicode_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting ParseUnicodeGroup pattern: %s\n", unicode_tests[i].description);
        printf("Pattern: %s\n", unicode_tests[i].pattern);
        
        size_t pattern_len = strlen(unicode_tests[i].pattern);
        int vulnerability_score = parse_unicode_group_patterns(unicode_tests[i].pattern, pattern_len);
        
        printf("ParseUnicodeGroup vulnerability score: %d\n", vulnerability_score);
        
        if (vulnerability_score > 100) {
            printf("[CRITICAL] High ParseUnicodeGroup vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2 || size > 1000) {
        return 0;
    }
    
    char* pattern = malloc(size + 1);
    memcpy(pattern, data, size);
    pattern[size] = '\0';
    
    int vulnerability_score = parse_unicode_group_patterns(pattern, size);
    
    if (vulnerability_score > 70) {
        printf("[CRITICAL] High ParseUnicodeGroup vulnerability: %d\n", vulnerability_score);
        printf("Pattern: %.*s\n", (int)size, pattern);
    }
    
    free(pattern);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing ParseUnicodeGroup vulnerability patterns...\n");
        test_parse_unicodegroup_vulnerabilities();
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
    
    printf("Testing ParseUnicodeGroup with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
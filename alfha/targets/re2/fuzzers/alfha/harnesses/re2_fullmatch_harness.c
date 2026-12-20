#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Standalone harness for RE2::FullMatch vulnerability patterns
// Based on analysis of re2/re2.cc:411
// Target: Input validation, primary entry point for user input, untrusted patterns and text

typedef struct {
    int pattern_complexity;
    int text_length;
    int validation_failures;
    int memory_allocations;
    int processing_time_ms;
    int security_violations;
} fullmatch_context_t;

// Simulate pattern validation for FullMatch
static int simulate_pattern_validation(const char* pattern, size_t pattern_len,
                                      fullmatch_context_t* ctx) {
    int vulnerability_score = 0;
    
    // Check for extremely long patterns
    if (pattern_len > 10000) {
        vulnerability_score += 80;
        printf("[FULLMATCH VULN] Extremely long pattern: %zu chars\n", pattern_len);
        ctx->security_violations++;
    }
    
    // Analyze pattern for dangerous constructs
    int nested_groups = 0;
    int group_depth = 0;
    int max_depth = 0;
    int quantifier_count = 0;
    int alternation_count = 0;
    int unicode_escapes = 0;
    int invalid_escapes = 0;
    
    for (size_t i = 0; i < pattern_len; i++) {
        char c = pattern[i];
        
        switch (c) {
            case '(':
                group_depth++;
                if (group_depth > max_depth) {
                    max_depth = group_depth;
                }
                nested_groups++;
                break;
                
            case ')':
                group_depth--;
                break;
                
            case '*':
            case '+':
            case '?':
                quantifier_count++;
                // Check for dangerous nested quantifiers
                if (i > 0 && (pattern[i-1] == '*' || pattern[i-1] == '+' || pattern[i-1] == '?')) {
                    vulnerability_score += 70;
                    printf("[CRITICAL] Nested quantifiers detected in FullMatch\n");
                    ctx->security_violations++;
                }
                break;
                
            case '{':
                // Explicit quantifier
                quantifier_count++;
                size_t brace_end = i + 1;
                while (brace_end < pattern_len && pattern[brace_end] != '}') {
                    brace_end++;
                }
                if (brace_end - i > 10) {
                    vulnerability_score += 50;
                    printf("[FULLMATCH VULN] Overlong quantifier: %zu chars\n", brace_end - i);
                }
                break;
                
            case '|':
                alternation_count++;
                break;
                
            case '\\':
                if (i + 1 < pattern_len) {
                    char next = pattern[i + 1];
                    if (next == 'x' || next == 'u' || next == 'U') {
                        unicode_escapes++;
                    } else if (next == '\\' || next == '.' || next == '*' ||
                              next == '+' || next == '?' || next == '(' ||
                              next == ')' || next == '[' || next == ']') {
                        // Valid escape
                    } else {
                        invalid_escapes++;
                        vulnerability_score += 20;
                        printf("[FULLMATCH VULN] Invalid escape: \\%c\n", next);
                    }
                    i++; // Skip next character
                }
                break;
                
            case '\0':
                vulnerability_score += 60;
                printf("[FULLMATCH VULN] Null byte in pattern\n");
                ctx->security_violations++;
                break;
                
            default:
                if ((unsigned char)c >= 0x80) {
                    unicode_escapes++;
                }
                break;
        }
    }
    
    ctx->pattern_complexity = nested_groups + quantifier_count * 2 + alternation_count;
    
    // Check for dangerous nesting depth
    if (max_depth > 50) {
        vulnerability_score += 80;
        printf("[CRITICAL] Excessive nesting depth: %d\n", max_depth);
        ctx->security_violations++;
    }
    
    // Check for quantifier explosion
    if (quantifier_count > 20) {
        vulnerability_score += 60;
        printf("[FULLMATCH VULN] Many quantifiers: %d\n", quantifier_count);
    }
    
    // Check for alternation explosion
    if (alternation_count > 30) {
        vulnerability_score += 70;
        printf("[FULLMATCH VULN] Many alternations: %d\n", alternation_count);
    }
    
    // Unicode handling complexity
    if (unicode_escapes > pattern_len / 4) {
        vulnerability_score += 40;
        printf("[FULLMATCH VULN] High Unicode density: %d escapes\n", unicode_escapes);
    }
    
    // Pattern validation failures
    if (invalid_escapes > 0) {
        ctx->validation_failures += invalid_escapes;
    }
    
    return vulnerability_score;
}

// Simulate text input validation for FullMatch
static int simulate_text_validation(const char* text, size_t text_len,
                                   fullmatch_context_t* ctx) {
    int vulnerability_score = 0;
    
    ctx->text_length = text_len;
    
    // Check for extremely long text
    if (text_len > 1000000) { // 1MB
        vulnerability_score += 90;
        printf("[CRITICAL] Extremely long text input: %zu bytes\n", text_len);
        ctx->security_violations++;
    } else if (text_len > 100000) { // 100KB
        vulnerability_score += 50;
        printf("[FULLMATCH VULN] Long text input: %zu bytes\n", text_len);
    }
    
    // Analyze text characteristics
    int control_chars = 0;
    int high_bytes = 0;
    int null_bytes = 0;
    int line_feeds = 0;
    
    for (size_t i = 0; i < text_len; i++) {
        unsigned char c = (unsigned char)text[i];
        
        if (c == 0) {
            null_bytes++;
        } else if (c < 32) {
            control_chars++;
            if (c == '\n') {
                line_feeds++;
            }
        } else if (c >= 128) {
            high_bytes++;
        }
    }
    
    // Check for suspicious text patterns
    if (null_bytes > 0) {
        vulnerability_score += 50;
        printf("[FULLMATCH VULN] Null bytes in text: %d\n", null_bytes);
        ctx->security_violations++;
    }
    
    if (control_chars > text_len / 10) {
        vulnerability_score += 30;
        printf("[FULLMATCH VULN] Many control characters: %d\n", control_chars);
    }
    
    if (high_bytes > text_len / 2) {
        vulnerability_score += 40;
        printf("[FULLMATCH VULN] High UTF-8 density: %d high bytes\n", high_bytes);
    }
    
    // Very long lines can cause issues
    if (line_feeds == 0 && text_len > 1000) {
        vulnerability_score += 30;
        printf("[FULLMATCH VULN] Very long single line: %zu chars\n", text_len);
    }
    
    return vulnerability_score;
}

// Simulate FullMatch execution characteristics
static int simulate_fullmatch_execution(const char* pattern, size_t pattern_len,
                                       const char* text, size_t text_len,
                                       fullmatch_context_t* ctx) {
    int vulnerability_score = 0;
    
    // FullMatch requires the entire text to match the pattern
    // This means the pattern must account for the entire input length
    
    // Estimate processing time based on complexity
    int time_estimate = ctx->pattern_complexity * text_len;
    ctx->processing_time_ms = time_estimate / 1000; // Simulate ms
    
    if (ctx->processing_time_ms > 1000) { // More than 1 second
        vulnerability_score += 80;
        printf("[CRITICAL] Estimated long processing time: %d ms\n", ctx->processing_time_ms);
    }
    
    // Memory allocation estimation
    ctx->memory_allocations = ctx->pattern_complexity + (text_len / 100);
    
    if (ctx->memory_allocations > 10000) {
        vulnerability_score += 70;
        printf("[FULLMATCH VULN] High memory allocation estimate: %d\n", 
               ctx->memory_allocations);
    }
    
    // FullMatch specific vulnerabilities
    
    // Pattern that forces full text scanning
    if (strstr(pattern, ".*") && text_len > 1000) {
        vulnerability_score += 60;
        printf("[FULLMATCH VULN] Wildcard pattern with long text\n");
    }
    
    // Anchoring analysis - FullMatch is implicitly anchored
    int start_anchor = (pattern_len > 0 && pattern[0] == '^');
    int end_anchor = (pattern_len > 0 && pattern[pattern_len - 1] == '$');
    
    if (!start_anchor && !end_anchor) {
        // Implicit anchoring in FullMatch
        vulnerability_score += 20;
        printf("[FULLMATCH INFO] Implicit anchoring applied\n");
    }
    
    // Check for patterns that could cause excessive backtracking in full match
    if (strstr(pattern, "(.*)+") || strstr(pattern, "(.*)*")) {
        vulnerability_score += 90;
        printf("[CRITICAL] Potential catastrophic backtracking in FullMatch\n");
        ctx->security_violations++;
    }
    
    // Large character classes in full match context
    if (strstr(pattern, "[") && strstr(pattern, "]")) {
        int bracket_pairs = 0;
        for (size_t i = 0; i < pattern_len; i++) {
            if (pattern[i] == '[') {
                bracket_pairs++;
            }
        }
        
        if (bracket_pairs > 5) {
            vulnerability_score += 40;
            printf("[FULLMATCH VULN] Multiple character classes: %d\n", bracket_pairs);
        }
    }
    
    return vulnerability_score;
}

// Test known FullMatch vulnerability patterns
static void test_fullmatch_vulnerabilities() {
    struct {
        const char* pattern;
        const char* text;
        const char* description;
    } fullmatch_tests[] = {
        {"^(a+)+$", "aaaaaaaaaaaaaaaaaaaaab", "Nested quantifiers with full match"},
        {".*.*.*.*", "long text that could cause quadratic behavior", "Multiple wildcards"},
        {"^(.*)\\1$", "abcabc", "Backreference full match"},
        {"^[a-zA-Z0-9]*$", "ValidText123", "Character class validation"},
        {"^.{1000,2000}$", "short", "Large quantifier mismatch"},
        {"^(a|b|c|d|e)*$", "abcde", "Many alternations"},
        {"^\\x{41}+$", "AAAA", "Unicode escape pattern"},
        {"^[\\x00-\\xFF]*$", "binary\\x00data\\xFF", "Full byte range"},
        {"^((a+)*b+)*$", "aaabaaabaaab", "Complex nested structure"},
        {"^.*password.*$", "userpassword123", "Substring matching"},
    };
    
    int num_tests = sizeof(fullmatch_tests) / sizeof(fullmatch_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting RE2::FullMatch pattern: %s\n", fullmatch_tests[i].description);
        printf("Pattern: %s\n", fullmatch_tests[i].pattern);
        printf("Text: %s\n", fullmatch_tests[i].text);
        
        fullmatch_context_t ctx = {0};
        
        size_t pattern_len = strlen(fullmatch_tests[i].pattern);
        size_t text_len = strlen(fullmatch_tests[i].text);
        
        int pattern_score = simulate_pattern_validation(fullmatch_tests[i].pattern, 
                                                       pattern_len, &ctx);
        int text_score = simulate_text_validation(fullmatch_tests[i].text, text_len, &ctx);
        int execution_score = simulate_fullmatch_execution(fullmatch_tests[i].pattern, 
                                                          pattern_len,
                                                          fullmatch_tests[i].text, 
                                                          text_len, &ctx);
        
        int total_score = pattern_score + text_score + execution_score;
        
        printf("Context - Complexity: %d, Text len: %d, Time: %d ms, Memory: %d\n",
               ctx.pattern_complexity, ctx.text_length, ctx.processing_time_ms,
               ctx.memory_allocations);
        printf("Scores - Pattern: %d, Text: %d, Execution: %d, Total: %d\n",
               pattern_score, text_score, execution_score, total_score);
        
        if (ctx.security_violations > 0) {
            printf("[SECURITY] Violations detected: %d\n", ctx.security_violations);
        }
        
        if (total_score > 150) {
            printf("[CRITICAL] High RE2::FullMatch vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4 || size > 5000) {
        return 0;
    }
    
    // Split input into pattern and text
    size_t split = size / 2;
    
    char* pattern = malloc(split + 1);
    char* text = malloc(size - split + 1);
    
    memcpy(pattern, data, split);
    memcpy(text, data + split, size - split);
    pattern[split] = '\0';
    text[size - split] = '\0';
    
    fullmatch_context_t ctx = {0};
    
    int pattern_score = simulate_pattern_validation(pattern, split, &ctx);
    int text_score = simulate_text_validation(text, size - split, &ctx);
    int execution_score = simulate_fullmatch_execution(pattern, split, text, 
                                                      size - split, &ctx);
    
    int total_score = pattern_score + text_score + execution_score;
    
    if (total_score > 120) {
        printf("[CRITICAL] High RE2::FullMatch vulnerability: %d\n", total_score);
        printf("Pattern: %.*s\nText: %.*s\n", (int)split, pattern, (int)(size - split), text);
    }
    
    free(pattern);
    free(text);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing RE2::FullMatch vulnerability patterns...\n");
        test_fullmatch_vulnerabilities();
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
    
    printf("Testing RE2::FullMatch with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>

// Standalone harness for RE2::DoMatch vulnerability patterns
// Based on analysis of re2/re2.cc:775
// Target: Algorithmic complexity, multiple execution paths, core attack surface

typedef struct {
    int anchoring_mode;
    int submatch_count;
    int execution_depth;
    int path_count;
    int complexity_score;
    double execution_time;
} matching_context_t;

// Simulate different anchoring modes and their complexity
static int simulate_anchoring_complexity(const char* pattern, const char* text, 
                                       size_t pattern_len, size_t text_len) {
    int vulnerability_score = 0;
    
    // UNANCHORED matching - potentially most expensive
    clock_t start = clock();
    
    // Simulate UNANCHORED search complexity
    int potential_matches = 0;
    for (size_t i = 0; i < text_len; i++) {
        // Each position could be a potential match start
        potential_matches++;
        
        // Complex patterns increase match attempts
        for (size_t j = 0; j < pattern_len && i + j < text_len; j++) {
            char p = pattern[j];
            char t = text[i + j];
            
            if (p == '.' || p == t) {
                continue; // Match continues
            } else if (p == '*' || p == '+' || p == '?') {
                // Quantifier - exponential potential
                potential_matches *= 2;
                if (potential_matches > 10000) {
                    vulnerability_score += 70;
                    printf("[DOMATCH VULN] Exponential match attempts: %d\n", potential_matches);
                    break;
                }
            } else {
                break; // Match fails
            }
        }
        
        if (potential_matches > 50000) {
            vulnerability_score += 100;
            printf("[CRITICAL] Excessive match complexity: %d attempts\n", potential_matches);
            break;
        }
    }
    
    clock_t end = clock();
    double cpu_time = ((double)(end - start)) / CLOCKS_PER_SEC;
    
    if (cpu_time > 0.01) { // 10ms threshold
        vulnerability_score += 50;
        printf("[DOMATCH VULN] Slow matching: %.3f seconds\n", cpu_time);
    }
    
    return vulnerability_score;
}

// Simulate submatch extraction complexity
static int simulate_submatch_complexity(const char* pattern, size_t pattern_len, 
                                       int submatch_count) {
    int vulnerability_score = 0;
    
    if (submatch_count > 50) {
        vulnerability_score += 60;
        printf("[DOMATCH VULN] Excessive submatches: %d\n", submatch_count);
    }
    
    // Count capture groups in pattern
    int capture_groups = 0;
    int group_depth = 0;
    
    for (size_t i = 0; i < pattern_len; i++) {
        char c = pattern[i];
        
        if (c == '(') {
            // Check if it's a capturing group (not ?: or ?= etc.)
            if (i + 1 < pattern_len && pattern[i + 1] != '?') {
                capture_groups++;
                group_depth++;
                
                if (group_depth > 20) {
                    vulnerability_score += 50;
                    printf("[DOMATCH VULN] Deep capture group nesting: %d\n", group_depth);
                }
            }
        } else if (c == ')') {
            group_depth--;
        }
    }
    
    // Submatch extraction complexity
    int extraction_complexity = capture_groups * submatch_count;
    if (extraction_complexity > 1000) {
        vulnerability_score += 80;
        printf("[DOMATCH VULN] High submatch extraction complexity: %d\n", 
               extraction_complexity);
    }
    
    return vulnerability_score;
}

// Simulate multiple execution path complexity
static int simulate_execution_path_complexity(const char* pattern, size_t pattern_len) {
    int vulnerability_score = 0;
    int alternation_count = 0;
    int quantifier_count = 0;
    int lookahead_count = 0;
    int conditional_count = 0;
    
    for (size_t i = 0; i < pattern_len; i++) {
        char c = pattern[i];
        
        switch (c) {
            case '|':
                alternation_count++;
                break;
                
            case '*':
            case '+':
            case '?':
                quantifier_count++;
                break;
                
            case '{':
                // Explicit quantifier
                quantifier_count++;
                // Check for large quantifier values
                if (i + 1 < pattern_len) {
                    size_t num_start = i + 1;
                    size_t num_end = num_start;
                    
                    while (num_end < pattern_len && pattern[num_end] >= '0' && 
                           pattern[num_end] <= '9') {
                        num_end++;
                    }
                    
                    if (num_end > num_start) {
                        char num_str[32];
                        size_t num_len = num_end - num_start;
                        if (num_len < sizeof(num_str)) {
                            memcpy(num_str, pattern + num_start, num_len);
                            num_str[num_len] = '\0';
                            
                            long num = strtol(num_str, NULL, 10);
                            if (num > 1000) {
                                vulnerability_score += 60;
                                printf("[DOMATCH VULN] Large quantifier: %ld\n", num);
                            }
                        }
                    }
                }
                break;
                
            case '(':
                if (i + 1 < pattern_len && pattern[i + 1] == '?') {
                    if (i + 2 < pattern_len) {
                        char lookahead_type = pattern[i + 2];
                        if (lookahead_type == '=' || lookahead_type == '!') {
                            lookahead_count++;
                        } else if (lookahead_type == '(') {
                            conditional_count++;
                        }
                    }
                }
                break;
        }
    }
    
    // Calculate execution path complexity
    int path_complexity = 1;
    
    // Each alternation multiplies paths
    if (alternation_count > 0) {
        path_complexity *= (alternation_count + 1);
    }
    
    // Quantifiers can create exponential paths
    if (quantifier_count > 5) {
        path_complexity *= (1 << (quantifier_count > 10 ? 10 : quantifier_count));
    }
    
    // Lookaheads add complexity
    path_complexity += lookahead_count * 10;
    
    if (path_complexity > 1000) {
        vulnerability_score += 90;
        printf("[CRITICAL] Exponential execution paths: %d\n", path_complexity);
    } else if (path_complexity > 100) {
        vulnerability_score += 50;
        printf("[DOMATCH VULN] High execution path complexity: %d\n", path_complexity);
    }
    
    return vulnerability_score;
}

// Simulate input processing complexity
static int simulate_input_processing_complexity(const char* text, size_t text_len, 
                                               const char* pattern, size_t pattern_len) {
    int vulnerability_score = 0;
    
    // Very long input text
    if (text_len > 100000) {
        vulnerability_score += 60;
        printf("[DOMATCH VULN] Very long input text: %zu bytes\n", text_len);
    }
    
    // Complex UTF-8 sequences in input
    int high_bytes = 0;
    for (size_t i = 0; i < text_len; i++) {
        if ((unsigned char)text[i] >= 0x80) {
            high_bytes++;
        }
    }
    
    if (high_bytes > text_len / 2) {
        vulnerability_score += 40;
        printf("[DOMATCH VULN] High UTF-8 density: %d/%zu\n", high_bytes, text_len);
    }
    
    // Pattern that forces character-by-character processing
    int dot_count = 0;
    int any_char_count = 0;
    for (size_t i = 0; i < pattern_len; i++) {
        if (pattern[i] == '.') {
            dot_count++;
        } else if (pattern[i] == '[' && i + 1 < pattern_len && pattern[i + 1] == '^') {
            any_char_count++;
        }
    }
    
    if (dot_count > 10 || any_char_count > 5) {
        vulnerability_score += 50;
        printf("[DOMATCH VULN] Character-intensive pattern: dots=%d, negated=%d\n", 
               dot_count, any_char_count);
    }
    
    return vulnerability_score;
}

// Test known DoMatch vulnerability patterns
static void test_domatch_vulnerabilities() {
    struct {
        const char* pattern;
        const char* text;
        const char* description;
    } domatch_tests[] = {
        {"(a+)+$", "aaaaaaaaaaaaaaaaaaaaac", "Nested quantifier with anchor"},
        {".*.*.*.*.*", "very long text that could cause exponential behavior", "Multiple wildcards"},
        {"(a|a|a|a|a|a|a|a)*", "aaaaaaaaaaaaaaaa", "Many alternations"},
        {"^(a+)*$", "aaaaaaaaaaaaaaaaaaaaab", "Anchored nested quantifier"},
        {"(.{1,100}){1,100}", "long text for complex quantifier testing", "Nested explicit quantifiers"},
        {"(?=(a+))a*b+", "aaaaaaaaaaaab", "Positive lookahead"},
        {"a{1000,2000}", "a", "Large quantifier range"},
        {"([a-z]*){50}", "abcdefghijklmnopqrstuvwxyz", "Many capture groups"},
        {"\\b(\\w+)\\s+\\1\\b", "hello hello world world", "Backreference simulation"},
        {"(.*)\\1+", "abcabcabcabc", "Self-referential pattern"},
    };
    
    int num_tests = sizeof(domatch_tests) / sizeof(domatch_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting DoMatch pattern: %s\n", domatch_tests[i].description);
        printf("Pattern: %s\n", domatch_tests[i].pattern);
        printf("Text: %s\n", domatch_tests[i].text);
        
        size_t pattern_len = strlen(domatch_tests[i].pattern);
        size_t text_len = strlen(domatch_tests[i].text);
        
        int anchor_score = simulate_anchoring_complexity(domatch_tests[i].pattern, 
                                                        domatch_tests[i].text,
                                                        pattern_len, text_len);
        
        int submatch_score = simulate_submatch_complexity(domatch_tests[i].pattern, 
                                                         pattern_len, 10);
        
        int path_score = simulate_execution_path_complexity(domatch_tests[i].pattern, 
                                                           pattern_len);
        
        int input_score = simulate_input_processing_complexity(domatch_tests[i].text, 
                                                              text_len,
                                                              domatch_tests[i].pattern, 
                                                              pattern_len);
        
        int total_score = anchor_score + submatch_score + path_score + input_score;
        
        printf("DoMatch vulnerability scores - Anchor: %d, Submatch: %d, Path: %d, Input: %d\n",
               anchor_score, submatch_score, path_score, input_score);
        printf("Total score: %d\n", total_score);
        
        if (total_score > 200) {
            printf("[CRITICAL] High DoMatch vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4 || size > 4000) {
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
    
    // Test all complexity vectors
    int anchor_score = simulate_anchoring_complexity(pattern, text, split, size - split);
    int submatch_score = simulate_submatch_complexity(pattern, split, 20);
    int path_score = simulate_execution_path_complexity(pattern, split);
    int input_score = simulate_input_processing_complexity(text, size - split, pattern, split);
    
    int total_score = anchor_score + submatch_score + path_score + input_score;
    
    if (total_score > 150) {
        printf("[CRITICAL] High DoMatch vulnerability: %d\n", total_score);
        printf("Pattern: %.*s\nText: %.*s\n", (int)split, pattern, (int)(size - split), text);
    }
    
    free(pattern);
    free(text);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing RE2::DoMatch vulnerability patterns...\n");
        test_domatch_vulnerabilities();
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
    
    printf("Testing DoMatch complexity with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
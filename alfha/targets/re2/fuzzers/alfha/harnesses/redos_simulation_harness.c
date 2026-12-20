#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>

// Standalone ReDoS (Regular expression Denial of Service) vulnerability detector
// Based on analysis of PushRepetition and regex complexity patterns
// Target: Exponential backtracking, catastrophic complexity

typedef struct {
    int nested_quantifiers;
    int alternation_branches;
    int repetition_depth;
    int backtrack_potential;
    double complexity_score;
} redos_metrics_t;

// Analyze pattern for ReDoS vulnerability patterns
static redos_metrics_t analyze_redos_patterns(const char* pattern, size_t len) {
    redos_metrics_t metrics = {0};
    
    int paren_depth = 0;
    int bracket_depth = 0;
    int in_quantifier = 0;
    int consecutive_quantifiers = 0;
    
    for (size_t i = 0; i < len; i++) {
        char c = pattern[i];
        char next = (i + 1 < len) ? pattern[i + 1] : 0;
        
        switch (c) {
            case '(':
                paren_depth++;
                break;
                
            case ')':
                paren_depth--;
                // Check for quantifier after group
                if (next == '*' || next == '+' || next == '?' || next == '{') {
                    metrics.nested_quantifiers++;
                    if (paren_depth > 0) {
                        metrics.repetition_depth = paren_depth;
                    }
                }
                break;
                
            case '*':
            case '+':
            case '?':
                consecutive_quantifiers++;
                if (consecutive_quantifiers > 1) {
                    metrics.backtrack_potential += 50; // (a+)+ pattern
                }
                break;
                
            case '{':
                in_quantifier = 1;
                break;
                
            case '}':
                if (in_quantifier) {
                    metrics.nested_quantifiers++;
                    in_quantifier = 0;
                }
                break;
                
            case '|':
                metrics.alternation_branches++;
                // Check for (a|a) patterns that cause exponential behavior
                if (i > 2 && i < len - 2) {
                    if (pattern[i-1] == pattern[i+1]) {
                        metrics.backtrack_potential += 30;
                    }
                }
                break;
                
            default:
                consecutive_quantifiers = 0;
                break;
        }
    }
    
    // Calculate complexity score
    metrics.complexity_score = 
        metrics.nested_quantifiers * 10.0 +
        metrics.alternation_branches * 5.0 +
        metrics.repetition_depth * 15.0 +
        metrics.backtrack_potential * 2.0;
        
    return metrics;
}

// Simulate exponential backtracking behavior
static int simulate_backtracking(const char* pattern, size_t pattern_len, 
                                const char* text, size_t text_len) {
    clock_t start = clock();
    int operations = 0;
    int max_operations = 1000000; // Limit to prevent actual DoS
    
    // Simplified backtracking simulation
    // Focus on patterns like (a+)+, (a|a)*, etc.
    
    // Look for nested quantifier patterns
    for (size_t i = 0; i < pattern_len - 3; i++) {
        if (pattern[i] == '(' && 
            (pattern[i+2] == '+' || pattern[i+2] == '*') &&
            (pattern[i+3] == '+' || pattern[i+3] == '*')) {
            
            // Found nested quantifier - simulate exponential behavior
            char base_char = pattern[i+1];
            int matching_chars = 0;
            
            // Count matching characters in text
            for (size_t j = 0; j < text_len; j++) {
                if (text[j] == base_char) {
                    matching_chars++;
                }
            }
            
            // Exponential complexity simulation
            if (matching_chars > 10) {
                operations = 1 << (matching_chars > 20 ? 20 : matching_chars);
                printf("[REDOS] Exponential backtracking detected: %d operations for %d chars\n", 
                       operations, matching_chars);
                return operations;
            }
        }
    }
    
    // Simulate alternation explosion (a|a)*
    int alternation_count = 0;
    for (size_t i = 0; i < pattern_len; i++) {
        if (pattern[i] == '|') {
            alternation_count++;
        }
    }
    
    if (alternation_count > 5) {
        operations = alternation_count * text_len * text_len;
        printf("[REDOS] Alternation explosion: %d alternations, %d operations\n", 
               alternation_count, operations);
    }
    
    clock_t end = clock();
    double cpu_time = ((double)(end - start)) / CLOCKS_PER_SEC;
    
    if (cpu_time > 0.1) { // More than 100ms
        printf("[REDOS] Slow regex detected: %.3f seconds\n", cpu_time);
        return 1000000; // High complexity score
    }
    
    return operations;
}

// Test known ReDoS patterns
static void test_known_redos_patterns() {
    struct {
        const char* pattern;
        const char* pathological_input;
        const char* description;
    } redos_tests[] = {
        {"(a+)+b", "aaaaaaaaaaaaaaaaaaaaac", "Nested quantifier"},
        {"(a|a)*b", "aaaaaaaaaaaaaaaaaaaaac", "Alternation explosion"},
        {"a*a*a*a*a*b", "aaaaaaaaaaaaaaaaac", "Multiple quantifiers"},
        {"(a+)*b", "aaaaaaaaaaaaaaaaaaaaac", "Repeated group"},
        {"(.*)*b", "aaaaaaaaaaaaaaaaaaaaac", "Nested wildcards"},
        {"([a-z]*)*b", "abcdefghijklmnopqrstuvwxyzc", "Character class repetition"}
    };
    
    int num_tests = sizeof(redos_tests) / sizeof(redos_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting ReDoS pattern: %s\n", redos_tests[i].description);
        printf("Pattern: %s\n", redos_tests[i].pattern);
        printf("Input: %s\n", redos_tests[i].pathological_input);
        
        redos_metrics_t metrics = analyze_redos_patterns(
            redos_tests[i].pattern, 
            strlen(redos_tests[i].pattern)
        );
        
        printf("Complexity score: %.2f\n", metrics.complexity_score);
        
        int operations = simulate_backtracking(
            redos_tests[i].pattern, strlen(redos_tests[i].pattern),
            redos_tests[i].pathological_input, strlen(redos_tests[i].pathological_input)
        );
        
        if (operations > 100000) {
            printf("[CRITICAL] High ReDoS risk detected!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 3 || size > 10000) {
        return 0;
    }
    
    // Split input into pattern and test text
    size_t pattern_len = size / 2;
    size_t text_len = size - pattern_len;
    
    char* pattern = malloc(pattern_len + 1);
    char* text = malloc(text_len + 1);
    
    memcpy(pattern, data, pattern_len);
    memcpy(text, data + pattern_len, text_len);
    pattern[pattern_len] = '\0';
    text[text_len] = '\0';
    
    // Analyze for ReDoS patterns
    redos_metrics_t metrics = analyze_redos_patterns(pattern, pattern_len);
    
    if (metrics.complexity_score > 50.0) {
        printf("[WARNING] High complexity pattern detected: %.2f\n", metrics.complexity_score);
        
        // Simulate backtracking behavior
        int operations = simulate_backtracking(pattern, pattern_len, text, text_len);
        
        if (operations > 50000) {
            printf("[CRITICAL] Potential ReDoS vulnerability: %d operations\n", operations);
        }
    }
    
    free(pattern);
    free(text);
    
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing known ReDoS patterns...\n");
        test_known_redos_patterns();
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
    
    printf("Testing file: %s (size: %ld) for ReDoS patterns...\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
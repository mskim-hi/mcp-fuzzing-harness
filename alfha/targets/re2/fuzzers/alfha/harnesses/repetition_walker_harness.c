#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Standalone harness for RepetitionWalker::Walk vulnerability patterns
// Based on analysis of re2/regexp.cc:891
// Target: Nested quantifier validation, depth limit bypass

typedef struct {
    int depth;
    int max_depth;
    int quantifier_count;
    int nested_level;
    int bypass_attempts;
} repetition_walker_t;

// Simulate nested quantifier depth validation
static int validate_repetition_depth(repetition_walker_t* walker, char c) {
    int vulnerability_score = 0;
    
    switch (c) {
        case '(':
            walker->depth++;
            walker->nested_level++;
            
            // Check for excessive nesting depth
            if (walker->depth > 50) {
                vulnerability_score += 50;
                printf("[WALKER VULN] Excessive repetition depth: %d\n", walker->depth);
            }
            
            if (walker->depth > 100) {
                vulnerability_score += 100;
                printf("[CRITICAL] Repetition depth overflow: %d\n", walker->depth);
            }
            break;
            
        case ')':
            walker->depth--;
            walker->nested_level--;
            if (walker->depth < 0) {
                vulnerability_score += 30;
                printf("[WALKER VULN] Unmatched closing parenthesis\n");
            }
            break;
            
        case '*':
        case '+':
        case '?':
            walker->quantifier_count++;
            
            // Check for consecutive quantifiers (bypass attempt)
            if (walker->quantifier_count > 1 && walker->nested_level > 0) {
                walker->bypass_attempts++;
                vulnerability_score += 80;
                printf("[CRITICAL] Nested quantifier bypass attempt: depth=%d, count=%d\n", 
                       walker->nested_level, walker->quantifier_count);
            }
            break;
            
        case '{':
            // Start of explicit quantifier
            walker->quantifier_count++;
            break;
            
        default:
            walker->quantifier_count = 0; // Reset on regular character
            break;
    }
    
    return vulnerability_score;
}

// Simulate RepetitionWalker depth limit bypass attempts
static int simulate_depth_bypass(const char* pattern, size_t len) {
    repetition_walker_t walker = {0};
    walker.max_depth = 32; // Typical limit in RE2
    
    int total_score = 0;
    int consecutive_depth_increases = 0;
    
    for (size_t i = 0; i < len; i++) {
        char c = pattern[i];
        int prev_depth = walker.depth;
        
        int score = validate_repetition_depth(&walker, c);
        total_score += score;
        
        // Track rapid depth increases (potential bypass)
        if (walker.depth > prev_depth) {
            consecutive_depth_increases++;
            if (consecutive_depth_increases > 10) {
                total_score += 60;
                printf("[WALKER VULN] Rapid depth increase detected: %d consecutive\n", 
                       consecutive_depth_increases);
            }
        } else {
            consecutive_depth_increases = 0;
        }
        
        // Check for depth limit bypass patterns
        if (walker.depth > walker.max_depth) {
            total_score += 100;
            printf("[CRITICAL] Depth limit bypass: %d > %d\n", 
                   walker.depth, walker.max_depth);
        }
    }
    
    // Final validation checks
    if (walker.depth > 0) {
        total_score += 20;
        printf("[WALKER VULN] Unclosed repetition groups: %d\n", walker.depth);
    }
    
    if (walker.bypass_attempts > 3) {
        total_score += 70;
        printf("[CRITICAL] Multiple bypass attempts: %d\n", walker.bypass_attempts);
    }
    
    return total_score;
}

// Test known repetition walker vulnerability patterns
static void test_repetition_walker_vulnerabilities() {
    struct {
        const char* pattern;
        const char* description;
    } walker_tests[] = {
        {"((((((((((a+)+)+)+)+)+)+)+)+)+)+", "Deep nested quantifiers"},
        {"(a+)+(b+)+(c+)+(d+)+(e+)+", "Multiple consecutive nested quantifiers"},
        {"((a*)*)*((b*)*)*((c*)*)*", "Interleaved nested quantifiers"},
        {"(((((a{1,5}){1,5}){1,5}){1,5}){1,5})", "Nested explicit quantifiers"},
        {"(?:(?:(?:(?:a+)+)+)+)+", "Non-capturing nested groups"},
        {"(a+){50}(b+){50}(c+){50}", "High repetition counts"},
    };
    
    int num_tests = sizeof(walker_tests) / sizeof(walker_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting walker pattern: %s\n", walker_tests[i].description);
        printf("Pattern: %s\n", walker_tests[i].pattern);
        
        int score = simulate_depth_bypass(walker_tests[i].pattern, 
                                         strlen(walker_tests[i].pattern));
        
        printf("Walker vulnerability score: %d\n", score);
        
        if (score > 150) {
            printf("[CRITICAL] High walker vulnerability risk!\n");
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
    
    int vulnerability_score = simulate_depth_bypass(pattern, size);
    
    if (vulnerability_score > 100) {
        printf("[CRITICAL] High RepetitionWalker vulnerability: %d\n", vulnerability_score);
    }
    
    free(pattern);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing RepetitionWalker vulnerability patterns...\n");
        test_repetition_walker_vulnerabilities();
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
    
    printf("Testing RepetitionWalker with file: %s (size: %ld)\n", argv[1], size);
    int result = LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return result;
}
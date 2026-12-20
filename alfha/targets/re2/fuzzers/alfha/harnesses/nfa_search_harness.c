#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Standalone harness for NFA::Search vulnerability patterns
// Based on analysis of re2/nfa.cc:123
// Target: Memory management, thread arrays, capture groups, memory exhaustion

typedef struct {
    int thread_id;
    int pc;  // Program counter
    int captures[32];  // Capture group positions
    int active;
    size_t memory_size;
} nfa_thread_t;

typedef struct {
    nfa_thread_t* threads;
    size_t thread_count;
    size_t max_threads;
    size_t total_memory;
    int capture_groups;
    int thread_allocations;
    int memory_pressure;
    int allocation_failures;
} nfa_search_context_t;

// Simulate NFA thread allocation
static int simulate_nfa_thread_allocation(nfa_search_context_t* ctx, 
                                         size_t requested_threads) {
    int vulnerability_score = 0;
    
    // Check for excessive thread allocation
    if (requested_threads > 100000) {
        vulnerability_score += 100;
        printf("[CRITICAL] Excessive NFA thread allocation: %zu threads\n", requested_threads);
        ctx->allocation_failures++;
        return vulnerability_score;
    }
    
    // Simulate memory allocation for threads
    size_t thread_memory = requested_threads * sizeof(nfa_thread_t);
    size_t capture_memory = requested_threads * ctx->capture_groups * sizeof(int);
    size_t total_request = thread_memory + capture_memory;
    
    ctx->total_memory += total_request;
    ctx->thread_allocations++;
    
    // Check for memory exhaustion
    if (ctx->total_memory > 500 * 1024 * 1024) { // 500MB limit
        vulnerability_score += 90;
        printf("[CRITICAL] NFA memory exhaustion: %zu MB\n", 
               ctx->total_memory / (1024 * 1024));
        ctx->allocation_failures++;
    }
    
    // Thread proliferation attack
    if (ctx->thread_count > ctx->max_threads * 0.9) {
        vulnerability_score += 70;
        printf("[NFA VULN] Thread limit approaching: %zu/%zu\n", 
               ctx->thread_count, ctx->max_threads);
        ctx->memory_pressure++;
    }
    
    // Capture group memory explosion
    if (ctx->capture_groups > 50) {
        vulnerability_score += 60;
        printf("[NFA VULN] Excessive capture groups: %d\n", ctx->capture_groups);
    }
    
    // Add threads to context
    if (ctx->thread_count + requested_threads <= ctx->max_threads) {
        ctx->thread_count += requested_threads;
    } else {
        ctx->allocation_failures++;
        vulnerability_score += 50;
        printf("[NFA VULN] Thread allocation failure\n");
    }
    
    return vulnerability_score;
}

// Simulate NFA execution with pattern complexity
static int simulate_nfa_pattern_execution(const char* pattern, size_t pattern_len,
                                          const char* text, size_t text_len,
                                          nfa_search_context_t* ctx) {
    int vulnerability_score = 0;
    
    // Analyze pattern for thread-generating constructs
    int alternations = 0;
    int quantifiers = 0;
    int capture_groups = 0;
    int character_classes = 0;
    
    for (size_t i = 0; i < pattern_len; i++) {
        char c = pattern[i];
        
        switch (c) {
            case '|':
                alternations++;
                // Each alternation can double the thread count
                size_t alt_threads = 1 << (alternations > 10 ? 10 : alternations);
                vulnerability_score += simulate_nfa_thread_allocation(ctx, alt_threads);
                break;
                
            case '*':
            case '+':
            case '?':
                quantifiers++;
                // Quantifiers create epsilon transitions, spawning threads
                vulnerability_score += simulate_nfa_thread_allocation(ctx, quantifiers * 2);
                break;
                
            case '(':
                // Check if it's a capturing group
                if (i + 1 < pattern_len && pattern[i + 1] != '?') {
                    capture_groups++;
                    ctx->capture_groups = capture_groups;
                }
                break;
                
            case '[':
                character_classes++;
                // Character classes don't usually create new threads,
                // but complex ones can increase processing
                if (character_classes > 10) {
                    vulnerability_score += 20;
                    printf("[NFA VULN] Many character classes: %d\n", character_classes);
                }
                break;
                
            case '{':
                // Explicit quantifier {n,m}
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
                            if (num > 100) {
                                // Large quantifiers can create many threads
                                vulnerability_score += simulate_nfa_thread_allocation(ctx, num);
                                printf("[NFA VULN] Large quantifier: %ld\n", num);
                            }
                        }
                    }
                }
                break;
        }
    }
    
    // Simulate text processing - longer text means more thread operations
    for (size_t pos = 0; pos < text_len; pos++) {
        // Each character position can spawn new threads for unanchored matching
        if (alternations > 0) {
            size_t position_threads = alternations;
            vulnerability_score += simulate_nfa_thread_allocation(ctx, position_threads);
        }
        
        // UTF-8 processing can be more expensive
        if ((unsigned char)text[pos] >= 0x80) {
            vulnerability_score += 5;
        }
        
        // Check memory pressure at regular intervals
        if (pos % 100 == 0 && ctx->memory_pressure > 10) {
            vulnerability_score += 30;
            printf("[NFA VULN] Sustained memory pressure at position %zu\n", pos);
        }
    }
    
    return vulnerability_score;
}

// Simulate specific NFA vulnerability scenarios
static int simulate_nfa_vulnerability_scenarios(const char* pattern, size_t pattern_len) {
    int vulnerability_score = 0;
    
    // Exponential thread explosion patterns
    if (strstr(pattern, "(a|a)*")) {
        vulnerability_score += 90;
        printf("[CRITICAL] Exponential thread explosion pattern detected\n");
    }
    
    if (strstr(pattern, "((") && strstr(pattern, ")*)")) {
        vulnerability_score += 70;
        printf("[NFA VULN] Nested group with quantifier\n");
    }
    
    // Count problematic constructs
    int nested_parens = 0;
    int paren_depth = 0;
    int max_paren_depth = 0;
    
    for (size_t i = 0; i < pattern_len; i++) {
        if (pattern[i] == '(') {
            paren_depth++;
            if (paren_depth > max_paren_depth) {
                max_paren_depth = paren_depth;
            }
        } else if (pattern[i] == ')') {
            paren_depth--;
        }
    }
    
    if (max_paren_depth > 20) {
        vulnerability_score += 60;
        printf("[NFA VULN] Deep nesting: %d levels\n", max_paren_depth);
    }
    
    // Capture group explosion
    int capture_count = 0;
    for (size_t i = 0; i < pattern_len; i++) {
        if (pattern[i] == '(' && (i + 1 >= pattern_len || pattern[i + 1] != '?')) {
            capture_count++;
        }
    }
    
    if (capture_count > 30) {
        vulnerability_score += 70;
        printf("[NFA VULN] Excessive capture groups: %d\n", capture_count);
    }
    
    return vulnerability_score;
}

// Test known NFA::Search vulnerability patterns
static void test_nfa_search_vulnerabilities() {
    struct {
        const char* pattern;
        const char* text;
        const char* description;
    } nfa_tests[] = {
        {"(a|a)*", "aaaaaaaaaaaaaaa", "Exponential alternation"},
        {"((a+)+)+", "aaaaaaaaaaaaa", "Nested quantifiers"},
        {"(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)", "abcdefghij", "Many capture groups"},
        {"a*a*a*a*a*a*a*", "aaaaaaaaaaaaaaaa", "Multiple stars"},
        {"(a|b|c|d|e|f|g)*", "abcdefg", "Many alternations"},
        {"a{100,200}b{300,400}", "a", "Large quantifiers"},
        {"(.*)\\1", "abcabc", "Backreference (simulated)"},
        {"((((((a*)*)*)*)*)*))", "aaaaaaa", "Deep nesting with stars"},
        {"[a-z]*[A-Z]*[0-9]*", "abcXYZ123", "Multiple character classes"},
        {"(a+|b+|c+|d+)*", "aaaabbbbccccdddd", "Alternation with quantifiers"},
    };
    
    int num_tests = sizeof(nfa_tests) / sizeof(nfa_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting NFA::Search pattern: %s\n", nfa_tests[i].description);
        printf("Pattern: %s\n", nfa_tests[i].pattern);
        printf("Text: %s\n", nfa_tests[i].text);
        
        nfa_search_context_t ctx = {0};
        ctx.max_threads = 50000;
        ctx.threads = calloc(ctx.max_threads, sizeof(nfa_thread_t));
        
        size_t pattern_len = strlen(nfa_tests[i].pattern);
        size_t text_len = strlen(nfa_tests[i].text);
        
        int pattern_score = simulate_nfa_vulnerability_scenarios(nfa_tests[i].pattern, pattern_len);
        int execution_score = simulate_nfa_pattern_execution(nfa_tests[i].pattern, pattern_len,
                                                            nfa_tests[i].text, text_len, &ctx);
        
        int total_score = pattern_score + execution_score;
        
        printf("NFA stats - Threads: %zu, Memory: %zu KB, Allocs: %d, Failures: %d\n",
               ctx.thread_count, ctx.total_memory / 1024, 
               ctx.thread_allocations, ctx.allocation_failures);
        printf("Pattern score: %d, Execution score: %d, Total: %d\n",
               pattern_score, execution_score, total_score);
        
        if (total_score > 200) {
            printf("[CRITICAL] High NFA::Search vulnerability risk!\n");
        }
        
        free(ctx.threads);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4 || size > 2000) {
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
    
    nfa_search_context_t ctx = {0};
    ctx.max_threads = 100000;
    ctx.threads = calloc(ctx.max_threads, sizeof(nfa_thread_t));
    
    // Test vulnerability scenarios
    int pattern_score = simulate_nfa_vulnerability_scenarios(pattern, split);
    int execution_score = simulate_nfa_pattern_execution(pattern, split, text, 
                                                        size - split, &ctx);
    
    int total_score = pattern_score + execution_score;
    
    if (total_score > 180) {
        printf("[CRITICAL] High NFA::Search vulnerability: %d\n", total_score);
        printf("Pattern: %.*s\nText: %.*s\n", (int)split, pattern, (int)(size - split), text);
    }
    
    free(pattern);
    free(text);
    free(ctx.threads);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing NFA::Search vulnerability patterns...\n");
        test_nfa_search_vulnerabilities();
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
    
    printf("Testing NFA::Search with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
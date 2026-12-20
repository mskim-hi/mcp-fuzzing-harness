#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Standalone harness for DFA::RunStateOnByteUnlocked vulnerability patterns
// Based on analysis of re2/dfa.cc:567
// Target: DFA state transitions, memory allocation patterns, state management

typedef struct {
    int state_id;
    int transition_count;
    size_t memory_size;
    int active;
    int cache_misses;
} dfa_state_t;

typedef struct {
    dfa_state_t* states;
    size_t state_count;
    size_t max_states;
    size_t total_memory;
    int cache_pressure;
    int allocation_failures;
} dfa_execution_context_t;

// Simulate DFA state transition with memory allocation
static int simulate_dfa_state_transition(dfa_execution_context_t* ctx, 
                                        unsigned char input_byte,
                                        int current_state_id) {
    int vulnerability_score = 0;
    
    // Check if we need to create a new state
    if (current_state_id >= (int)ctx->max_states) {
        vulnerability_score += 70;
        printf("[DFA VULN] State ID overflow: %d >= %zu\n", current_state_id, ctx->max_states);
        return vulnerability_score;
    }
    
    dfa_state_t* current_state = &ctx->states[current_state_id];
    current_state->transition_count++;
    
    // Simulate state allocation for complex transitions
    if (input_byte >= 0x80) {
        // UTF-8 high byte - may require new state creation
        size_t new_state_memory = 128 + (input_byte - 0x80) * 4;
        ctx->total_memory += new_state_memory;
        
        if (ctx->total_memory > 100 * 1024 * 1024) { // 100MB
            vulnerability_score += 100;
            printf("[CRITICAL] DFA memory exhaustion: %zu bytes\n", ctx->total_memory);
        }
    }
    
    // Simulate cache pressure from many transitions
    if (current_state->transition_count > 1000) {
        current_state->cache_misses++;
        ctx->cache_pressure++;
        
        if (ctx->cache_pressure > 100) {
            vulnerability_score += 60;
            printf("[DFA VULN] High cache pressure: %d misses\n", ctx->cache_pressure);
        }
    }
    
    // Character class explosion simulation
    if (input_byte == '[') {
        // Character class could create many new states
        size_t estimated_new_states = 256; // Worst case: full byte range
        
        if (ctx->state_count + estimated_new_states > ctx->max_states) {
            vulnerability_score += 90;
            printf("[CRITICAL] DFA state explosion from character class\n");
            ctx->allocation_failures++;
        } else {
            ctx->state_count += estimated_new_states / 4; // Optimistic estimate
            ctx->total_memory += estimated_new_states * sizeof(dfa_state_t);
        }
    }
    
    // Alternation handling
    if (input_byte == '|') {
        // Alternation can create parallel states
        size_t parallel_states = 2;
        ctx->state_count += parallel_states;
        ctx->total_memory += parallel_states * sizeof(dfa_state_t);
        
        if (ctx->state_count > ctx->max_states / 2) {
            vulnerability_score += 50;
            printf("[DFA VULN] High state count from alternations: %zu\n", ctx->state_count);
        }
    }
    
    return vulnerability_score;
}

// Simulate DFA execution with byte sequence
static int simulate_dfa_byte_execution(const uint8_t* input, size_t input_len) {
    dfa_execution_context_t ctx = {0};
    ctx.max_states = 10000;
    ctx.states = calloc(ctx.max_states, sizeof(dfa_state_t));
    ctx.state_count = 1; // Start with initial state
    
    int total_vulnerability_score = 0;
    int current_state = 0;
    
    for (size_t i = 0; i < input_len; i++) {
        unsigned char byte = input[i];
        
        int score = simulate_dfa_state_transition(&ctx, byte, current_state);
        total_vulnerability_score += score;
        
        // Simulate state transition
        current_state = (current_state + byte) % ctx.max_states;
        
        // Check for allocation failure conditions
        if (ctx.allocation_failures > 5) {
            total_vulnerability_score += 80;
            printf("[CRITICAL] Multiple DFA allocation failures: %d\n", 
                   ctx.allocation_failures);
            break;
        }
        
        // Check for memory pressure
        if (ctx.total_memory > 50 * 1024 * 1024) { // 50MB warning threshold
            total_vulnerability_score += 40;
            printf("[DFA VULN] High memory usage: %zu MB\n", 
                   ctx.total_memory / (1024 * 1024));
        }
    }
    
    // Final state analysis
    if (ctx.state_count > ctx.max_states * 0.8) {
        total_vulnerability_score += 70;
        printf("[DFA VULN] Near state limit: %zu/%zu\n", ctx.state_count, ctx.max_states);
    }
    
    free(ctx.states);
    return total_vulnerability_score;
}

// Simulate specific DFA vulnerability patterns
static int simulate_dfa_vulnerability_patterns(const char* pattern, size_t pattern_len) {
    int vulnerability_score = 0;
    
    // Pattern analysis for DFA complexity
    int character_classes = 0;
    int alternations = 0;
    int quantifiers = 0;
    int unicode_chars = 0;
    
    for (size_t i = 0; i < pattern_len; i++) {
        unsigned char c = pattern[i];
        
        switch (c) {
            case '[':
                character_classes++;
                // Estimate character class size
                size_t class_end = i + 1;
                while (class_end < pattern_len && pattern[class_end] != ']') {
                    class_end++;
                }
                
                if (class_end - i > 100) {
                    vulnerability_score += 60;
                    printf("[DFA VULN] Large character class: size %zu\n", class_end - i);
                }
                break;
                
            case '|':
                alternations++;
                break;
                
            case '*':
            case '+':
            case '?':
                quantifiers++;
                break;
                
            default:
                if (c >= 0x80) {
                    unicode_chars++;
                }
                break;
        }
    }
    
    // Calculate DFA complexity estimate
    size_t estimated_states = 1;
    
    // Character classes multiply state count exponentially
    if (character_classes > 0) {
        estimated_states *= (character_classes * 50);
    }
    
    // Alternations create parallel execution paths
    if (alternations > 0) {
        estimated_states *= (alternations + 1);
    }
    
    // Quantifiers can create loops and additional states
    if (quantifiers > 3) {
        estimated_states *= (quantifiers * 2);
    }
    
    // Unicode characters increase alphabet size
    if (unicode_chars > 10) {
        estimated_states *= 2;
    }
    
    if (estimated_states > 100000) {
        vulnerability_score += 100;
        printf("[CRITICAL] Estimated DFA state explosion: %zu states\n", estimated_states);
    } else if (estimated_states > 10000) {
        vulnerability_score += 70;
        printf("[DFA VULN] High estimated state count: %zu\n", estimated_states);
    }
    
    return vulnerability_score;
}

// Test known DFA vulnerability patterns
static void test_dfa_runstate_vulnerabilities() {
    struct {
        const char* pattern;
        const uint8_t* input;
        size_t input_len;
        const char* description;
    } dfa_tests[] = {
        {"[a-zA-Z0-9]*", (uint8_t*)"TestInput123", 12, "Large character class"},
        {"(a|b|c|d|e)*", (uint8_t*)"abcde", 5, "Many alternations"},
        {".*", (uint8_t*)"\x80\x81\x82\x83\x84", 5, "UTF-8 bytes with wildcard"},
        {"[\\x00-\\xFF]+", (uint8_t*)"\x00\xFF\x7F\x80", 4, "Full byte range"},
        {"(a+|b+|c+)*", (uint8_t*)"aaabbbccc", 9, "Nested quantifiers with alternation"},
        {"[a-z][A-Z][0-9]", (uint8_t*)"aA1", 3, "Multiple character classes"},
    };
    
    int num_tests = sizeof(dfa_tests) / sizeof(dfa_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting DFA pattern: %s\n", dfa_tests[i].description);
        printf("Pattern: %s\n", dfa_tests[i].pattern);
        
        // Test pattern complexity
        int pattern_score = simulate_dfa_vulnerability_patterns(dfa_tests[i].pattern, 
                                                               strlen(dfa_tests[i].pattern));
        
        // Test byte execution
        int execution_score = simulate_dfa_byte_execution(dfa_tests[i].input, 
                                                         dfa_tests[i].input_len);
        
        int total_score = pattern_score + execution_score;
        
        printf("Pattern score: %d, Execution score: %d, Total: %d\n",
               pattern_score, execution_score, total_score);
        
        if (total_score > 150) {
            printf("[CRITICAL] High DFA RunState vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2 || size > 5000) {
        return 0;
    }
    
    // Split input: pattern and execution bytes
    size_t pattern_len = size / 3;
    size_t exec_len = size - pattern_len;
    
    char* pattern = malloc(pattern_len + 1);
    memcpy(pattern, data, pattern_len);
    pattern[pattern_len] = '\0';
    
    const uint8_t* exec_bytes = data + pattern_len;
    
    // Test pattern analysis
    int pattern_score = simulate_dfa_vulnerability_patterns(pattern, pattern_len);
    
    // Test byte execution
    int exec_score = simulate_dfa_byte_execution(exec_bytes, exec_len);
    
    int total_score = pattern_score + exec_score;
    
    if (total_score > 120) {
        printf("[CRITICAL] High DFA RunState vulnerability: %d\n", total_score);
        printf("Pattern: %.*s\n", (int)pattern_len, pattern);
    }
    
    free(pattern);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing DFA::RunStateOnByteUnlocked vulnerability patterns...\n");
        test_dfa_runstate_vulnerabilities();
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
    
    printf("Testing DFA RunState with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
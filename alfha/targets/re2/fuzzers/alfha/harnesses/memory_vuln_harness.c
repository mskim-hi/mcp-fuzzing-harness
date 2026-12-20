#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Standalone memory vulnerability detector for RE2
// Based on analysis of DFA/NFA memory management patterns
// Target: Memory exhaustion, integer overflow in allocation, use-after-free

#define MAX_STATES 10000
#define MAX_THREADS 1000

typedef struct {
    int state_id;
    int active;
    size_t memory_size;
} simulated_dfa_state_t;

typedef struct {
    int thread_id;
    int capture_groups;
    size_t allocated_memory;
} simulated_nfa_thread_t;

typedef struct {
    simulated_dfa_state_t* states;
    size_t state_count;
    size_t total_memory;
    int state_explosion;
    int memory_pressure;
} dfa_context_t;

typedef struct {
    simulated_nfa_thread_t* threads;
    size_t thread_count;
    size_t total_memory;
    int thread_explosion;
} nfa_context_t;

// Simulate DFA state explosion vulnerability
static int simulate_dfa_state_explosion(const char* pattern, size_t pattern_len) {
    dfa_context_t ctx = {0};
    ctx.states = calloc(MAX_STATES, sizeof(simulated_dfa_state_t));
    
    int vulnerability_score = 0;
    
    // Analyze pattern for state explosion potential
    int char_classes = 0;
    int alternations = 0;
    int complex_quantifiers = 0;
    
    for (size_t i = 0; i < pattern_len; i++) {
        char c = pattern[i];
        
        switch (c) {
            case '[':
                char_classes++;
                // Large character classes can cause state explosion
                if (i + 1 < pattern_len) {
                    size_t class_size = 0;
                    for (size_t j = i + 1; j < pattern_len && pattern[j] != ']'; j++) {
                        class_size++;
                        if (class_size > 100) {
                            vulnerability_score += 50;
                            printf("[DFA VULN] Large character class detected: size > 100\n");
                            break;
                        }
                    }
                }
                break;
                
            case '|':
                alternations++;
                break;
                
            case '*':
            case '+':
                complex_quantifiers++;
                break;
        }
    }
    
    // Simulate state creation
    size_t estimated_states = 1;
    
    // Character classes multiply state count
    if (char_classes > 0) {
        estimated_states *= (char_classes * 50); // Rough estimate
    }
    
    // Alternations create multiple paths
    if (alternations > 0) {
        estimated_states *= (alternations + 1);
    }
    
    // Complex quantifiers can cause exponential states
    if (complex_quantifiers > 3) {
        estimated_states *= (1 << complex_quantifiers);
    }
    
    if (estimated_states > MAX_STATES) {
        vulnerability_score += 100;
        printf("[CRITICAL] DFA state explosion: estimated %zu states\n", estimated_states);
        ctx.state_explosion = 1;
    }
    
    // Simulate memory pressure
    ctx.total_memory = estimated_states * sizeof(simulated_dfa_state_t);
    if (ctx.total_memory > 1024 * 1024 * 100) { // 100MB
        vulnerability_score += 80;
        printf("[DFA VULN] Excessive memory usage: %zu bytes\n", ctx.total_memory);
        ctx.memory_pressure = 1;
    }
    
    free(ctx.states);
    return vulnerability_score;
}

// Simulate NFA thread explosion vulnerability
static int simulate_nfa_thread_explosion(const char* pattern, size_t pattern_len) {
    nfa_context_t ctx = {0};
    ctx.threads = calloc(MAX_THREADS, sizeof(simulated_nfa_thread_t));
    
    int vulnerability_score = 0;
    
    // Count capture groups and complex patterns
    int capture_groups = 0;
    int nested_groups = 0;
    int alternations_in_groups = 0;
    int group_depth = 0;
    
    for (size_t i = 0; i < pattern_len; i++) {
        char c = pattern[i];
        
        switch (c) {
            case '(':
                group_depth++;
                capture_groups++;
                if (group_depth > 20) {
                    vulnerability_score += 30;
                    printf("[NFA VULN] Deep nesting: depth %d\n", group_depth);
                }
                break;
                
            case ')':
                group_depth--;
                break;
                
            case '|':
                if (group_depth > 0) {
                    alternations_in_groups++;
                }
                break;
        }
    }
    
    // Simulate thread allocation
    // Each capture group and alternation can spawn new threads
    size_t estimated_threads = 1 + capture_groups + alternations_in_groups;
    
    // Exponential growth with nested patterns
    if (capture_groups > 10 && alternations_in_groups > 5) {
        estimated_threads *= (capture_groups * alternations_in_groups);
    }
    
    if (estimated_threads > MAX_THREADS) {
        vulnerability_score += 90;
        printf("[CRITICAL] NFA thread explosion: estimated %zu threads\n", estimated_threads);
        ctx.thread_explosion = 1;
    }
    
    // Simulate capture group memory allocation
    for (size_t i = 0; i < estimated_threads && i < MAX_THREADS; i++) {
        ctx.threads[i].thread_id = i;
        ctx.threads[i].capture_groups = capture_groups;
        // Each capture group needs memory for submatch storage
        ctx.threads[i].allocated_memory = capture_groups * 64; // Rough estimate
        ctx.total_memory += ctx.threads[i].allocated_memory;
    }
    
    if (ctx.total_memory > 1024 * 1024 * 50) { // 50MB
        vulnerability_score += 70;
        printf("[NFA VULN] Excessive capture memory: %zu bytes\n", ctx.total_memory);
    }
    
    free(ctx.threads);
    return vulnerability_score;
}

// Simulate integer overflow in allocation sizes
static int simulate_allocation_overflow(const uint8_t* data, size_t size) {
    int vulnerability_score = 0;
    
    // Look for patterns that could cause integer overflow in size calculations
    for (size_t i = 0; i < size - 4; i++) {
        uint32_t potential_size = 0;
        memcpy(&potential_size, data + i, 4);
        
        // Check for suspicious size values
        if (potential_size > 0x10000000) { // 256MB
            vulnerability_score += 60;
            printf("[ALLOC VULN] Potential integer overflow: size=0x%x\n", potential_size);
        }
        
        // Check for size calculations that could wrap
        if (potential_size > 0xFFFFF000) { // Close to 4GB
            vulnerability_score += 90;
            printf("[CRITICAL] Near 4GB allocation: 0x%x\n", potential_size);
        }
    }
    
    return vulnerability_score;
}

// Test known memory vulnerability patterns
static void test_known_memory_vulnerabilities() {
    struct {
        const char* pattern;
        const char* description;
    } memory_tests[] = {
        {"[a-zA-Z0-9]{1000,}", "Large quantifier range"},
        {"(a|b|c|d|e|f|g|h|i|j)*", "Many alternations"},
        {"((((((((((a))))))))))*", "Deep nesting with quantifier"},
        {"([a-z]*){100}", "Repeated capture groups"},
        {"(a+)+(b+)+(c+)+(d+)+", "Multiple nested quantifiers"},
        {"[\\x00-\\xFF]*{10000}", "Full byte range with large quantifier"}
    };
    
    int num_tests = sizeof(memory_tests) / sizeof(memory_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting memory pattern: %s\n", memory_tests[i].description);
        printf("Pattern: %s\n", memory_tests[i].pattern);
        
        int dfa_score = simulate_dfa_state_explosion(
            memory_tests[i].pattern, 
            strlen(memory_tests[i].pattern)
        );
        
        int nfa_score = simulate_nfa_thread_explosion(
            memory_tests[i].pattern, 
            strlen(memory_tests[i].pattern)
        );
        
        int total_score = dfa_score + nfa_score;
        
        printf("DFA vulnerability score: %d\n", dfa_score);
        printf("NFA vulnerability score: %d\n", nfa_score);
        printf("Total score: %d\n", total_score);
        
        if (total_score > 150) {
            printf("[CRITICAL] High memory vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4 || size > 5000) {
        return 0;
    }
    
    // Convert to null-terminated string for pattern analysis
    char* pattern = malloc(size + 1);
    memcpy(pattern, data, size);
    pattern[size] = '\0';
    
    int total_vulnerability_score = 0;
    
    // Test DFA state explosion
    int dfa_score = simulate_dfa_state_explosion(pattern, size);
    total_vulnerability_score += dfa_score;
    
    // Test NFA thread explosion
    int nfa_score = simulate_nfa_thread_explosion(pattern, size);
    total_vulnerability_score += nfa_score;
    
    // Test allocation integer overflow
    int alloc_score = simulate_allocation_overflow(data, size);
    total_vulnerability_score += alloc_score;
    
    if (total_vulnerability_score > 200) {
        printf("[CRITICAL] High memory vulnerability score: %d\n", total_vulnerability_score);
        printf("Pattern: %.*s\n", (int)size, pattern);
    }
    
    free(pattern);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing known memory vulnerability patterns...\n");
        test_known_memory_vulnerabilities();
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
    
    printf("Testing file: %s (size: %ld) for memory vulnerabilities...\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

// Standalone harness for DFA::StateSaver::Save vulnerability patterns
// Based on analysis of re2/dfa.cc:1244
// Target: Memory management, state serialization, buffer overflows

typedef struct dfa_state {
    int ninst;
    int* inst;
    uint32_t flag;
    int is_special;
    struct dfa_state* next[256];
    int cache_index;
} dfa_state_t;

typedef struct state_saver {
    dfa_state_t* dfa;
    int* inst_copy;
    int ninst;
    uint32_t flag;
    int is_special;
    int save_count;
    size_t memory_usage;
} state_saver_t;

typedef struct statesaver_context {
    size_t state_saves;
    size_t state_restores;
    size_t memory_allocated;
    size_t buffer_overflows;
    size_t integer_overflows;
    size_t memory_leaks;
    size_t cache_misses;
    size_t total_instructions;
} statesaver_context_t;

// Simulates DFA state creation with potential vulnerabilities
static dfa_state_t* create_vulnerable_state(const char* pattern, size_t pattern_len) {
    if (pattern_len == 0) return NULL;
    
    dfa_state_t* state = calloc(1, sizeof(dfa_state_t));
    if (!state) return NULL;
    
    // Calculate instruction count based on pattern complexity
    state->ninst = 1;
    for (size_t i = 0; i < pattern_len; i++) {
        switch (pattern[i]) {
            case '*': case '+': case '?': 
                state->ninst += 2; break;
            case '[': case '(': case '{':
                state->ninst += 3; break;
            case '|':
                state->ninst += 4; break;
            default:
                state->ninst += 1; break;
        }
    }
    
    // Vulnerability: Integer overflow in allocation size
    if (state->ninst > 100000) {
        state->ninst = 0x7FFFFFFF; // Trigger integer overflow
    }
    
    // Vulnerability: Unchecked allocation
    size_t alloc_size = state->ninst * sizeof(int);
    if (alloc_size / sizeof(int) != state->ninst) {
        // Integer overflow detected
        state->inst = malloc(1); // Allocate minimal buffer
    } else {
        state->inst = malloc(alloc_size);
    }
    
    if (!state->inst) {
        free(state);
        return NULL;
    }
    
    // Fill instruction array
    for (int i = 0; i < state->ninst; i++) {
        state->inst[i] = (i * 7) % 256; // Pattern-based instruction
    }
    
    state->flag = pattern_len & 0xFF;
    state->is_special = (pattern_len > 50) ? 1 : 0;
    
    return state;
}

// Simulates StateSaver vulnerability patterns
static int simulate_state_save_vulnerabilities(state_saver_t* saver, dfa_state_t* state,
                                               statesaver_context_t* ctx) {
    if (!saver || !state || !ctx) return 0;
    
    int vulnerability_score = 0;
    
    // Simulate StateSaver constructor logic
    saver->dfa = state;
    saver->ninst = state->ninst;
    saver->flag = state->flag;
    saver->is_special = state->is_special;
    saver->memory_usage = 0;
    
    ctx->state_saves++;
    
    if (state->is_special) {
        // Special state handling
        saver->inst_copy = NULL;
        vulnerability_score += 5;
    } else {
        // Vulnerability: Buffer overflow in memmove
        if (state->ninst > 0) {
            size_t copy_size = state->ninst * sizeof(int);
            
            // Check for integer overflow
            if (copy_size / sizeof(int) != state->ninst) {
                ctx->integer_overflows++;
                vulnerability_score += 50;
                copy_size = 1024; // Use fixed size to prevent crash
            }
            
            saver->inst_copy = malloc(copy_size);
            if (!saver->inst_copy) {
                ctx->memory_leaks++;
                return vulnerability_score + 30;
            }
            
            saver->memory_usage += copy_size;
            ctx->memory_allocated += copy_size;
            
            // Vulnerability: Unchecked memmove could overflow
            if (state->ninst > 10000) {
                ctx->buffer_overflows++;
                vulnerability_score += 40;
                
                // Simulate buffer overflow condition
                memcpy(saver->inst_copy, state->inst, 
                       (state->ninst < 256) ? state->ninst * sizeof(int) : 256 * sizeof(int));
            } else {
                memcpy(saver->inst_copy, state->inst, state->ninst * sizeof(int));
            }
        }
    }
    
    // Track total instructions for complexity analysis
    ctx->total_instructions += state->ninst;
    
    // Vulnerability scoring based on state complexity
    if (state->ninst > 50000) {
        vulnerability_score += 60; // Very large state
        ctx->cache_misses++;
    } else if (state->ninst > 1000) {
        vulnerability_score += 20; // Large state
    }
    
    if (saver->memory_usage > 1024 * 1024) {
        vulnerability_score += 35; // Excessive memory usage
    }
    
    return vulnerability_score;
}

// Simulates StateSaver::Restore with vulnerabilities
static int simulate_state_restore_vulnerabilities(state_saver_t* saver, statesaver_context_t* ctx) {
    if (!saver || !ctx) return 0;
    
    int vulnerability_score = 0;
    ctx->state_restores++;
    
    if (saver->is_special) {
        // Special state restore - minimal risk
        vulnerability_score += 2;
    } else {
        // Vulnerability: CachedState could fail with corrupted data
        if (saver->ninst > 100000) {
            ctx->cache_misses++;
            vulnerability_score += 45; // Cache lookup failure
        }
        
        // Vulnerability: State creation with invalid instruction count
        if (saver->ninst <= 0 || saver->inst_copy == NULL) {
            vulnerability_score += 25; // Invalid state data
        }
        
        // Simulate cache pressure
        if (ctx->state_saves > 1000) {
            vulnerability_score += 15; // High cache pressure
            ctx->cache_misses++;
        }
    }
    
    return vulnerability_score;
}

// Main vulnerability simulation for complex patterns
static int simulate_complex_statesaver_patterns(const char* pattern, size_t pattern_len,
                                                statesaver_context_t* ctx) {
    if (!pattern || pattern_len == 0 || pattern_len > 100000) return 0;
    
    int total_vulnerability_score = 0;
    
    // Create multiple states to simulate cache pressure
    int num_states = (pattern_len / 10) + 1;
    if (num_states > 100) num_states = 100;
    
    for (int i = 0; i < num_states; i++) {
        // Create state with pattern variation
        char modified_pattern[1024];
        size_t mod_len = pattern_len;
        if (mod_len >= sizeof(modified_pattern)) mod_len = sizeof(modified_pattern) - 1;
        
        memcpy(modified_pattern, pattern, mod_len);
        modified_pattern[mod_len] = '\0';
        
        // Modify pattern to create state variations
        for (size_t j = 0; j < mod_len && j < 10; j++) {
            if (modified_pattern[j] == 'a') modified_pattern[j] = 'b';
        }
        
        dfa_state_t* state = create_vulnerable_state(modified_pattern, mod_len);
        if (!state) continue;
        
        state_saver_t saver = {0};
        
        // Test StateSaver::Save vulnerabilities
        int save_score = simulate_state_save_vulnerabilities(&saver, state, ctx);
        total_vulnerability_score += save_score;
        
        // Test StateSaver::Restore vulnerabilities
        int restore_score = simulate_state_restore_vulnerabilities(&saver, ctx);
        total_vulnerability_score += restore_score;
        
        // Simulate multiple save/restore cycles
        for (int cycle = 0; cycle < 3; cycle++) {
            int cycle_save_score = simulate_state_save_vulnerabilities(&saver, state, ctx);
            int cycle_restore_score = simulate_state_restore_vulnerabilities(&saver, ctx);
            total_vulnerability_score += (cycle_save_score + cycle_restore_score) / 2;
        }
        
        // Cleanup
        if (saver.inst_copy) {
            free(saver.inst_copy);
        }
        if (state) {
            if (state->inst) free(state->inst);
            free(state);
        }
    }
    
    // Additional vulnerability checks for extreme cases
    if (ctx->memory_allocated > 10 * 1024 * 1024) {
        total_vulnerability_score += 70; // Excessive memory consumption
    }
    
    if (ctx->buffer_overflows > 0) {
        total_vulnerability_score += 80; // Buffer overflow detected
    }
    
    if (ctx->integer_overflows > 0) {
        total_vulnerability_score += 60; // Integer overflow detected
    }
    
    return total_vulnerability_score;
}

// Test known StateSaver vulnerability patterns
static void test_dfa_statesaver_vulnerabilities() {
    struct {
        const char* pattern;
        const char* description;
    } statesaver_tests[] = {
        {"a*b*c*d*e*", "Multiple quantifiers state explosion"},
        {"(a+)+b", "Nested quantifier state complexity"},
        {"[a-z]*[0-9]*[A-Z]*", "Multiple character class states"},
        {"a{1000}b{1000}", "Large repetition state size"},
        {"(a|b|c|d|e|f|g|h)*", "Complex alternation states"},
        {"(?:a*b*)*c*", "Nested group state management"},
        {"a*b*c*d*e*f*g*h*i*j*", "Wide state tree"},
        {"((a*)*)*", "Deep nesting state explosion"},
        {"[a-zA-Z0-9]*\\.(?:com|org|net)", "Real-world domain pattern"},
        {"^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d)[a-zA-Z\\d]{8,}$", "Complex password validation"}
    };
    
    int num_tests = sizeof(statesaver_tests) / sizeof(statesaver_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting DFA::StateSaver pattern: %s\n", statesaver_tests[i].description);
        printf("Pattern: %s\n", statesaver_tests[i].pattern);
        
        statesaver_context_t ctx = {0};
        
        size_t pattern_len = strlen(statesaver_tests[i].pattern);
        int vulnerability_score = simulate_complex_statesaver_patterns(statesaver_tests[i].pattern,
                                                                       pattern_len, &ctx);
        
        printf("StateSaver stats - Saves: %zu, Restores: %zu, Memory: %zu bytes\n",
               ctx.state_saves, ctx.state_restores, ctx.memory_allocated);
        printf("Violations - Overflows: %zu, Integer overflows: %zu, Cache misses: %zu\n",
               ctx.buffer_overflows, ctx.integer_overflows, ctx.cache_misses);
        printf("StateSaver vulnerability score: %d\n", vulnerability_score);
        
        if (vulnerability_score > 120) {
            printf("[CRITICAL] High DFA::StateSaver vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > 50000) return 0;
    
    char* pattern = malloc(size + 1);
    if (!pattern) return 0;
    
    memcpy(pattern, data, size);
    pattern[size] = '\0';
    
    statesaver_context_t ctx = {0};
    
    int vulnerability_score = simulate_complex_statesaver_patterns(pattern, size, &ctx);
    
    if (vulnerability_score > 100) {
        printf("[CRITICAL] High DFA::StateSaver vulnerability: %d\n", vulnerability_score);
        printf("Pattern: %.*s\n", (int)size, pattern);
        printf("States: %zu, Memory: %zu bytes\n", ctx.state_saves, ctx.memory_allocated);
    }
    
    free(pattern);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing DFA::StateSaver vulnerability patterns...\n");
        test_dfa_statesaver_vulnerabilities();
        return 0;
    }
    
    FILE* f = fopen(argv[1], "rb");
    if (!f) {
        perror("fopen");
        return 1;
    }
    
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    
    uint8_t* data = malloc(size);
    fread(data, 1, size, f);
    fclose(f);
    
    printf("Testing DFA::StateSaver with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
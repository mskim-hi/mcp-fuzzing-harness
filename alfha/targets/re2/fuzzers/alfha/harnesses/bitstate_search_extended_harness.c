#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

// BitState search vulnerability context
typedef struct {
    size_t memory_exhaustion_attempts;
    size_t bitmap_overflow_attempts;
    size_t state_proliferation_attacks;
    size_t integer_overflow_bitmap_size;
    size_t malformed_pattern_injections;
    size_t excessive_memory_allocations;
    size_t bitmap_access_violations;
    size_t thread_explosion_attempts;
} bitstate_vuln_context_t;

// Simulated BitState structure
typedef struct {
    uint8_t* visited_bitmap;
    size_t bitmap_size;
    size_t max_states;
    size_t current_states;
    int depth_limit;
    int memory_budget;
} bitstate_context_t;

// Simulated thread structure for NFA execution
typedef struct {
    int pc;        // Program counter
    int sp;        // String pointer
    int captures[64]; // Capture groups
} thread_t;

// Create a BitState context with vulnerability monitoring
bitstate_context_t* create_bitstate_context(size_t max_states, bitstate_vuln_context_t* vuln_ctx) {
    bitstate_context_t* ctx = calloc(1, sizeof(bitstate_context_t));
    if (!ctx) {
        vuln_ctx->memory_exhaustion_attempts++;
        return NULL;
    }
    
    // Check for integer overflow in bitmap size calculation
    if (max_states > SIZE_MAX / 8) {
        vuln_ctx->integer_overflow_bitmap_size++;
        free(ctx);
        return NULL;
    }
    
    size_t bitmap_size = (max_states + 7) / 8;  // Round up to bytes
    
    // Detect suspicious bitmap sizes that could exhaust memory
    if (bitmap_size > 100 * 1024 * 1024) {  // 100MB threshold
        vuln_ctx->excessive_memory_allocations++;
    }
    
    ctx->visited_bitmap = calloc(bitmap_size, 1);
    if (!ctx->visited_bitmap) {
        vuln_ctx->memory_exhaustion_attempts++;
        free(ctx);
        return NULL;
    }
    
    ctx->bitmap_size = bitmap_size;
    ctx->max_states = max_states;
    ctx->current_states = 0;
    ctx->depth_limit = 1000;  // Reasonable limit
    ctx->memory_budget = 50 * 1024 * 1024;  // 50MB budget
    
    return ctx;
}

// Simulate BitState::ShouldVisit with vulnerability detection
int should_visit_state(bitstate_context_t* ctx, size_t state_id, bitstate_vuln_context_t* vuln_ctx) {
    if (!ctx || !ctx->visited_bitmap) {
        vuln_ctx->malformed_pattern_injections++;
        return 0;
    }
    
    // Check for out-of-bounds state access
    if (state_id >= ctx->max_states) {
        vuln_ctx->bitmap_access_violations++;
        return 0;
    }
    
    size_t byte_idx = state_id / 8;
    size_t bit_idx = state_id % 8;
    
    // Additional bounds check for bitmap access
    if (byte_idx >= ctx->bitmap_size) {
        vuln_ctx->bitmap_overflow_attempts++;
        return 0;
    }
    
    // Check if already visited
    if (ctx->visited_bitmap[byte_idx] & (1 << bit_idx)) {
        return 0;  // Already visited
    }
    
    // Mark as visited
    ctx->visited_bitmap[byte_idx] |= (1 << bit_idx);
    ctx->current_states++;
    
    // Detect state explosion
    if (ctx->current_states > ctx->max_states / 2) {
        vuln_ctx->state_proliferation_attacks++;
    }
    
    return 1;  // Should visit
}

// Simulate BitState search with vulnerability detection
int simulate_bitstate_search(const uint8_t* pattern, size_t pattern_len,
                           const uint8_t* text, size_t text_len,
                           bitstate_vuln_context_t* vuln_ctx) {
    if (!pattern || !text || pattern_len == 0) {
        vuln_ctx->malformed_pattern_injections++;
        return -1;
    }
    
    // Estimate maximum possible states based on pattern complexity
    size_t estimated_states = pattern_len * text_len;
    
    // Detect patterns that could cause exponential state explosion
    if (estimated_states > 1000000) {  // 1M states threshold
        vuln_ctx->state_proliferation_attacks++;
        estimated_states = 1000000;  // Cap it
    }
    
    bitstate_context_t* ctx = create_bitstate_context(estimated_states, vuln_ctx);
    if (!ctx) {
        return -1;
    }
    
    // Simulate thread pool for NFA execution
    thread_t threads[1000];
    int active_threads = 1;
    int max_threads = sizeof(threads) / sizeof(threads[0]);
    
    // Initialize first thread
    threads[0].pc = 0;
    threads[0].sp = 0;
    memset(threads[0].captures, 0, sizeof(threads[0].captures));
    
    int matches_found = 0;
    int iterations = 0;
    const int max_iterations = 100000;  // Prevent infinite loops
    
    while (active_threads > 0 && iterations < max_iterations) {
        iterations++;
        thread_t current_thread = threads[0];
        
        // Remove current thread from active list
        for (int i = 0; i < active_threads - 1; i++) {
            threads[i] = threads[i + 1];
        }
        active_threads--;
        
        // Calculate state ID based on PC and string position
        size_t state_id = (current_thread.pc * text_len) + current_thread.sp;
        
        // Check if we should visit this state
        if (!should_visit_state(ctx, state_id, vuln_ctx)) {
            continue;
        }
        
        // Simulate pattern matching logic
        if (current_thread.sp >= text_len) {
            // End of string reached
            if (current_thread.pc >= pattern_len) {
                matches_found++;
            }
            continue;
        }
        
        if (current_thread.pc >= pattern_len) {
            // End of pattern reached - match found
            matches_found++;
            continue;
        }
        
        // Simulate different instruction types that could spawn new threads
        uint8_t pattern_char = pattern[current_thread.pc];
        uint8_t text_char = text[current_thread.sp];
        
        switch (pattern_char) {
            case '*': {
                // Star quantifier - can spawn many threads
                if (active_threads < max_threads - 2) {
                    // Thread for zero matches
                    threads[active_threads] = current_thread;
                    threads[active_threads].pc++;
                    active_threads++;
                    
                    // Thread for one or more matches
                    threads[active_threads] = current_thread;
                    threads[active_threads].sp++;
                    active_threads++;
                } else {
                    vuln_ctx->thread_explosion_attempts++;
                }
                break;
            }
            
            case '+': {
                // Plus quantifier
                if (active_threads < max_threads - 1) {
                    threads[active_threads] = current_thread;
                    threads[active_threads].pc++;
                    threads[active_threads].sp++;
                    active_threads++;
                } else {
                    vuln_ctx->thread_explosion_attempts++;
                }
                break;
            }
            
            case '?': {
                // Question quantifier
                if (active_threads < max_threads - 2) {
                    // Thread for zero matches
                    threads[active_threads] = current_thread;
                    threads[active_threads].pc++;
                    active_threads++;
                    
                    // Thread for one match
                    threads[active_threads] = current_thread;
                    threads[active_threads].pc++;
                    threads[active_threads].sp++;
                    active_threads++;
                } else {
                    vuln_ctx->thread_explosion_attempts++;
                }
                break;
            }
            
            case '|': {
                // Alternation - can spawn multiple threads
                if (active_threads < max_threads - 1) {
                    threads[active_threads] = current_thread;
                    threads[active_threads].pc++;
                    active_threads++;
                } else {
                    vuln_ctx->thread_explosion_attempts++;
                }
                break;
            }
            
            case '.': {
                // Dot matches any character
                if (active_threads < max_threads - 1) {
                    threads[active_threads] = current_thread;
                    threads[active_threads].pc++;
                    threads[active_threads].sp++;
                    active_threads++;
                }
                break;
            }
            
            default: {
                // Literal character match
                if (pattern_char == text_char) {
                    if (active_threads < max_threads - 1) {
                        threads[active_threads] = current_thread;
                        threads[active_threads].pc++;
                        threads[active_threads].sp++;
                        active_threads++;
                    }
                }
                break;
            }
        }
        
        // Check for excessive thread proliferation
        if (active_threads > max_threads * 0.9) {
            vuln_ctx->thread_explosion_attempts++;
        }
    }
    
    // Check for potential infinite loop
    if (iterations >= max_iterations) {
        vuln_ctx->state_proliferation_attacks++;
    }
    
    // Clean up
    free(ctx->visited_bitmap);
    free(ctx);
    
    return matches_found;
}

// Test complex patterns that could trigger BitState vulnerabilities
int test_bitstate_vulnerabilities(const uint8_t* data, size_t size, bitstate_vuln_context_t* vuln_ctx) {
    if (!data || size < 4) return 0;
    
    int tests_run = 0;
    
    // Test 1: Patterns with excessive quantifiers
    const char* evil_patterns[] = {
        "a*a*a*a*a*a*a*a*a*a*",
        ".*.*.*.*.*.*.*.*.*.* ",
        "a+a+a+a+a+a+a+a+a+a+",
        "(a|a)*",
        "(a|a)+(b|b)*",
        "a{1000,2000}",
        "(.*)*",
        "(a+)+",
        "(a*)*",
        "((a*)*)*"
    };
    
    for (size_t i = 0; i < sizeof(evil_patterns)/sizeof(char*); i++) {
        const char* pattern = evil_patterns[i];
        
        // Use input data as text
        simulate_bitstate_search((const uint8_t*)pattern, strlen(pattern),
                               data, size > 100 ? 100 : size, vuln_ctx);
        tests_run++;
    }
    
    // Test 2: Large pattern constructed from input data
    if (size > 10) {
        char* constructed_pattern = malloc(size + 100);
        if (constructed_pattern) {
            strcpy(constructed_pattern, "(");
            for (size_t i = 0; i < size && i < 50; i++) {
                char c = data[i] % 94 + 33;  // Printable ASCII
                if (c == '|' || c == ')' || c == '(' || c == '*' || c == '+') {
                    c = 'a';  // Safe replacement
                }
                constructed_pattern[strlen(constructed_pattern)] = c;
                if (i < 49) strcat(constructed_pattern, "|");
            }
            strcat(constructed_pattern, ")*");
            
            simulate_bitstate_search((const uint8_t*)constructed_pattern, 
                                   strlen(constructed_pattern),
                                   data, size > 50 ? 50 : size, vuln_ctx);
            free(constructed_pattern);
            tests_run++;
        }
    }
    
    // Test 3: Deeply nested patterns
    char nested_pattern[1000];
    strcpy(nested_pattern, "");
    for (int i = 0; i < 50; i++) {
        strcat(nested_pattern, "(a*");
    }
    for (int i = 0; i < 50; i++) {
        strcat(nested_pattern, ")*");
    }
    
    simulate_bitstate_search((const uint8_t*)nested_pattern, strlen(nested_pattern),
                           data, size > 20 ? 20 : size, vuln_ctx);
    tests_run++;
    
    // Test 4: Pattern with alternations that could cause state explosion
    const char* alternation_pattern = "a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s|t|u|v|w|x|y|z";
    simulate_bitstate_search((const uint8_t*)alternation_pattern, 
                           strlen(alternation_pattern),
                           data, size, vuln_ctx);
    tests_run++;
    
    // Test 5: Use input data as both pattern and text (cross-fuzzing)
    if (size > 20) {
        size_t mid = size / 2;
        simulate_bitstate_search(data, mid, data + mid, size - mid, vuln_ctx);
        tests_run++;
    }
    
    return tests_run;
}

// Test edge cases that could trigger bitmap-related vulnerabilities
int test_bitmap_edge_cases(bitstate_vuln_context_t* vuln_ctx) {
    int tests_run = 0;
    
    // Test 1: Create context with maximum state count
    bitstate_context_t* ctx1 = create_bitstate_context(SIZE_MAX, vuln_ctx);
    if (ctx1) {
        free(ctx1->visited_bitmap);
        free(ctx1);
    }
    tests_run++;
    
    // Test 2: Create context with zero states
    bitstate_context_t* ctx2 = create_bitstate_context(0, vuln_ctx);
    if (ctx2) {
        free(ctx2->visited_bitmap);
        free(ctx2);
    }
    tests_run++;
    
    // Test 3: Access states beyond bounds
    bitstate_context_t* ctx3 = create_bitstate_context(1000, vuln_ctx);
    if (ctx3) {
        should_visit_state(ctx3, 1001, vuln_ctx);  // Out of bounds
        should_visit_state(ctx3, SIZE_MAX, vuln_ctx);  // Way out of bounds
        should_visit_state(ctx3, UINT32_MAX, vuln_ctx);
        
        free(ctx3->visited_bitmap);
        free(ctx3);
    }
    tests_run++;
    
    // Test 4: Pattern that causes rapid state growth
    const char* growth_pattern = ".*.*.*.*.*";
    const char* growth_text = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    simulate_bitstate_search((const uint8_t*)growth_pattern, strlen(growth_pattern),
                           (const uint8_t*)growth_text, strlen(growth_text), vuln_ctx);
    tests_run++;
    
    return tests_run;
}

// Main test function
int test_bitstate_search_vulnerability(const uint8_t* data, size_t size, bitstate_vuln_context_t* vuln_ctx) {
    if (!data || size < 2) return 0;
    
    int total_tests = 0;
    
    // Test BitState vulnerabilities with input data
    total_tests += test_bitstate_vulnerabilities(data, size, vuln_ctx);
    
    // Test bitmap edge cases
    total_tests += test_bitmap_edge_cases(vuln_ctx);
    
    // Test with various data slices
    for (size_t i = 0; i + 8 <= size && i < 20; i += 4) {
        // Use data slice as pattern
        simulate_bitstate_search(data + i, 8, data, size, vuln_ctx);
        total_tests++;
    }
    
    return total_tests;
}

int main(int argc, char** argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <input_file>\n", argv[0]);
        return 1;
    }
    
    FILE* fp = fopen(argv[1], "rb");
    if (!fp) {
        perror("fopen");
        return 1;
    }
    
    fseek(fp, 0, SEEK_END);
    long size = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    
    if (size <= 0 || size > 1024 * 1024) {
        fclose(fp);
        return 1;
    }
    
    uint8_t* data = malloc(size);
    if (!data) {
        fclose(fp);
        return 1;
    }
    
    if (fread(data, 1, size, fp) != size) {
        free(data);
        fclose(fp);
        return 1;
    }
    fclose(fp);
    
    bitstate_vuln_context_t vuln_ctx = {0};
    
    // Run multiple test iterations
    for (int i = 0; i < 10 && i * 100 < size; i++) {
        test_bitstate_search_vulnerability(data + i * 100, 
                                         (size - i * 100) < 500 ? (size - i * 100) : 500, 
                                         &vuln_ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += vuln_ctx.memory_exhaustion_attempts * 95;
    vulnerability_score += vuln_ctx.bitmap_overflow_attempts * 100;
    vulnerability_score += vuln_ctx.state_proliferation_attacks * 90;
    vulnerability_score += vuln_ctx.integer_overflow_bitmap_size * 100;
    vulnerability_score += vuln_ctx.malformed_pattern_injections * 75;
    vulnerability_score += vuln_ctx.excessive_memory_allocations * 85;
    vulnerability_score += vuln_ctx.bitmap_access_violations * 90;
    vulnerability_score += vuln_ctx.thread_explosion_attempts * 80;
    
    printf("BitState Search Vulnerability Analysis:\n");
    printf("Memory exhaustion attempts: %zu (Score: +%zu)\n", vuln_ctx.memory_exhaustion_attempts, vuln_ctx.memory_exhaustion_attempts * 95);
    printf("Bitmap overflow attempts: %zu (Score: +%zu)\n", vuln_ctx.bitmap_overflow_attempts, vuln_ctx.bitmap_overflow_attempts * 100);
    printf("State proliferation attacks: %zu (Score: +%zu)\n", vuln_ctx.state_proliferation_attacks, vuln_ctx.state_proliferation_attacks * 90);
    printf("Integer overflow in bitmap size: %zu (Score: +%zu)\n", vuln_ctx.integer_overflow_bitmap_size, vuln_ctx.integer_overflow_bitmap_size * 100);
    printf("Malformed pattern injections: %zu (Score: +%zu)\n", vuln_ctx.malformed_pattern_injections, vuln_ctx.malformed_pattern_injections * 75);
    printf("Excessive memory allocations: %zu (Score: +%zu)\n", vuln_ctx.excessive_memory_allocations, vuln_ctx.excessive_memory_allocations * 85);
    printf("Bitmap access violations: %zu (Score: +%zu)\n", vuln_ctx.bitmap_access_violations, vuln_ctx.bitmap_access_violations * 90);
    printf("Thread explosion attempts: %zu (Score: +%zu)\n", vuln_ctx.thread_explosion_attempts, vuln_ctx.thread_explosion_attempts * 80);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 500) ? 1 : 0;
}
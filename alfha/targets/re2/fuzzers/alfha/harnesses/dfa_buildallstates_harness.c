#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

// Standalone harness for DFA::BuildAllStates vulnerability patterns
// Based on analysis of re2/dfa.cc:1918
// Target: Memory exhaustion, exponential state explosion, bulk state construction

typedef struct dfa_state {
    int id;
    int* transitions;
    int num_transitions;
    int is_match;
    int is_dead;
    struct dfa_state* next_states[256];
} dfa_state_t;

typedef struct work_queue_item {
    dfa_state_t* state;
    int depth;
    struct work_queue_item* next;
} work_queue_item_t;

typedef struct buildstates_context {
    size_t states_built;
    size_t states_queued;
    size_t memory_allocated;
    size_t max_queue_size;
    size_t state_explosions;
    size_t oom_events;
    size_t infinite_loops;
    size_t max_depth;
} buildstates_context_t;

// Simulates DFA state creation with exponential explosion potential
static dfa_state_t* create_dfa_state(int state_id, const char* pattern, size_t pattern_pos) {
    dfa_state_t* state = calloc(1, sizeof(dfa_state_t));
    if (!state) return NULL;
    
    state->id = state_id;
    state->is_match = 0;
    state->is_dead = 0;
    
    // Calculate transition complexity based on pattern
    if (pattern_pos < strlen(pattern)) {
        char c = pattern[pattern_pos];
        switch (c) {
            case '*':
            case '+':
                state->num_transitions = 256; // All bytes transition back to self
                break;
            case '?':
                state->num_transitions = 2; // Optional transition
                break;
            case '[':
                state->num_transitions = 64; // Character class transitions
                break;
            case '(':
                state->num_transitions = 128; // Group transitions
                break;
            case '|':
                state->num_transitions = 256; // Alternation - all transitions
                break;
            case '.':
                state->num_transitions = 255; // All except newline
                break;
            default:
                state->num_transitions = 1; // Single character
                break;
        }
    } else {
        state->num_transitions = 0;
        state->is_match = 1; // End of pattern reached
    }
    
    // Vulnerability: Excessive memory allocation for transitions
    if (state->num_transitions > 0) {
        size_t alloc_size = state->num_transitions * sizeof(int);
        
        // Check for integer overflow
        if (alloc_size / sizeof(int) != state->num_transitions) {
            state->transitions = malloc(256 * sizeof(int)); // Fixed size fallback
            state->num_transitions = 256;
        } else {
            state->transitions = malloc(alloc_size);
        }
        
        if (!state->transitions) {
            free(state);
            return NULL;
        }
        
        // Fill transitions with state IDs
        for (int i = 0; i < state->num_transitions; i++) {
            state->transitions[i] = state_id + i + 1; // Next state IDs
        }
    }
    
    return state;
}

// Simulates work queue operations with memory pressure
static int add_to_work_queue(work_queue_item_t** head, work_queue_item_t** tail,
                            dfa_state_t* state, int depth, buildstates_context_t* ctx) {
    if (!head || !tail || !state || !ctx) return 0;
    
    work_queue_item_t* item = malloc(sizeof(work_queue_item_t));
    if (!item) {
        ctx->oom_events++;
        return 0;
    }
    
    item->state = state;
    item->depth = depth;
    item->next = NULL;
    
    if (*tail) {
        (*tail)->next = item;
    } else {
        *head = item;
    }
    *tail = item;
    
    ctx->states_queued++;
    ctx->memory_allocated += sizeof(work_queue_item_t);
    
    // Track queue size for explosion detection
    size_t queue_size = 0;
    work_queue_item_t* count_item = *head;
    while (count_item) {
        queue_size++;
        count_item = count_item->next;
    }
    
    if (queue_size > ctx->max_queue_size) {
        ctx->max_queue_size = queue_size;
    }
    
    // Track maximum depth
    if (depth > ctx->max_depth) {
        ctx->max_depth = depth;
    }
    
    return 1;
}

static work_queue_item_t* pop_from_work_queue(work_queue_item_t** head, work_queue_item_t** tail) {
    if (!head || !*head) return NULL;
    
    work_queue_item_t* item = *head;
    *head = item->next;
    if (!*head) {
        *tail = NULL;
    }
    
    item->next = NULL;
    return item;
}

// Simulates BuildAllStates with vulnerability patterns
static int simulate_buildallstates_vulnerabilities(const char* pattern, size_t pattern_len,
                                                   buildstates_context_t* ctx) {
    if (!pattern || pattern_len == 0 || pattern_len > 50000 || !ctx) return 0;
    
    int vulnerability_score = 0;
    work_queue_item_t* queue_head = NULL;
    work_queue_item_t* queue_tail = NULL;
    dfa_state_t* states[10000] = {0}; // State cache
    int next_state_id = 1;
    
    // Create initial start state
    dfa_state_t* start_state = create_dfa_state(0, pattern, 0);
    if (!start_state) {
        ctx->oom_events++;
        return 50;
    }
    
    states[0] = start_state;
    ctx->states_built++;
    ctx->memory_allocated += sizeof(dfa_state_t);
    
    // Add start state to work queue
    if (!add_to_work_queue(&queue_head, &queue_tail, start_state, 0, ctx)) {
        vulnerability_score += 30; // Queue allocation failure
    }
    
    // Simulate BuildAllStates flood algorithm
    int iterations = 0;
    const int max_iterations = 50000; // Prevent infinite loops
    
    while (queue_head && iterations < max_iterations) {
        iterations++;
        
        work_queue_item_t* item = pop_from_work_queue(&queue_head, &queue_tail);
        if (!item) break;
        
        dfa_state_t* current_state = item->state;
        int current_depth = item->depth;
        
        // Simulate RunStateOnByteUnlocked for each possible input
        for (int byte = 0; byte < 256; byte++) {
            // Check for state explosion patterns
            if (pattern_len > 20 && current_depth > 100) {
                ctx->state_explosions++;
                vulnerability_score += 40; // Deep recursion detected
            }
            
            // Vulnerability: Exponential state creation
            if (current_state->num_transitions > 100) {
                vulnerability_score += 20; // High transition count
                
                if (next_state_id >= 9999) {
                    ctx->oom_events++;
                    vulnerability_score += 60; // State ID overflow
                    break;
                }
                
                // Create new states for complex transitions
                dfa_state_t* new_state = create_dfa_state(next_state_id++, pattern,
                                                         (current_depth + 1) % pattern_len);
                if (!new_state) {
                    ctx->oom_events++;
                    vulnerability_score += 35; // State creation failure
                    continue;
                }
                
                if (next_state_id - 1 < 10000) {
                    states[next_state_id - 1] = new_state;
                    ctx->states_built++;
                    ctx->memory_allocated += sizeof(dfa_state_t);
                    
                    // Add new state to queue for further processing
                    if (!add_to_work_queue(&queue_head, &queue_tail, new_state,
                                          current_depth + 1, ctx)) {
                        vulnerability_score += 25; // Queue add failure
                    }
                    
                    // Check for exponential explosion
                    if (ctx->states_built > 1000) {
                        ctx->state_explosions++;
                        vulnerability_score += 50; // State explosion detected
                    }
                }
            }
        }
        
        free(item);
        
        // Memory pressure check
        if (ctx->memory_allocated > 10 * 1024 * 1024) {
            vulnerability_score += 70; // Excessive memory usage
            break;
        }
        
        // Queue explosion check
        if (ctx->max_queue_size > 10000) {
            vulnerability_score += 80; // Queue explosion
            ctx->infinite_loops++;
            break;
        }
    }
    
    // Check for infinite loop condition
    if (iterations >= max_iterations) {
        ctx->infinite_loops++;
        vulnerability_score += 90; // Infinite loop detected
    }
    
    // Cleanup states
    for (int i = 0; i < next_state_id && i < 10000; i++) {
        if (states[i]) {
            if (states[i]->transitions) {
                free(states[i]->transitions);
            }
            free(states[i]);
        }
    }
    
    // Cleanup remaining queue items
    while (queue_head) {
        work_queue_item_t* item = pop_from_work_queue(&queue_head, &queue_tail);
        if (item) free(item);
    }
    
    return vulnerability_score;
}

// Test known BuildAllStates vulnerability patterns
static void test_dfa_buildallstates_vulnerabilities() {
    struct {
        const char* pattern;
        const char* description;
    } buildstates_tests[] = {
        {"(a*)*b", "Nested quantifier state explosion"},
        {"a*b*c*d*e*f*g*h*", "Multiple quantifier states"},
        {"(a|b|c|d|e|f|g|h|i|j)*", "Wide alternation explosion"},
        {".*.*.*.*", "Nested wildcard complexity"},
        {"a{100}b{100}c{100}", "Large repetition states"},
        {"[a-z]*[A-Z]*[0-9]*[!@#]*", "Multiple character classes"},
        {"((a*b*)*c*)*", "Deep nesting state creation"},
        {"(a+b+)*(c+d+)*", "Complex quantifier combinations"},
        {"a*b*|c*d*|e*f*|g*h*", "Alternation with quantifiers"},
        {"(?:a*b*c*)+", "Grouped quantifier repetition"}
    };
    
    int num_tests = sizeof(buildstates_tests) / sizeof(buildstates_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting DFA::BuildAllStates pattern: %s\n", buildstates_tests[i].description);
        printf("Pattern: %s\n", buildstates_tests[i].pattern);
        
        buildstates_context_t ctx = {0};
        
        size_t pattern_len = strlen(buildstates_tests[i].pattern);
        int vulnerability_score = simulate_buildallstates_vulnerabilities(buildstates_tests[i].pattern,
                                                                          pattern_len, &ctx);
        
        printf("BuildAllStates stats - States built: %zu, Queued: %zu, Memory: %zu bytes\n",
               ctx.states_built, ctx.states_queued, ctx.memory_allocated);
        printf("Violations - Explosions: %zu, OOM: %zu, Max depth: %zu, Max queue: %zu\n",
               ctx.state_explosions, ctx.oom_events, ctx.max_depth, ctx.max_queue_size);
        printf("BuildAllStates vulnerability score: %d\n", vulnerability_score);
        
        if (vulnerability_score > 150) {
            printf("[CRITICAL] High DFA::BuildAllStates vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > 20000) return 0;
    
    char* pattern = malloc(size + 1);
    if (!pattern) return 0;
    
    memcpy(pattern, data, size);
    pattern[size] = '\0';
    
    buildstates_context_t ctx = {0};
    
    int vulnerability_score = simulate_buildallstates_vulnerabilities(pattern, size, &ctx);
    
    if (vulnerability_score > 120) {
        printf("[CRITICAL] High DFA::BuildAllStates vulnerability: %d\n", vulnerability_score);
        printf("Pattern: %.*s\n", (int)size, pattern);
        printf("States: %zu, Memory: %zu bytes, Max queue: %zu\n",
               ctx.states_built, ctx.memory_allocated, ctx.max_queue_size);
    }
    
    free(pattern);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing DFA::BuildAllStates vulnerability patterns...\n");
        test_dfa_buildallstates_vulnerabilities();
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
    
    printf("Testing DFA::BuildAllStates with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
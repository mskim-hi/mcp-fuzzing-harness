#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

// Standalone harness for Onepass::BuildOnePass vulnerability patterns
// Based on analysis of re2/onepass.cc:383 (Prog::IsOnePass)
// Target: Algorithmic complexity, exponential behavior, memory management

typedef struct inst_cond {
    int id;
    uint32_t cond;
} inst_cond_t;

typedef struct one_state {
    uint32_t matchcond;
    uint32_t* action; // dynamically allocated based on bytemap_range
} one_state_t;

typedef struct onepass_builder {
    // Program parameters
    int start_inst;
    int inst_count;
    int bytemap_range;
    int max_nodes;
    
    // State tracking
    one_state_t* states;
    int* nodebyid;        // Maps instruction ID to node index
    int nalloc;           // Number of allocated nodes
    int state_size;       // Size of each state in bytes
    
    // Work queues
    int* tovisit;
    int* workq;
    int tovisit_size;
    int workq_size;
    int queue_capacity;
    
    // Stack for instruction processing
    inst_cond_t* stack;
    int stack_size;
    int stack_capacity;
    
    // Memory tracking
    size_t memory_allocated;
} onepass_builder_t;

typedef struct onepass_context {
    size_t build_calls;
    size_t state_allocations;
    size_t queue_operations;
    size_t stack_operations;
    size_t memory_allocated;
    size_t node_explosions;
    size_t infinite_loops;
    size_t max_nodes_reached;
    size_t max_stack_depth;
    size_t conflicts_detected;
} onepass_context_t;

// Instruction opcodes
#define INST_FAIL        1
#define INST_ALTMATCH    2
#define INST_BYTERANGE   3
#define INST_CAPTURE     4
#define INST_EMPTYWIDTH  5
#define INST_MATCH       6
#define INST_NOP         7

// Constants from original
#define INDEX_SHIFT      16
#define EMPTY_SHIFT      6
#define REAL_CAP_SHIFT   (EMPTY_SHIFT + 1)
#define REAL_MAX_CAP     ((INDEX_SHIFT - REAL_CAP_SHIFT) / 2 * 2)
#define CAP_SHIFT        (REAL_CAP_SHIFT - 2)
#define MAX_CAP          (REAL_MAX_CAP + 2)
#define MATCH_WINS       (1 << EMPTY_SHIFT)
#define CAP_MASK         (((1 << REAL_MAX_CAP) - 1) << REAL_CAP_SHIFT)
#define IMPOSSIBLE       0xFFFFFFFF

// Initialize onepass builder
static int init_onepass_builder(onepass_builder_t* builder, const char* pattern, size_t pattern_len,
                                onepass_context_t* ctx) {
    if (!builder || !pattern || !ctx) return 0;
    
    // Estimate program parameters based on pattern complexity
    builder->inst_count = pattern_len * 2 + 10; // Conservative estimate
    builder->bytemap_range = 256; // Full byte range for simplicity
    builder->start_inst = 1;
    
    // Vulnerability: Node limit calculation
    builder->max_nodes = 2 + (pattern_len * 3); // Estimate ByteRange instructions
    if (builder->max_nodes >= 65000) {
        builder->max_nodes = 65000; // Hard limit to prevent overflow
    }
    
    builder->state_size = sizeof(one_state_t) + builder->bytemap_range * sizeof(uint32_t);
    
    // Check for integer overflow in memory calculations
    size_t total_state_memory = builder->max_nodes * builder->state_size;
    if (total_state_memory / builder->state_size != builder->max_nodes) {
        ctx->node_explosions++;
        return 0; // Integer overflow detected
    }
    
    // Allocate states array
    builder->states = calloc(builder->max_nodes, sizeof(one_state_t));
    if (!builder->states) return 0;
    
    // Allocate action arrays for each state
    for (int i = 0; i < builder->max_nodes; i++) {
        builder->states[i].action = calloc(builder->bytemap_range, sizeof(uint32_t));
        if (!builder->states[i].action) {
            // Cleanup on failure
            for (int j = 0; j < i; j++) {
                free(builder->states[j].action);
            }
            free(builder->states);
            return 0;
        }
    }
    
    // Allocate node mapping
    builder->nodebyid = malloc(builder->inst_count * sizeof(int));
    if (!builder->nodebyid) {
        for (int i = 0; i < builder->max_nodes; i++) {
            free(builder->states[i].action);
        }
        free(builder->states);
        return 0;
    }
    
    // Initialize with -1 (unmapped)
    for (int i = 0; i < builder->inst_count; i++) {
        builder->nodebyid[i] = -1;
    }
    
    // Allocate work queues
    builder->queue_capacity = builder->inst_count;
    builder->tovisit = malloc(builder->queue_capacity * sizeof(int));
    builder->workq = malloc(builder->queue_capacity * sizeof(int));
    if (!builder->tovisit || !builder->workq) {
        free(builder->nodebyid);
        for (int i = 0; i < builder->max_nodes; i++) {
            free(builder->states[i].action);
        }
        free(builder->states);
        free(builder->tovisit);
        free(builder->workq);
        return 0;
    }
    
    builder->tovisit_size = 0;
    builder->workq_size = 0;
    
    // Allocate processing stack
    builder->stack_capacity = pattern_len + 100; // Conservative estimate
    builder->stack = malloc(builder->stack_capacity * sizeof(inst_cond_t));
    if (!builder->stack) {
        free(builder->nodebyid);
        for (int i = 0; i < builder->max_nodes; i++) {
            free(builder->states[i].action);
        }
        free(builder->states);
        free(builder->tovisit);
        free(builder->workq);
        return 0;
    }
    
    builder->stack_size = 0;
    builder->nalloc = 0;
    builder->memory_allocated = total_state_memory + builder->inst_count * sizeof(int) +
                               builder->queue_capacity * 2 * sizeof(int) +
                               builder->stack_capacity * sizeof(inst_cond_t);
    
    ctx->memory_allocated += builder->memory_allocated;
    return 1;
}

static void cleanup_onepass_builder(onepass_builder_t* builder) {
    if (!builder) return;
    
    if (builder->states) {
        for (int i = 0; i < builder->max_nodes; i++) {
            if (builder->states[i].action) {
                free(builder->states[i].action);
            }
        }
        free(builder->states);
    }
    
    if (builder->nodebyid) free(builder->nodebyid);
    if (builder->tovisit) free(builder->tovisit);
    if (builder->workq) free(builder->workq);
    if (builder->stack) free(builder->stack);
    
    memset(builder, 0, sizeof(onepass_builder_t));
}

// Add to queue (simplified)
static int add_to_queue(int* queue, int* size, int capacity, int id, onepass_context_t* ctx) {
    if (!queue || !size || !ctx) return 0;
    
    ctx->queue_operations++;
    
    // Check if already in queue
    for (int i = 0; i < *size; i++) {
        if (queue[i] == id) {
            return 0; // Already present, indicates violation
        }
    }
    
    if (*size >= capacity) {
        return 0; // Queue overflow
    }
    
    queue[(*size)++] = id;
    return 1;
}

// Simulate instruction generation from pattern
static int get_instruction_opcode(const char* pattern, size_t pos, size_t pattern_len) {
    if (pos >= pattern_len) return INST_MATCH;
    
    char c = pattern[pos];
    switch (c) {
        case '*':
        case '+':
        case '?':
            return INST_ALTMATCH;
        case '(':
        case ')':
            return INST_CAPTURE;
        case '^':
        case '$':
            return INST_EMPTYWIDTH;
        case '|':
            return INST_ALTMATCH;
        case '[':
        case ']':
            return INST_BYTERANGE;
        case '.':
            return INST_BYTERANGE;
        default:
            return INST_BYTERANGE;
    }
}

// Simulate BuildOnePass with vulnerability patterns
static int simulate_onepass_build_vulnerabilities(onepass_builder_t* builder, const char* pattern,
                                                  size_t pattern_len, onepass_context_t* ctx) {
    if (!builder || !pattern || !ctx) return 0;
    
    int vulnerability_score = 0;
    ctx->build_calls++;
    
    // Add start instruction to visit queue
    if (!add_to_queue(builder->tovisit, &builder->tovisit_size, builder->queue_capacity,
                      builder->start_inst, ctx)) {
        return 40; // Initial queue add failure
    }
    
    builder->nodebyid[builder->start_inst] = 0;
    builder->nalloc = 1;
    ctx->state_allocations++;
    
    // Initialize first state
    one_state_t* state = &builder->states[0];
    for (int b = 0; b < builder->bytemap_range; b++) {
        state->action[b] = IMPOSSIBLE;
    }
    state->matchcond = IMPOSSIBLE;
    
    // Process all states in tovisit queue
    for (int visit_idx = 0; visit_idx < builder->tovisit_size; visit_idx++) {
        int id = builder->tovisit[visit_idx];
        int nodeindex = builder->nodebyid[id];
        one_state_t* node = &builder->states[nodeindex];
        
        // Clear work queue
        builder->workq_size = 0;
        
        // Process instruction with manual stack
        int matched = 0;
        builder->stack_size = 0;
        
        // Push initial instruction
        if (builder->stack_size >= builder->stack_capacity) {
            vulnerability_score += 50; // Stack overflow
            continue;
        }
        
        builder->stack[builder->stack_size].id = id;
        builder->stack[builder->stack_size].cond = 0;
        builder->stack_size++;
        ctx->stack_operations++;
        
        if (builder->stack_size > ctx->max_stack_depth) {
            ctx->max_stack_depth = builder->stack_size;
        }
        
        // Process stack
        int iterations = 0;
        const int MAX_ITERATIONS = 10000;
        
        while (builder->stack_size > 0 && iterations < MAX_ITERATIONS) {
            iterations++;
            ctx->stack_operations++;
            
            // Pop from stack
            builder->stack_size--;
            int current_id = builder->stack[builder->stack_size].id;
            uint32_t cond = builder->stack[builder->stack_size].cond;
            
            // Bounds check for instruction ID
            if (current_id < 0 || current_id >= builder->inst_count) {
                vulnerability_score += 20; // Invalid instruction ID
                continue;
            }
            
            // Simulate instruction processing based on pattern
            int inst_pos = current_id % pattern_len;
            int opcode = get_instruction_opcode(pattern, inst_pos, pattern_len);
            
            switch (opcode) {
                case INST_ALTMATCH: {
                    // Add to work queue
                    if (!add_to_queue(builder->workq, &builder->workq_size, builder->queue_capacity,
                                      current_id + 1, ctx)) {
                        vulnerability_score += 30; // Work queue violation
                    }
                    
                    // Continue with next instruction
                    if (builder->stack_size < builder->stack_capacity) {
                        builder->stack[builder->stack_size].id = current_id + 1;
                        builder->stack[builder->stack_size].cond = cond;
                        builder->stack_size++;
                    }
                    break;
                }
                
                case INST_BYTERANGE: {
                    // Calculate next node index
                    int out_id = (current_id + 1) % builder->inst_count;
                    int nextindex = builder->nodebyid[out_id];
                    
                    if (nextindex == -1) {
                        // Vulnerability: Node explosion check
                        if (builder->nalloc >= builder->max_nodes) {
                            ctx->node_explosions++;
                            vulnerability_score += 70; // Node limit exceeded
                            goto fail;
                        }
                        
                        nextindex = builder->nalloc;
                        builder->nodebyid[out_id] = builder->nalloc;
                        builder->nalloc++;
                        ctx->state_allocations++;
                        
                        // Add to visit queue for later processing
                        if (!add_to_queue(builder->tovisit, &builder->tovisit_size,
                                          builder->queue_capacity, out_id, ctx)) {
                            vulnerability_score += 25; // Queue add failure
                        }
                        
                        if (builder->nalloc > ctx->max_nodes_reached) {
                            ctx->max_nodes_reached = builder->nalloc;
                        }
                    }
                    
                    // Simulate byte range processing
                    int byte_start = (current_id * 7) % 256;
                    int byte_end = (byte_start + (pattern[inst_pos % pattern_len] % 32)) % 256;
                    
                    for (int c = byte_start; c <= byte_end && c < 256; c++) {
                        int b = c % builder->bytemap_range;
                        uint32_t act = node->action[b];
                        uint32_t newact = (nextindex << INDEX_SHIFT) | cond;
                        
                        if (matched) {
                            newact |= MATCH_WINS;
                        }
                        
                        if ((act & IMPOSSIBLE) == IMPOSSIBLE) {
                            node->action[b] = newact;
                        } else if (act != newact) {
                            // Conflict detected - not one-pass
                            ctx->conflicts_detected++;
                            vulnerability_score += 60; // OnePass conflict
                            goto fail;
                        }
                    }
                    
                    // Continue to next instruction
                    if (!add_to_queue(builder->workq, &builder->workq_size, builder->queue_capacity,
                                      current_id + 1, ctx)) {
                        vulnerability_score += 25; // Work queue violation
                    }
                    
                    if (builder->stack_size < builder->stack_capacity) {
                        builder->stack[builder->stack_size].id = current_id + 1;
                        builder->stack[builder->stack_size].cond = cond;
                        builder->stack_size++;
                    }
                    break;
                }
                
                case INST_CAPTURE:
                case INST_EMPTYWIDTH:
                case INST_NOP: {
                    // Add next instruction to work queue and stack
                    if (!add_to_queue(builder->workq, &builder->workq_size, builder->queue_capacity,
                                      current_id + 1, ctx)) {
                        vulnerability_score += 25; // Work queue violation
                    }
                    
                    if (builder->stack_size < builder->stack_capacity) {
                        builder->stack[builder->stack_size].id = current_id + 1;
                        builder->stack[builder->stack_size].cond = cond;
                        builder->stack_size++;
                    }
                    
                    // Update condition flags
                    if (opcode == INST_CAPTURE && current_id < MAX_CAP) {
                        cond |= (1 << CAP_SHIFT) << current_id;
                    }
                    if (opcode == INST_EMPTYWIDTH) {
                        cond |= (current_id % 64); // Simulate empty width flags
                    }
                    
                    // Continue to out instruction
                    int out_id = (current_id + 2) % builder->inst_count;
                    if (!add_to_queue(builder->workq, &builder->workq_size, builder->queue_capacity,
                                      out_id, ctx)) {
                        vulnerability_score += 25; // Work queue violation
                    }
                    
                    if (builder->stack_size < builder->stack_capacity) {
                        builder->stack[builder->stack_size].id = out_id;
                        builder->stack[builder->stack_size].cond = cond;
                        builder->stack_size++;
                    }
                    break;
                }
                
                case INST_MATCH: {
                    if (matched) {
                        // Multiple matches violation
                        ctx->conflicts_detected++;
                        vulnerability_score += 55; // Multiple match conflict
                        goto fail;
                    }
                    matched = 1;
                    node->matchcond = cond;
                    
                    // Continue to next instruction if not last
                    if (!add_to_queue(builder->workq, &builder->workq_size, builder->queue_capacity,
                                      current_id + 1, ctx)) {
                        vulnerability_score += 25; // Work queue violation
                    }
                    
                    if (builder->stack_size < builder->stack_capacity) {
                        builder->stack[builder->stack_size].id = current_id + 1;
                        builder->stack[builder->stack_size].cond = cond;
                        builder->stack_size++;
                    }
                    break;
                }
                
                case INST_FAIL:
                default:
                    // Dead instruction
                    break;
            }
        }
        
        // Check for infinite loop
        if (iterations >= MAX_ITERATIONS) {
            ctx->infinite_loops++;
            vulnerability_score += 80; // Infinite loop detected
        }
    }
    
    // Success case scoring
    vulnerability_score += builder->nalloc; // Node count contributes to complexity
    return vulnerability_score;
    
fail:
    return vulnerability_score + 100; // Failure penalty
}

// Test known OnePass vulnerability patterns
static void test_onepass_build_vulnerabilities() {
    struct {
        const char* pattern;
        const char* description;
    } onepass_tests[] = {
        {"a*b*c*d*", "Multiple quantifiers complexity"},
        {"(a|b)*c", "Alternation with quantifier"},
        {"a+b+c+", "Multiple plus quantifiers"},
        {".*.*.*", "Multiple wildcard patterns"},
        {"(a*)*", "Nested quantifier (should fail OnePass)"},
        {"a{100}b{100}", "Large repetition counts"},
        {"[a-z]*[0-9]*", "Multiple character classes"},
        {"(a|b|c|d)*", "Wide alternation"},
        {"^a*b*$", "Anchored quantifier pattern"},
        {"(.*)\\1", "Backreference (should fail OnePass)"},
        {"((a|b)*c)*", "Nested alternation and quantifier"},
        {"a*b*|c*d*", "Alternation of quantifier sequences"},
        {"(a+b+)*(c+d+)*", "Complex quantifier groups"},
        {"[a-zA-Z0-9]*\\.[a-zA-Z]{2,}", "Real-world domain pattern"},
        {"(.*?)x(.*?)y", "Non-greedy quantifiers"}
    };
    
    int num_tests = sizeof(onepass_tests) / sizeof(onepass_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting OnePass build pattern: %s\n", onepass_tests[i].description);
        printf("Pattern: %s\n", onepass_tests[i].pattern);
        
        onepass_context_t ctx = {0};
        onepass_builder_t builder = {0};
        
        size_t pattern_len = strlen(onepass_tests[i].pattern);
        
        if (!init_onepass_builder(&builder, onepass_tests[i].pattern, pattern_len, &ctx)) {
            printf("Failed to initialize OnePass builder\n");
            continue;
        }
        
        int vulnerability_score = simulate_onepass_build_vulnerabilities(&builder, onepass_tests[i].pattern,
                                                                        pattern_len, &ctx);
        
        printf("OnePass stats - States: %zu, Nodes: %zu, Stack depth: %zu\n",
               ctx.state_allocations, ctx.max_nodes_reached, ctx.max_stack_depth);
        printf("Operations - Queue ops: %zu, Stack ops: %zu, Memory: %zu bytes\n",
               ctx.queue_operations, ctx.stack_operations, ctx.memory_allocated);
        printf("Violations - Explosions: %zu, Conflicts: %zu, Loops: %zu\n",
               ctx.node_explosions, ctx.conflicts_detected, ctx.infinite_loops);
        printf("OnePass build vulnerability score: %d\n", vulnerability_score);
        
        if (vulnerability_score > 150) {
            printf("[CRITICAL] High OnePass build vulnerability risk!\n");
        }
        
        cleanup_onepass_builder(&builder);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > 5000) return 0;
    
    char* pattern = malloc(size + 1);
    if (!pattern) return 0;
    
    memcpy(pattern, data, size);
    pattern[size] = '\0';
    
    onepass_context_t ctx = {0};
    onepass_builder_t builder = {0};
    
    if (!init_onepass_builder(&builder, pattern, size, &ctx)) {
        free(pattern);
        return 0;
    }
    
    int vulnerability_score = simulate_onepass_build_vulnerabilities(&builder, pattern, size, &ctx);
    
    if (vulnerability_score > 120) {
        printf("[CRITICAL] High OnePass build vulnerability: %d\n", vulnerability_score);
        printf("Pattern: %.*s\n", (int)size, pattern);
        printf("Nodes: %zu, Memory: %zu bytes, Conflicts: %zu\n",
               ctx.max_nodes_reached, ctx.memory_allocated, ctx.conflicts_detected);
    }
    
    cleanup_onepass_builder(&builder);
    free(pattern);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing OnePass build vulnerability patterns...\n");
        test_onepass_build_vulnerabilities();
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
    
    printf("Testing OnePass build with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
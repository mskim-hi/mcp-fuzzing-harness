#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

// Standalone harness for NFA::Step vulnerability patterns
// Based on analysis of re2/nfa.cc:332
// Target: Algorithmic complexity, infinite loops, thread management

typedef struct nfa_thread {
    int instruction_id;
    const char* capture_start;
    const char* capture_end;
    int depth;
    struct nfa_thread* next;
} nfa_thread_t;

typedef struct thread_queue {
    nfa_thread_t* threads[1000];
    int size;
    int capacity;
} thread_queue_t;

typedef struct nfa_instruction {
    int opcode;
    int out;
    int out1;
    int byte_min;
    int byte_max;
    int is_greedy;
} nfa_instruction_t;

typedef struct step_context {
    size_t step_calls;
    size_t thread_iterations;
    size_t infinite_loops;
    size_t memory_allocated;
    size_t max_threads;
    size_t instruction_cycles;
    size_t capture_operations;
    size_t queue_overflows;
} step_context_t;

// Instruction opcodes
#define INST_BYTERANGE  1
#define INST_ALTMATCH   2
#define INST_MATCH      3
#define INST_CAPTURE    4
#define INST_NOP        5

// Simulates thread queue operations
static void init_thread_queue(thread_queue_t* q) {
    if (!q) return;
    q->size = 0;
    q->capacity = 1000;
    memset(q->threads, 0, sizeof(q->threads));
}

static int add_thread_to_queue(thread_queue_t* q, nfa_thread_t* thread, step_context_t* ctx) {
    if (!q || !thread || !ctx) return 0;
    
    if (q->size >= q->capacity) {
        ctx->queue_overflows++;
        return 0; // Queue overflow
    }
    
    q->threads[q->size++] = thread;
    ctx->memory_allocated += sizeof(nfa_thread_t*);
    
    if (q->size > ctx->max_threads) {
        ctx->max_threads = q->size;
    }
    
    return 1;
}

static nfa_thread_t* create_thread(int instruction_id, const char* text_pos, int depth, step_context_t* ctx) {
    if (!ctx) return NULL;
    
    nfa_thread_t* thread = malloc(sizeof(nfa_thread_t));
    if (!thread) return NULL;
    
    thread->instruction_id = instruction_id;
    thread->capture_start = text_pos;
    thread->capture_end = NULL;
    thread->depth = depth;
    thread->next = NULL;
    
    ctx->memory_allocated += sizeof(nfa_thread_t);
    return thread;
}

// Simulates instruction creation based on pattern
static nfa_instruction_t* create_instructions_from_pattern(const char* pattern, size_t pattern_len, int* num_instructions) {
    if (!pattern || pattern_len == 0 || !num_instructions) return NULL;
    
    *num_instructions = pattern_len + 2; // Pattern + start + end instructions
    nfa_instruction_t* instructions = malloc(*num_instructions * sizeof(nfa_instruction_t));
    if (!instructions) return NULL;
    
    // Start instruction
    instructions[0].opcode = INST_NOP;
    instructions[0].out = 1;
    instructions[0].out1 = -1;
    
    // Pattern-based instructions
    for (size_t i = 0; i < pattern_len; i++) {
        char c = pattern[i];
        int inst_idx = i + 1;
        
        switch (c) {
            case '*':
                instructions[inst_idx].opcode = INST_ALTMATCH;
                instructions[inst_idx].out = inst_idx; // Self-loop
                instructions[inst_idx].out1 = inst_idx + 1;
                instructions[inst_idx].is_greedy = 1;
                break;
            case '+':
                instructions[inst_idx].opcode = INST_ALTMATCH;
                instructions[inst_idx].out = inst_idx - 1; // Back to previous
                instructions[inst_idx].out1 = inst_idx + 1;
                instructions[inst_idx].is_greedy = 1;
                break;
            case '?':
                instructions[inst_idx].opcode = INST_ALTMATCH;
                instructions[inst_idx].out = inst_idx + 1; // Skip
                instructions[inst_idx].out1 = inst_idx + 1;
                instructions[inst_idx].is_greedy = 0;
                break;
            case '.':
                instructions[inst_idx].opcode = INST_BYTERANGE;
                instructions[inst_idx].byte_min = 0;
                instructions[inst_idx].byte_max = 255;
                instructions[inst_idx].out = inst_idx + 1;
                break;
            case '[':
                instructions[inst_idx].opcode = INST_BYTERANGE;
                instructions[inst_idx].byte_min = 'a';
                instructions[inst_idx].byte_max = 'z';
                instructions[inst_idx].out = inst_idx + 1;
                break;
            default:
                instructions[inst_idx].opcode = INST_BYTERANGE;
                instructions[inst_idx].byte_min = c;
                instructions[inst_idx].byte_max = c;
                instructions[inst_idx].out = inst_idx + 1;
                break;
        }
    }
    
    // End instruction
    instructions[*num_instructions - 1].opcode = INST_MATCH;
    instructions[*num_instructions - 1].out = -1;
    instructions[*num_instructions - 1].out1 = -1;
    
    return instructions;
}

// Simulates NFA::Step with vulnerability patterns
static int simulate_nfa_step_vulnerabilities(thread_queue_t* runq, thread_queue_t* nextq,
                                            int input_byte, const char* text_pos,
                                            nfa_instruction_t* instructions, int num_instructions,
                                            step_context_t* ctx) {
    if (!runq || !nextq || !instructions || !ctx) return 0;
    
    int vulnerability_score = 0;
    ctx->step_calls++;
    
    // Clear next queue
    nextq->size = 0;
    
    // Process all threads in run queue
    for (int i = 0; i < runq->size; i++) {
        nfa_thread_t* thread = runq->threads[i];
        if (!thread) continue;
        
        ctx->thread_iterations++;
        
        // Vulnerability: Check for excessive thread depth
        if (thread->depth > 1000) {
            vulnerability_score += 40; // Deep recursion detected
            ctx->infinite_loops++;
        }
        
        // Get instruction
        int inst_id = thread->instruction_id;
        if (inst_id < 0 || inst_id >= num_instructions) {
            vulnerability_score += 30; // Invalid instruction ID
            continue;
        }
        
        nfa_instruction_t* inst = &instructions[inst_id];
        ctx->instruction_cycles++;
        
        // Process instruction based on opcode
        switch (inst->opcode) {
            case INST_BYTERANGE: {
                // Check if input byte matches range
                if (input_byte >= inst->byte_min && input_byte <= inst->byte_max) {
                    nfa_thread_t* new_thread = create_thread(inst->out, text_pos + 1,
                                                           thread->depth + 1, ctx);
                    if (new_thread) {
                        if (!add_thread_to_queue(nextq, new_thread, ctx)) {
                            vulnerability_score += 25; // Queue overflow
                            free(new_thread);
                        }
                    }
                }
                break;
            }
            
            case INST_ALTMATCH: {
                // Vulnerability: Alternation can cause exponential behavior
                if (inst->is_greedy) {
                    vulnerability_score += 15; // Greedy alternation
                    
                    // Add both branches
                    nfa_thread_t* thread1 = create_thread(inst->out, text_pos,
                                                         thread->depth + 1, ctx);
                    nfa_thread_t* thread2 = create_thread(inst->out1, text_pos,
                                                         thread->depth + 1, ctx);
                    
                    if (thread1 && !add_thread_to_queue(nextq, thread1, ctx)) {
                        vulnerability_score += 20;
                        free(thread1);
                    }
                    if (thread2 && !add_thread_to_queue(nextq, thread2, ctx)) {
                        vulnerability_score += 20;
                        free(thread2);
                    }
                    
                    // Vulnerability: Self-loop detection
                    if (inst->out == inst_id) {
                        ctx->infinite_loops++;
                        vulnerability_score += 50; // Self-loop detected
                    }
                }
                break;
            }
            
            case INST_MATCH: {
                // Match found - update capture
                ctx->capture_operations++;
                thread->capture_end = text_pos;
                vulnerability_score += 5; // Match processing
                break;
            }
            
            case INST_CAPTURE: {
                // Capture group processing
                ctx->capture_operations++;
                nfa_thread_t* new_thread = create_thread(inst->out, text_pos,
                                                       thread->depth + 1, ctx);
                if (new_thread) {
                    new_thread->capture_start = text_pos;
                    if (!add_thread_to_queue(nextq, new_thread, ctx)) {
                        vulnerability_score += 15;
                        free(new_thread);
                    }
                }
                break;
            }
            
            default:
                vulnerability_score += 10; // Unknown instruction
                break;
        }
    }
    
    // Check for algorithmic complexity issues
    if (ctx->thread_iterations > 10000) {
        vulnerability_score += 60; // Excessive thread processing
    }
    
    if (ctx->max_threads > 500) {
        vulnerability_score += 70; // Thread explosion
    }
    
    // Cleanup run queue threads
    for (int i = 0; i < runq->size; i++) {
        if (runq->threads[i]) {
            free(runq->threads[i]);
            runq->threads[i] = NULL;
        }
    }
    runq->size = 0;
    
    return vulnerability_score;
}

// Main vulnerability simulation for complex patterns
static int simulate_complex_step_patterns(const char* pattern, size_t pattern_len,
                                         const char* text, size_t text_len, step_context_t* ctx) {
    if (!pattern || pattern_len == 0 || !text || text_len == 0 || !ctx) return 0;
    
    if (pattern_len > 10000 || text_len > 10000) return 0; // Prevent excessive testing
    
    int total_vulnerability_score = 0;
    
    // Create instructions from pattern
    int num_instructions;
    nfa_instruction_t* instructions = create_instructions_from_pattern(pattern, pattern_len,
                                                                     &num_instructions);
    if (!instructions) return 50; // Allocation failure
    
    // Initialize thread queues
    thread_queue_t runq, nextq;
    init_thread_queue(&runq);
    init_thread_queue(&nextq);
    
    // Create initial thread
    nfa_thread_t* start_thread = create_thread(0, text, 0, ctx);
    if (!start_thread) {
        free(instructions);
        return 60; // Initial thread creation failure
    }
    
    if (!add_thread_to_queue(&runq, start_thread, ctx)) {
        free(start_thread);
        free(instructions);
        return 70; // Queue initialization failure
    }
    
    // Simulate NFA execution step by step
    for (size_t pos = 0; pos < text_len && pos < 1000; pos++) { // Limit to prevent excessive testing
        int input_byte = (unsigned char)text[pos];
        
        int step_score = simulate_nfa_step_vulnerabilities(&runq, &nextq, input_byte,
                                                          text + pos, instructions,
                                                          num_instructions, ctx);
        total_vulnerability_score += step_score;
        
        // Swap queues for next step
        thread_queue_t temp = runq;
        runq = nextq;
        nextq = temp;
        
        // Break if no threads left
        if (runq.size == 0) break;
        
        // Break on excessive vulnerability score
        if (total_vulnerability_score > 1000) break;
    }
    
    // Cleanup remaining threads
    for (int i = 0; i < runq.size; i++) {
        if (runq.threads[i]) free(runq.threads[i]);
    }
    for (int i = 0; i < nextq.size; i++) {
        if (nextq.threads[i]) free(nextq.threads[i]);
    }
    
    free(instructions);
    return total_vulnerability_score;
}

// Test known NFA::Step vulnerability patterns
static void test_nfa_step_vulnerabilities() {
    struct {
        const char* pattern;
        const char* text;
        const char* description;
    } step_tests[] = {
        {"(a*)*b", "aaaaaaaaaa", "Nested quantifier catastrophic backtracking"},
        {"a+a+a+a+b", "aaaaaaaaaa", "Multiple quantifiers exponential behavior"},
        {".*.*.*.*", "abcdefghij", "Multiple wildcards complexity"},
        {"(a|b)*aaaa", "bababaaaa", "Alternation with quantifier"},
        {"a?a?a?aaa", "aaa", "Optional quantifiers exponential"},
        {"(a+)+", "aaaaaaaaaa", "Nested plus quantifier"},
        {"(.*a){10}", "bcdefghijk", "Complex repetition pattern"},
        {"a*a*a*a*a*", "aaaaa", "Multiple quantifier chains"},
        {"(a|a)*", "aaaa", "Redundant alternation"},
        {".*a.*a.*a.*", "xaxaxax", "Multiple wildcard anchors"}
    };
    
    int num_tests = sizeof(step_tests) / sizeof(step_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting NFA::Step pattern: %s\n", step_tests[i].description);
        printf("Pattern: %s, Text: %s\n", step_tests[i].pattern, step_tests[i].text);
        
        step_context_t ctx = {0};
        
        size_t pattern_len = strlen(step_tests[i].pattern);
        size_t text_len = strlen(step_tests[i].text);
        int vulnerability_score = simulate_complex_step_patterns(step_tests[i].pattern, pattern_len,
                                                                step_tests[i].text, text_len, &ctx);
        
        printf("Step stats - Calls: %zu, Iterations: %zu, Max threads: %zu\n",
               ctx.step_calls, ctx.thread_iterations, ctx.max_threads);
        printf("Violations - Infinite loops: %zu, Overflows: %zu, Memory: %zu bytes\n",
               ctx.infinite_loops, ctx.queue_overflows, ctx.memory_allocated);
        printf("NFA::Step vulnerability score: %d\n", vulnerability_score);
        
        if (vulnerability_score > 150) {
            printf("[CRITICAL] High NFA::Step vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2 || size > 10000) return 0;
    
    // Split data into pattern and text
    size_t pattern_len = size / 2;
    size_t text_len = size - pattern_len;
    
    char* pattern = malloc(pattern_len + 1);
    char* text = malloc(text_len + 1);
    if (!pattern || !text) {
        free(pattern);
        free(text);
        return 0;
    }
    
    memcpy(pattern, data, pattern_len);
    pattern[pattern_len] = '\0';
    
    memcpy(text, data + pattern_len, text_len);
    text[text_len] = '\0';
    
    step_context_t ctx = {0};
    
    int vulnerability_score = simulate_complex_step_patterns(pattern, pattern_len, text, text_len, &ctx);
    
    if (vulnerability_score > 120) {
        printf("[CRITICAL] High NFA::Step vulnerability: %d\n", vulnerability_score);
        printf("Pattern: %.*s, Text: %.*s\n", (int)pattern_len, pattern, (int)text_len, text);
        printf("Steps: %zu, Threads: %zu, Memory: %zu bytes\n",
               ctx.step_calls, ctx.max_threads, ctx.memory_allocated);
    }
    
    free(pattern);
    free(text);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing NFA::Step vulnerability patterns...\n");
        test_nfa_step_vulnerabilities();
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
    
    printf("Testing NFA::Step with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
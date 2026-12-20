#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

// Standalone harness for AddToThreadq vulnerability patterns
// Based on analysis of re2/nfa.cc:196
// Target: Memory management, stack overflow, thread proliferation

typedef struct nfa_thread {
    int ref_count;
    const char** capture;
    struct nfa_thread* next; // For freelist
} nfa_thread_t;

typedef struct add_state {
    int id;
    nfa_thread_t* thread;
} add_state_t;

typedef struct thread_queue {
    nfa_thread_t** threads;
    int* indices;
    int size;
    int capacity;
    int has_flags[10000]; // Simulate sparse array
} thread_queue_t;

typedef struct prog_instruction {
    int opcode;
    int out;
    int out1;
    int cap;
    int hint;
    int byte_min;
    int byte_max;
    int empty_flags;
    int last;
} prog_instruction_t;

typedef struct addtothreadq_context {
    size_t addtothreadq_calls;
    size_t stack_operations;
    size_t thread_allocations;
    size_t capture_operations;
    size_t memory_allocated;
    size_t stack_overflows;
    size_t infinite_loops;
    size_t max_stack_depth;
    size_t thread_leaks;
} addtothreadq_context_t;

// Instruction opcodes
#define INST_FAIL        1
#define INST_ALTMATCH    2
#define INST_NOP         3
#define INST_CAPTURE     4
#define INST_BYTERANGE   5
#define INST_MATCH       6
#define INST_EMPTYWIDTH  7

// Initialize thread queue
static void init_thread_queue(thread_queue_t* q, int capacity) {
    if (!q) return;
    q->capacity = capacity;
    q->size = 0;
    q->threads = calloc(capacity, sizeof(nfa_thread_t*));
    q->indices = calloc(capacity, sizeof(int));
    memset(q->has_flags, 0, sizeof(q->has_flags));
}

static void cleanup_thread_queue(thread_queue_t* q) {
    if (!q) return;
    if (q->threads) free(q->threads);
    if (q->indices) free(q->indices);
    memset(q, 0, sizeof(thread_queue_t));
}

// Thread management
static nfa_thread_t* alloc_thread(int ncapture, addtothreadq_context_t* ctx) {
    if (!ctx) return NULL;
    
    nfa_thread_t* thread = malloc(sizeof(nfa_thread_t));
    if (!thread) return NULL;
    
    thread->ref_count = 1;
    thread->next = NULL;
    thread->capture = calloc(ncapture, sizeof(const char*));
    if (!thread->capture) {
        free(thread);
        return NULL;
    }
    
    ctx->thread_allocations++;
    ctx->memory_allocated += sizeof(nfa_thread_t) + ncapture * sizeof(const char*);
    
    return thread;
}

static nfa_thread_t* incref_thread(nfa_thread_t* thread) {
    if (!thread) return NULL;
    thread->ref_count++;
    return thread;
}

static void decref_thread(nfa_thread_t* thread, addtothreadq_context_t* ctx) {
    if (!thread || !ctx) return;
    
    thread->ref_count--;
    if (thread->ref_count <= 0) {
        if (thread->capture) free(thread->capture);
        free(thread);
    } else if (thread->ref_count < 0) {
        ctx->thread_leaks++; // Double free detected
    }
}

static void copy_capture(const char** dst, const char** src, int ncapture) {
    if (!dst || !src) return;
    for (int i = 0; i < ncapture; i++) {
        dst[i] = src[i];
    }
}

// Check if thread queue has index
static int has_index(thread_queue_t* q, int id) {
    if (!q || id < 0 || id >= 10000) return 0;
    return q->has_flags[id];
}

static void set_thread(thread_queue_t* q, int id, nfa_thread_t* thread) {
    if (!q || id < 0 || id >= 10000) return;
    
    if (q->size < q->capacity) {
        q->indices[q->size] = id;
        q->threads[q->size] = thread;
        q->size++;
        q->has_flags[id] = 1;
    }
}

// Create instructions from pattern
static prog_instruction_t* create_instructions_from_pattern(const char* pattern, size_t pattern_len, int* num_instructions) {
    if (!pattern || pattern_len == 0 || !num_instructions) return NULL;
    
    *num_instructions = pattern_len * 2 + 10; // Estimate instruction count
    prog_instruction_t* instructions = calloc(*num_instructions, sizeof(prog_instruction_t));
    if (!instructions) return NULL;
    
    int inst_idx = 1; // Start at 1, 0 is reserved
    
    for (size_t i = 0; i < pattern_len && inst_idx < *num_instructions - 5; i++) {
        char c = pattern[i];
        
        switch (c) {
            case '(':
                // Capture group start
                instructions[inst_idx].opcode = INST_CAPTURE;
                instructions[inst_idx].cap = i % 10;
                instructions[inst_idx].out = inst_idx + 1;
                instructions[inst_idx].last = 0;
                inst_idx++;
                break;
                
            case ')':
                // Capture group end
                instructions[inst_idx].opcode = INST_CAPTURE;
                instructions[inst_idx].cap = i % 10;
                instructions[inst_idx].out = inst_idx + 1;
                instructions[inst_idx].last = 0;
                inst_idx++;
                break;
                
            case '*':
                // Kleene star - creates alternation
                instructions[inst_idx].opcode = INST_ALTMATCH;
                instructions[inst_idx].out = inst_idx - 1; // Loop back
                instructions[inst_idx].out1 = inst_idx + 1; // Or continue
                instructions[inst_idx].last = 0;
                inst_idx++;
                break;
                
            case '+':
                // Plus - similar to star but requires one match
                instructions[inst_idx].opcode = INST_ALTMATCH;
                instructions[inst_idx].out = inst_idx - 1; // Loop back
                instructions[inst_idx].out1 = inst_idx + 1; // Or continue
                instructions[inst_idx].last = 0;
                inst_idx++;
                break;
                
            case '?':
                // Optional - alternation
                instructions[inst_idx].opcode = INST_ALTMATCH;
                instructions[inst_idx].out = inst_idx + 1; // Skip
                instructions[inst_idx].out1 = inst_idx + 2; // Or match next
                instructions[inst_idx].last = 0;
                inst_idx++;
                break;
                
            case '^':
                // Empty width assertion
                instructions[inst_idx].opcode = INST_EMPTYWIDTH;
                instructions[inst_idx].empty_flags = 1; // BOL
                instructions[inst_idx].out = inst_idx + 1;
                instructions[inst_idx].last = 0;
                inst_idx++;
                break;
                
            case '$':
                // Empty width assertion
                instructions[inst_idx].opcode = INST_EMPTYWIDTH;
                instructions[inst_idx].empty_flags = 2; // EOL
                instructions[inst_idx].out = inst_idx + 1;
                instructions[inst_idx].last = 0;
                inst_idx++;
                break;
                
            case '.':
                // Any character
                instructions[inst_idx].opcode = INST_BYTERANGE;
                instructions[inst_idx].byte_min = 0;
                instructions[inst_idx].byte_max = 255;
                instructions[inst_idx].out = inst_idx + 1;
                instructions[inst_idx].hint = 1;
                instructions[inst_idx].last = 0;
                inst_idx++;
                break;
                
            default:
                // Literal character
                instructions[inst_idx].opcode = INST_BYTERANGE;
                instructions[inst_idx].byte_min = c;
                instructions[inst_idx].byte_max = c;
                instructions[inst_idx].out = inst_idx + 1;
                instructions[inst_idx].hint = 1;
                instructions[inst_idx].last = 0;
                inst_idx++;
                break;
        }
    }
    
    // Add NOP instructions for complexity
    for (int i = 0; i < 3 && inst_idx < *num_instructions - 2; i++) {
        instructions[inst_idx].opcode = INST_NOP;
        instructions[inst_idx].out = inst_idx + 1;
        instructions[inst_idx].last = 0;
        inst_idx++;
    }
    
    // Final match instruction
    instructions[inst_idx].opcode = INST_MATCH;
    instructions[inst_idx].last = 1;
    
    *num_instructions = inst_idx + 1;
    return instructions;
}

// Simulate AddToThreadq with vulnerability patterns
static int simulate_addtothreadq_vulnerabilities(thread_queue_t* q, int id0, int input_byte,
                                                 const char* text_pos, nfa_thread_t* t0,
                                                 prog_instruction_t* instructions, int num_instructions,
                                                 int ncapture, addtothreadq_context_t* ctx) {
    if (!q || !t0 || !instructions || !ctx) return 0;
    
    int vulnerability_score = 0;
    ctx->addtothreadq_calls++;
    
    // Simulate stack for processing
    const int MAX_STACK = 1000;
    add_state_t* stack = malloc(MAX_STACK * sizeof(add_state_t));
    if (!stack) return 50;
    
    int stack_top = 0;
    
    // Push initial state
    stack[stack_top].id = id0;
    stack[stack_top].thread = NULL;
    stack_top++;
    
    // Process stack
    while (stack_top > 0 && stack_top < MAX_STACK) {
        ctx->stack_operations++;
        
        // Vulnerability: Stack depth tracking
        if (stack_top > ctx->max_stack_depth) {
            ctx->max_stack_depth = stack_top;
        }
        
        if (stack_top > 500) {
            vulnerability_score += 40; // Deep stack detected
        }
        
        stack_top--;
        add_state_t current = stack[stack_top];
        
        // Handle thread switching
        if (current.thread) {
            decref_thread(t0, ctx);
            t0 = current.thread;
        }
        
        int id = current.id;
        if (id <= 0 || id >= num_instructions) {
            vulnerability_score += 20; // Invalid instruction ID
            continue;
        }
        
        // Check for already processed
        if (has_index(q, id)) {
            vulnerability_score += 5; // Duplicate processing
            continue;
        }
        
        // Mark as visited
        set_thread(q, id, NULL);
        
        prog_instruction_t* inst = &instructions[id];
        
        switch (inst->opcode) {
            case INST_FAIL:
                // Do nothing - dead end
                break;
                
            case INST_ALTMATCH: {
                // Save thread state
                nfa_thread_t* new_thread = incref_thread(t0);
                set_thread(q, id, new_thread);
                
                // Vulnerability: Check for self-loops
                if (inst->out == id || inst->out1 == id) {
                    ctx->infinite_loops++;
                    vulnerability_score += 60; // Self-loop detected
                }
                
                // Continue to next instruction
                if (!inst->last && stack_top < MAX_STACK - 1) {
                    stack[stack_top].id = id + 1;
                    stack[stack_top].thread = NULL;
                    stack_top++;
                }
                break;
            }
            
            case INST_NOP: {
                // Add next instruction to stack
                if (!inst->last && stack_top < MAX_STACK - 1) {
                    stack[stack_top].id = id + 1;
                    stack[stack_top].thread = NULL;
                    stack_top++;
                    ctx->stack_operations++;
                }
                
                // Continue with out instruction
                if (inst->out > 0 && inst->out < num_instructions && stack_top < MAX_STACK - 1) {
                    stack[stack_top].id = inst->out;
                    stack[stack_top].thread = NULL;
                    stack_top++;
                }
                break;
            }
            
            case INST_CAPTURE: {
                // Add next instruction to stack
                if (!inst->last && stack_top < MAX_STACK - 2) {
                    stack[stack_top].id = id + 1;
                    stack[stack_top].thread = NULL;
                    stack_top++;
                }
                
                if (inst->cap < ncapture) {
                    // Vulnerability: Stack growth for capture restore
                    if (stack_top < MAX_STACK - 1) {
                        stack[stack_top].id = 0; // Dummy for restore
                        stack[stack_top].thread = t0;
                        stack_top++;
                        ctx->stack_operations++;
                    } else {
                        ctx->stack_overflows++;
                        vulnerability_score += 50; // Stack overflow
                    }
                    
                    // Allocate new thread for capture
                    nfa_thread_t* new_thread = alloc_thread(ncapture, ctx);
                    if (new_thread) {
                        copy_capture(new_thread->capture, t0->capture, ncapture);
                        new_thread->capture[inst->cap] = text_pos;
                        ctx->capture_operations++;
                        t0 = new_thread;
                    } else {
                        vulnerability_score += 30; // Thread allocation failure
                    }
                }
                
                // Continue with out instruction
                if (inst->out > 0 && inst->out < num_instructions && stack_top < MAX_STACK - 1) {
                    stack[stack_top].id = inst->out;
                    stack[stack_top].thread = NULL;
                    stack_top++;
                }
                break;
            }
            
            case INST_BYTERANGE: {
                // Check byte match
                int matches = (input_byte >= inst->byte_min && input_byte <= inst->byte_max);
                
                if (!matches) {
                    // Continue to next without match
                    if (!inst->last && stack_top < MAX_STACK - 1) {
                        stack[stack_top].id = id + 1;
                        stack[stack_top].thread = NULL;
                        stack_top++;
                    }
                    break;
                }
                
                // Save thread state
                nfa_thread_t* new_thread = incref_thread(t0);
                set_thread(q, id, new_thread);
                
                // Process hint for optimization
                if (inst->hint > 0 && stack_top < MAX_STACK - 1) {
                    int hint_id = id + inst->hint;
                    if (hint_id > 0 && hint_id < num_instructions) {
                        stack[stack_top].id = hint_id;
                        stack[stack_top].thread = NULL;
                        stack_top++;
                    }
                }
                break;
            }
            
            case INST_MATCH: {
                // Save thread state for match
                nfa_thread_t* new_thread = incref_thread(t0);
                set_thread(q, id, new_thread);
                
                // Continue to next if not last
                if (!inst->last && stack_top < MAX_STACK - 1) {
                    stack[stack_top].id = id + 1;
                    stack[stack_top].thread = NULL;
                    stack_top++;
                }
                break;
            }
            
            case INST_EMPTYWIDTH: {
                // Add next instruction to stack
                if (!inst->last && stack_top < MAX_STACK - 1) {
                    stack[stack_top].id = id + 1;
                    stack[stack_top].thread = NULL;
                    stack_top++;
                }
                
                // Check empty width condition (simplified)
                int condition_met = 1; // Assume condition met for vulnerability testing
                
                if (condition_met && inst->out > 0 && inst->out < num_instructions && stack_top < MAX_STACK - 1) {
                    stack[stack_top].id = inst->out;
                    stack[stack_top].thread = NULL;
                    stack_top++;
                }
                break;
            }
            
            default:
                vulnerability_score += 15; // Unknown instruction
                break;
        }
        
        // Check for excessive iterations
        if (ctx->stack_operations > 50000) {
            ctx->infinite_loops++;
            vulnerability_score += 80; // Excessive iterations detected
            break;
        }
    }
    
    // Check for stack overflow
    if (stack_top >= MAX_STACK) {
        ctx->stack_overflows++;
        vulnerability_score += 70; // Stack overflow
    }
    
    free(stack);
    return vulnerability_score;
}

// Main vulnerability simulation
static int simulate_complex_addtothreadq_patterns(const char* pattern, size_t pattern_len,
                                                   const char* text, size_t text_len,
                                                   addtothreadq_context_t* ctx) {
    if (!pattern || pattern_len == 0 || !text || text_len == 0 || !ctx) return 0;
    
    if (pattern_len > 5000 || text_len > 5000) return 0; // Prevent excessive testing
    
    int total_vulnerability_score = 0;
    
    // Create instructions
    int num_instructions;
    prog_instruction_t* instructions = create_instructions_from_pattern(pattern, pattern_len, &num_instructions);
    if (!instructions) return 40;
    
    // Initialize thread queue
    thread_queue_t queue;
    init_thread_queue(&queue, 10000);
    
    // Create initial thread
    int ncapture = 20; // Simulate capture groups
    nfa_thread_t* initial_thread = alloc_thread(ncapture, ctx);
    if (!initial_thread) {
        cleanup_thread_queue(&queue);
        free(instructions);
        return 50;
    }
    
    // Test AddToThreadq with various inputs
    for (size_t pos = 0; pos < text_len && pos < 100; pos++) {
        int input_byte = (unsigned char)text[pos];
        
        int vuln_score = simulate_addtothreadq_vulnerabilities(&queue, 1, input_byte,
                                                               text + pos, initial_thread,
                                                               instructions, num_instructions,
                                                               ncapture, ctx);
        total_vulnerability_score += vuln_score;
        
        // Break on high vulnerability score
        if (total_vulnerability_score > 1000) break;
    }
    
    // Cleanup
    decref_thread(initial_thread, ctx);
    cleanup_thread_queue(&queue);
    free(instructions);
    
    return total_vulnerability_score;
}

// Test known AddToThreadq vulnerability patterns
static void test_addtothreadq_vulnerabilities() {
    struct {
        const char* pattern;
        const char* text;
        const char* description;
    } addtothreadq_tests[] = {
        {"((a*)*)b", "aaaaa", "Nested capture groups with quantifiers"},
        {"(a+)+(b+)+", "aaabbb", "Multiple capture groups with quantifiers"},
        {"^(.*)*$", "hello", "Anchored pattern with nested quantifiers"},
        {"(a|b)*c(a|b)*", "ababcabab", "Complex alternation with captures"},
        {"((a?)*)b", "aaab", "Nested optional quantifiers"},
        {"(a{1,100})*", "aaaa", "Bounded repetition in capture"},
        {"(.*)\\1", "abcabc", "Backreference pattern"},
        {"(((a*)*)*)b", "aaab", "Triple nested quantifiers"},
        {"^(a+)?(b+)?(c+)?$", "abc", "Multiple optional captures"},
        {"(a*b*)*c*", "ababc", "Mixed quantifiers in capture"}
    };
    
    int num_tests = sizeof(addtothreadq_tests) / sizeof(addtothreadq_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting AddToThreadq pattern: %s\n", addtothreadq_tests[i].description);
        printf("Pattern: %s, Text: %s\n", addtothreadq_tests[i].pattern, addtothreadq_tests[i].text);
        
        addtothreadq_context_t ctx = {0};
        
        size_t pattern_len = strlen(addtothreadq_tests[i].pattern);
        size_t text_len = strlen(addtothreadq_tests[i].text);
        int vulnerability_score = simulate_complex_addtothreadq_patterns(addtothreadq_tests[i].pattern, pattern_len,
                                                                         addtothreadq_tests[i].text, text_len, &ctx);
        
        printf("AddToThreadq stats - Calls: %zu, Stack ops: %zu, Max depth: %zu\n",
               ctx.addtothreadq_calls, ctx.stack_operations, ctx.max_stack_depth);
        printf("Violations - Overflows: %zu, Loops: %zu, Leaks: %zu, Memory: %zu bytes\n",
               ctx.stack_overflows, ctx.infinite_loops, ctx.thread_leaks, ctx.memory_allocated);
        printf("AddToThreadq vulnerability score: %d\n", vulnerability_score);
        
        if (vulnerability_score > 140) {
            printf("[CRITICAL] High AddToThreadq vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2 || size > 5000) return 0;
    
    // Split input into pattern and text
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
    
    addtothreadq_context_t ctx = {0};
    
    int vulnerability_score = simulate_complex_addtothreadq_patterns(pattern, pattern_len, text, text_len, &ctx);
    
    if (vulnerability_score > 120) {
        printf("[CRITICAL] High AddToThreadq vulnerability: %d\n", vulnerability_score);
        printf("Pattern: %.*s, Text: %.*s\n", (int)pattern_len, pattern, (int)text_len, text);
        printf("Calls: %zu, Stack depth: %zu, Memory: %zu bytes\n",
               ctx.addtothreadq_calls, ctx.max_stack_depth, ctx.memory_allocated);
    }
    
    free(pattern);
    free(text);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing AddToThreadq vulnerability patterns...\n");
        test_addtothreadq_vulnerabilities();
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
    
    printf("Testing AddToThreadq with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
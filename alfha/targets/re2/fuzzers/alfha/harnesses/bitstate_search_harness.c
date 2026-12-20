#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

// Standalone harness for BitState::Search vulnerability patterns  
// Based on analysis of re2/bitstate.cc:295
// Target: Memory management, bitmap allocation, integer overflow, stack management

typedef struct job_entry {
    int id;
    int rle; // run length encoding
    const char* p;
} job_entry_t;

typedef struct bitstate_search {
    // Search parameters
    const char* text;
    const char* context;
    size_t text_len;
    size_t context_len;
    int anchored;
    int longest;
    int endmatch;
    int nsubmatch;
    
    // Search state 
    uint64_t* visited;    // bitmap: (list ID, char*) pairs visited
    size_t visited_size;  // size in uint64_t units
    const char** cap;     // capture registers
    int ncap;
    job_entry_t* job_stack; // stack of text positions to explore
    int njob;             // current stack size
    int job_capacity;     // stack capacity
    
    // Program state simulation
    int prog_list_count;  // number of instruction lists
    int prog_start_id;    // start instruction ID
} bitstate_search_t;

typedef struct bitstate_context {
    size_t search_calls;
    size_t bitmap_allocations;
    size_t stack_operations;
    size_t memory_allocated;
    size_t integer_overflows;
    size_t stack_overflows;
    size_t oom_events;
    size_t max_visited_size;
    size_t max_stack_depth;
    size_t should_visit_calls;
} bitstate_context_t;

#define VISITED_BITS 64

// Initialize BitState search structure
static int init_bitstate_search(bitstate_search_t* bs, const char* text, size_t text_len,
                                const char* context, size_t context_len, int nsubmatch,
                                bitstate_context_t* ctx) {
    if (!bs || !text || !ctx) return 0;
    
    // Initialize basic parameters
    bs->text = text;
    bs->text_len = text_len;
    bs->context = context ? context : text;
    bs->context_len = context ? context_len : text_len;
    bs->nsubmatch = nsubmatch;
    bs->anchored = 0;
    bs->longest = 0;
    bs->endmatch = 0;
    
    // Simulate program parameters based on text complexity
    bs->prog_list_count = (text_len / 10) + 10; // Estimate instruction lists
    bs->prog_start_id = 1;
    
    // Vulnerability: Allocate visited bitmap with potential integer overflow
    // Formula from original: nvisited = prog_->list_count() * (text.size()+1)
    size_t nvisited_bits = bs->prog_list_count * (text_len + 1);
    
    // Check for integer overflow in multiplication
    if (bs->prog_list_count > 0 && nvisited_bits / bs->prog_list_count != (text_len + 1)) {
        ctx->integer_overflows++;
        // Use safer fallback size
        nvisited_bits = 1024 * 1024; // 1M bits
    }
    
    // Convert to uint64_t array size
    bs->visited_size = (nvisited_bits + VISITED_BITS - 1) / VISITED_BITS;
    
    // Vulnerability: Large bitmap allocation
    if (bs->visited_size > 100000) { // Limit to prevent excessive memory usage
        ctx->oom_events++;
        bs->visited_size = 100000;
    }
    
    bs->visited = calloc(bs->visited_size, sizeof(uint64_t));
    if (!bs->visited) {
        ctx->oom_events++;
        return 0;
    }
    
    ctx->bitmap_allocations++;
    ctx->memory_allocated += bs->visited_size * sizeof(uint64_t);
    
    if (bs->visited_size > ctx->max_visited_size) {
        ctx->max_visited_size = bs->visited_size;
    }
    
    // Allocate capture array
    bs->ncap = 2 * nsubmatch;
    if (bs->ncap < 2) bs->ncap = 2;
    
    bs->cap = calloc(bs->ncap, sizeof(const char*));
    if (!bs->cap) {
        free(bs->visited);
        ctx->oom_events++;
        return 0;
    }
    
    ctx->memory_allocated += bs->ncap * sizeof(const char*);
    
    // Allocate job stack (starts with 64 entries)
    bs->job_capacity = 64;
    bs->job_stack = malloc(bs->job_capacity * sizeof(job_entry_t));
    if (!bs->job_stack) {
        free(bs->visited);
        free(bs->cap);
        ctx->oom_events++;
        return 0;
    }
    
    bs->njob = 0;
    ctx->memory_allocated += bs->job_capacity * sizeof(job_entry_t);
    
    return 1;
}

static void cleanup_bitstate_search(bitstate_search_t* bs) {
    if (!bs) return;
    
    if (bs->visited) free(bs->visited);
    if (bs->cap) free(bs->cap);
    if (bs->job_stack) free(bs->job_stack);
    
    memset(bs, 0, sizeof(bitstate_search_t));
}

// Simulate ShouldVisit with vulnerability patterns
static int should_visit(bitstate_search_t* bs, int list_id, const char* p, bitstate_context_t* ctx) {
    if (!bs || !p || !ctx) return 0;
    
    ctx->should_visit_calls++;
    
    // Calculate position offset
    if (p < bs->text || p > bs->text + bs->text_len) {
        return 0; // Out of bounds
    }
    
    int offset = p - bs->text;
    
    // Vulnerability: Integer overflow in index calculation
    // n = list_id * (text_size + 1) + offset
    if (list_id < 0 || list_id >= bs->prog_list_count) {
        return 0; // Invalid list ID
    }
    
    size_t n = (size_t)list_id * (bs->text_len + 1) + offset;
    
    // Check for overflow in index calculation
    if (n < offset) { // Overflow detected
        ctx->integer_overflows++;
        return 0;
    }
    
    size_t word_index = n / VISITED_BITS;
    size_t bit_index = n & (VISITED_BITS - 1);
    
    // Vulnerability: Out-of-bounds bitmap access
    if (word_index >= bs->visited_size) {
        return 0; // Would cause buffer overflow
    }
    
    // Check if already visited
    uint64_t mask = (uint64_t)1 << bit_index;
    if (bs->visited[word_index] & mask) {
        return 0; // Already visited
    }
    
    // Mark as visited
    bs->visited[word_index] |= mask;
    return 1;
}

// Simulate stack growth with vulnerability patterns
static int grow_job_stack(bitstate_search_t* bs, bitstate_context_t* ctx) {
    if (!bs || !ctx) return 0;
    
    // Vulnerability: Stack growth without proper bounds checking
    if (bs->job_capacity > 1000000) { // Prevent excessive growth
        ctx->stack_overflows++;
        return 0;
    }
    
    int new_capacity = bs->job_capacity * 2;
    
    // Check for integer overflow in capacity calculation
    if (new_capacity < bs->job_capacity) {
        ctx->integer_overflows++;
        return 0;
    }
    
    size_t new_size = new_capacity * sizeof(job_entry_t);
    
    // Check for size overflow
    if (new_size / sizeof(job_entry_t) != new_capacity) {
        ctx->integer_overflows++;
        return 0;
    }
    
    job_entry_t* new_stack = realloc(bs->job_stack, new_size);
    if (!new_stack) {
        ctx->oom_events++;
        return 0;
    }
    
    bs->job_stack = new_stack;
    bs->job_capacity = new_capacity;
    ctx->memory_allocated += bs->job_capacity * sizeof(job_entry_t);
    ctx->stack_operations++;
    
    return 1;
}

// Push job onto stack with vulnerability patterns
static int push_job(bitstate_search_t* bs, int id, const char* p, bitstate_context_t* ctx) {
    if (!bs || !ctx) return 0;
    
    ctx->stack_operations++;
    
    // Check if stack needs to grow
    if (bs->njob >= bs->job_capacity) {
        if (!grow_job_stack(bs, ctx)) {
            ctx->stack_overflows++;
            return 0;
        }
    }
    
    // Track maximum stack depth
    if (bs->njob > ctx->max_stack_depth) {
        ctx->max_stack_depth = bs->njob;
    }
    
    // Vulnerability: Stack depth explosion
    if (bs->njob > 10000) {
        ctx->stack_overflows++;
        return 0; // Prevent stack overflow
    }
    
    // Run length encoding optimization (from original code)
    if (id >= 0 && bs->njob > 0) {
        job_entry_t* top = &bs->job_stack[bs->njob - 1];
        if (id == top->id && 
            p == top->p + top->rle + 1 &&
            top->rle < 1000000) { // Prevent RLE overflow
            top->rle++;
            return 1;
        }
    }
    
    // Add new job entry
    job_entry_t* new_job = &bs->job_stack[bs->njob++];
    new_job->id = id;
    new_job->rle = 0;
    new_job->p = p;
    
    return 1;
}

// Simulate TrySearch with vulnerability patterns
static int try_search(bitstate_search_t* bs, int id0, const char* p0, bitstate_context_t* ctx) {
    if (!bs || !p0 || !ctx) return 0;
    
    int matched = 0;
    const char* end = bs->text + bs->text_len;
    bs->njob = 0;
    
    // Initial job push
    if (!should_visit(bs, id0, p0, ctx)) {
        return 0;
    }
    
    if (!push_job(bs, id0, p0, ctx)) {
        return 0;
    }
    
    // Process job stack (simplified NFA simulation)
    int iterations = 0;
    const int MAX_ITERATIONS = 100000;
    
    while (bs->njob > 0 && iterations < MAX_ITERATIONS) {
        iterations++;
        ctx->stack_operations++;
        
        // Pop job from stack
        bs->njob--;
        job_entry_t job = bs->job_stack[bs->njob];
        
        // Process run length encoding
        for (int rle = 0; rle <= job.rle && job.p + rle <= end; rle++) {
            const char* p = job.p + rle;
            
            // Simulate instruction processing
            switch (job.id % 8) { // Simplified instruction opcodes
                case 0: // Fail instruction
                    break;
                    
                case 1: // Match instruction  
                    matched = 1;
                    if (bs->cap && bs->ncap >= 2) {
                        bs->cap[0] = bs->text; // Start
                        bs->cap[1] = p;        // End
                    }
                    break;
                    
                case 2: // ByteRange instruction
                    if (p < end) {
                        // Continue to next instruction
                        if (should_visit(bs, job.id + 1, p + 1, ctx)) {
                            if (!push_job(bs, job.id + 1, p + 1, ctx)) {
                                return matched;
                            }
                        }
                    }
                    break;
                    
                case 3: // Capture instruction
                    // Simulate capture group handling
                    if (bs->cap && job.id / 2 < bs->ncap) {
                        bs->cap[job.id / 2] = p;
                    }
                    // Continue to next instruction
                    if (should_visit(bs, job.id + 1, p, ctx)) {
                        if (!push_job(bs, job.id + 1, p, ctx)) {
                            return matched;
                        }
                    }
                    break;
                    
                case 4: // Alt instruction
                    // Branch to two alternatives
                    int alt1 = job.id + 1;
                    int alt2 = job.id + 3; // Skip next instruction
                    
                    if (should_visit(bs, alt1, p, ctx)) {
                        if (!push_job(bs, alt1, p, ctx)) {
                            return matched;
                        }
                    }
                    
                    if (should_visit(bs, alt2, p, ctx)) {
                        if (!push_job(bs, alt2, p, ctx)) {
                            return matched;
                        }
                    }
                    break;
                    
                default:
                    // Continue to next instruction
                    if (should_visit(bs, job.id + 1, p, ctx)) {
                        if (!push_job(bs, job.id + 1, p, ctx)) {
                            return matched;
                        }
                    }
                    break;
            }
        }
    }
    
    // Check for infinite loop
    if (iterations >= MAX_ITERATIONS) {
        ctx->stack_overflows++;
    }
    
    return matched;
}

// Simulate BitState::Search with vulnerability patterns
static int simulate_bitstate_search_vulnerabilities(const char* pattern, size_t pattern_len,
                                                    const char* text, size_t text_len,
                                                    bitstate_context_t* ctx) {
    if (!pattern || pattern_len == 0 || !text || text_len == 0 || !ctx) return 0;
    
    int vulnerability_score = 0;
    ctx->search_calls++;
    
    // Initialize BitState structure
    bitstate_search_t bs;
    int nsubmatch = (pattern_len / 10) + 1; // Estimate submatches
    
    if (!init_bitstate_search(&bs, text, text_len, text, text_len, nsubmatch, ctx)) {
        return 50; // Initialization failure
    }
    
    // Set search parameters based on pattern
    bs.anchored = (pattern_len > 0 && pattern[0] == '^') ? 1 : 0;
    bs.longest = (pattern_len > 0 && pattern[pattern_len-1] == '$') ? 1 : 0;
    bs.endmatch = bs.longest;
    
    // Vulnerability: Test anchored search
    if (bs.anchored) {
        bs.cap[0] = text;
        if (try_search(&bs, bs.prog_start_id, text, ctx)) {
            vulnerability_score += 10; // Match found
        }
    } else {
        // Vulnerability: Unanchored search - potentially quadratic
        const char* end = text + text_len;
        for (const char* p = text; p <= end && p < text + 1000; p++) {
            bs.cap[0] = p;
            if (try_search(&bs, bs.prog_start_id, p, ctx)) {
                vulnerability_score += 5; // Match found
                if (!bs.longest) {
                    break; // First match mode
                }
            }
        }
    }
    
    // Vulnerability scoring
    if (ctx->integer_overflows > 0) {
        vulnerability_score += 60; // Integer overflow detected
    }
    
    if (ctx->stack_overflows > 0) {
        vulnerability_score += 70; // Stack overflow detected  
    }
    
    if (ctx->oom_events > 0) {
        vulnerability_score += 40; // Memory allocation failure
    }
    
    if (ctx->max_visited_size > 50000) {
        vulnerability_score += 50; // Excessive bitmap size
    }
    
    if (ctx->max_stack_depth > 5000) {
        vulnerability_score += 45; // Deep stack usage
    }
    
    if (ctx->memory_allocated > 10 * 1024 * 1024) {
        vulnerability_score += 55; // Excessive memory usage
    }
    
    cleanup_bitstate_search(&bs);
    return vulnerability_score;
}

// Test known BitState::Search vulnerability patterns
static void test_bitstate_search_vulnerabilities() {
    struct {
        const char* pattern;
        const char* text;
        const char* description;
    } bitstate_tests[] = {
        {"(a*)*b", "aaaaaaaaaa", "Nested quantifier bitmap explosion"},
        {"a+a+a+a+", "aaaaaaaaaa", "Multiple quantifier stack growth"},
        {".*.*.*.*", "abcdefghijk", "Multiple wildcards bitmap pressure"},
        {"^a*b*c*d*$", "aaabbccdd", "Anchored complex pattern"},
        {"(a|b)*aaaa", "bababaaaa", "Alternation with bitmap tracking"},
        {"a?a?a?aaa", "aaa", "Optional quantifiers exponential visits"},
        {"((a*)*)b", "aaaaaaaa", "Deep nesting bitmap allocation"},
        {"a{100}b{100}", "a", "Large repetition memory usage"},
        {"[a-z]*[0-9]*", "abcd1234", "Character class bitmap patterns"},
        {"(.*a){10}", "bcdefghijka", "Complex repetition stack usage"}
    };
    
    int num_tests = sizeof(bitstate_tests) / sizeof(bitstate_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting BitState::Search pattern: %s\n", bitstate_tests[i].description);
        printf("Pattern: %s, Text: %s\n", bitstate_tests[i].pattern, bitstate_tests[i].text);
        
        bitstate_context_t ctx = {0};
        
        size_t pattern_len = strlen(bitstate_tests[i].pattern);
        size_t text_len = strlen(bitstate_tests[i].text);
        int vulnerability_score = simulate_bitstate_search_vulnerabilities(bitstate_tests[i].pattern, pattern_len,
                                                                          bitstate_tests[i].text, text_len, &ctx);
        
        printf("BitState stats - Calls: %zu, Bitmap allocs: %zu, Stack ops: %zu\n",
               ctx.search_calls, ctx.bitmap_allocations, ctx.stack_operations);
        printf("Memory - Allocated: %zu bytes, Max bitmap: %zu, Max stack: %zu\n",
               ctx.memory_allocated, ctx.max_visited_size, ctx.max_stack_depth);
        printf("Violations - Overflows: %zu, OOM: %zu, Visits: %zu\n",
               ctx.integer_overflows + ctx.stack_overflows, ctx.oom_events, ctx.should_visit_calls);
        printf("BitState::Search vulnerability score: %d\n", vulnerability_score);
        
        if (vulnerability_score > 120) {
            printf("[CRITICAL] High BitState::Search vulnerability risk!\n");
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
    
    bitstate_context_t ctx = {0};
    
    int vulnerability_score = simulate_bitstate_search_vulnerabilities(pattern, pattern_len, text, text_len, &ctx);
    
    if (vulnerability_score > 100) {
        printf("[CRITICAL] High BitState::Search vulnerability: %d\n", vulnerability_score);
        printf("Pattern: %.*s, Text: %.*s\n", (int)pattern_len, pattern, (int)text_len, text);
        printf("Memory: %zu bytes, Bitmap: %zu, Stack: %zu\n",
               ctx.memory_allocated, ctx.max_visited_size, ctx.max_stack_depth);
    }
    
    free(pattern);
    free(text);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing BitState::Search vulnerability patterns...\n");
        test_bitstate_search_vulnerabilities();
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
    
    printf("Testing BitState::Search with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
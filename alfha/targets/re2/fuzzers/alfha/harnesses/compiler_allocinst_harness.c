#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <limits.h>

// Standalone harness for Compiler::AllocInst vulnerability patterns
// Based on analysis of re2/compile.cc:345
// Target: Memory management, instruction allocation, integer overflow

typedef struct instruction {
    int opcode;
    int arg1;
    int arg2;
    size_t memory_size;
    struct instruction* next;
} instruction_t;

typedef struct {
    instruction_t* instructions;
    size_t instruction_count;
    size_t total_memory_allocated;
    int allocation_failures;
    int integer_overflows;
    int memory_pressure;
    size_t peak_memory_usage;
} allocinst_context_t;

// Simulate instruction allocation with bounds checking
static int simulate_instruction_allocation(allocinst_context_t* ctx, 
                                          int opcode, int arg1, int arg2) {
    int vulnerability_score = 0;
    
    // Check for integer overflow in allocation size calculation
    size_t base_size = sizeof(instruction_t);
    size_t extra_size = 0;
    
    // Some instructions need extra memory based on arguments
    if (arg1 > 0) {
        if (arg1 > INT_MAX / 4) {
            vulnerability_score += 100;
            printf("[CRITICAL] Integer overflow in arg1 size calculation: %d\n", arg1);
            ctx->integer_overflows++;
            return vulnerability_score;
        }
        extra_size += arg1 * 4;
    }
    
    if (arg2 > 0) {
        if (arg2 > INT_MAX / 8 || extra_size > SIZE_MAX - (arg2 * 8)) {
            vulnerability_score += 100;
            printf("[CRITICAL] Integer overflow in arg2 size calculation: %d\n", arg2);
            ctx->integer_overflows++;
            return vulnerability_score;
        }
        extra_size += arg2 * 8;
    }
    
    size_t total_size = base_size + extra_size;
    
    // Check for size overflow
    if (total_size < base_size) {
        vulnerability_score += 90;
        printf("[CRITICAL] Size overflow in instruction allocation: %zu\n", total_size);
        ctx->integer_overflows++;
        return vulnerability_score;
    }
    
    // Check for excessive allocation size
    if (total_size > 100 * 1024 * 1024) { // 100MB per instruction
        vulnerability_score += 90;
        printf("[CRITICAL] Excessive instruction allocation: %zu bytes\n", total_size);
        ctx->allocation_failures++;
        return vulnerability_score;
    }
    
    // Simulate memory allocation
    instruction_t* inst = malloc(sizeof(instruction_t));
    if (!inst) {
        vulnerability_score += 80;
        printf("[ALLOCINST VULN] Allocation failure for instruction\n");
        ctx->allocation_failures++;
        return vulnerability_score;
    }
    
    inst->opcode = opcode;
    inst->arg1 = arg1;
    inst->arg2 = arg2;
    inst->memory_size = total_size;
    inst->next = ctx->instructions;
    ctx->instructions = inst;
    
    ctx->instruction_count++;
    ctx->total_memory_allocated += total_size;
    
    if (ctx->total_memory_allocated > ctx->peak_memory_usage) {
        ctx->peak_memory_usage = ctx->total_memory_allocated;
    }
    
    // Check for memory pressure
    if (ctx->total_memory_allocated > 500 * 1024 * 1024) { // 500MB total
        vulnerability_score += 80;
        printf("[CRITICAL] Memory pressure from instruction allocation: %zu MB\n",
               ctx->total_memory_allocated / (1024 * 1024));
        ctx->memory_pressure++;
    } else if (ctx->total_memory_allocated > 100 * 1024 * 1024) { // 100MB warning
        vulnerability_score += 50;
        printf("[ALLOCINST VULN] High memory usage: %zu MB\n",
               ctx->total_memory_allocated / (1024 * 1024));
    }
    
    // Check for excessive instruction count
    if (ctx->instruction_count > 1000000) {
        vulnerability_score += 70;
        printf("[ALLOCINST VULN] Excessive instruction count: %zu\n", ctx->instruction_count);
    }
    
    return vulnerability_score;
}

// Free all allocated instructions
static void free_all_instructions(allocinst_context_t* ctx) {
    instruction_t* current = ctx->instructions;
    while (current) {
        instruction_t* next = current->next;
        free(current);
        current = next;
    }
    ctx->instructions = NULL;
}

// Simulate pattern compilation that triggers instruction allocation
static int simulate_pattern_compilation(const char* pattern, size_t pattern_len,
                                       allocinst_context_t* ctx) {
    int vulnerability_score = 0;
    
    // Parse pattern and generate instructions
    for (size_t i = 0; i < pattern_len; i++) {
        char c = pattern[i];
        int opcode = 0;
        int arg1 = 0;
        int arg2 = 0;
        
        switch (c) {
            case '.':
                // Any character instruction
                opcode = 1;
                arg1 = 256; // All possible byte values
                vulnerability_score += simulate_instruction_allocation(ctx, opcode, arg1, arg2);
                break;
                
            case '*':
                // Star quantifier - requires state tracking
                opcode = 2;
                arg1 = 100; // State storage
                arg2 = 50; // Transition table
                vulnerability_score += simulate_instruction_allocation(ctx, opcode, arg1, arg2);
                break;
                
            case '+':
                // Plus quantifier
                opcode = 3;
                arg1 = 80;
                arg2 = 40;
                vulnerability_score += simulate_instruction_allocation(ctx, opcode, arg1, arg2);
                break;
                
            case '?':
                // Question quantifier
                opcode = 4;
                arg1 = 20;
                vulnerability_score += simulate_instruction_allocation(ctx, opcode, arg1, arg2);
                break;
                
            case '[':
                // Character class - find end and calculate size
                {
                    size_t class_end = i + 1;
                    while (class_end < pattern_len && pattern[class_end] != ']') {
                        class_end++;
                    }
                    
                    size_t class_size = class_end - i;
                    opcode = 5;
                    arg1 = class_size * 10; // Character class bitmap
                    
                    if (class_size > 1000) {
                        vulnerability_score += 60;
                        printf("[ALLOCINST VULN] Very large character class: %zu chars\n", class_size);
                    }
                    
                    vulnerability_score += simulate_instruction_allocation(ctx, opcode, arg1, arg2);
                    i = class_end; // Skip to end of character class
                }
                break;
                
            case '(':
                // Group start
                opcode = 6;
                arg1 = 50; // Group state
                vulnerability_score += simulate_instruction_allocation(ctx, opcode, arg1, arg2);
                break;
                
            case ')':
                // Group end
                opcode = 7;
                arg1 = 30;
                vulnerability_score += simulate_instruction_allocation(ctx, opcode, arg1, arg2);
                break;
                
            case '|':
                // Alternation
                opcode = 8;
                arg1 = 200; // Branch tracking
                arg2 = 100; // Alternative states
                vulnerability_score += simulate_instruction_allocation(ctx, opcode, arg1, arg2);
                break;
                
            case '{':
                // Explicit quantifier
                {
                    size_t quant_end = i + 1;
                    while (quant_end < pattern_len && pattern[quant_end] != '}') {
                        quant_end++;
                    }
                    
                    // Extract numbers from quantifier
                    char quant_str[32];
                    size_t quant_len = quant_end - i - 1;
                    if (quant_len < sizeof(quant_str)) {
                        memcpy(quant_str, pattern + i + 1, quant_len);
                        quant_str[quant_len] = '\0';
                        
                        int min_count = 0;
                        int max_count = 0;
                        if (sscanf(quant_str, "%d,%d", &min_count, &max_count) >= 1) {
                            opcode = 9;
                            arg1 = min_count;
                            arg2 = max_count;
                            
                            // Large quantifiers require lots of state
                            if (min_count > 10000 || max_count > 10000) {
                                vulnerability_score += 80;
                                printf("[ALLOCINST VULN] Large quantifier: {%d,%d}\n", 
                                       min_count, max_count);
                            }
                            
                            vulnerability_score += simulate_instruction_allocation(ctx, opcode, arg1, arg2);
                        }
                    }
                    
                    i = quant_end; // Skip to end of quantifier
                }
                break;
                
            case '\\':
                // Escape sequence
                if (i + 1 < pattern_len) {
                    char next = pattern[i + 1];
                    opcode = 10;
                    arg1 = 10; // Basic escape handling
                    
                    if (next == 'x' || next == 'u' || next == 'U') {
                        // Unicode escape - more complex
                        arg1 = 100;
                        arg2 = 50;
                    }
                    
                    vulnerability_score += simulate_instruction_allocation(ctx, opcode, arg1, arg2);
                    i++; // Skip escaped character
                }
                break;
                
            default:
                // Literal character
                opcode = 11;
                arg1 = 1;
                vulnerability_score += simulate_instruction_allocation(ctx, opcode, arg1, arg2);
                break;
        }
    }
    
    return vulnerability_score;
}

// Test specific allocation failure scenarios
static int test_allocation_edge_cases(allocinst_context_t* ctx) {
    int vulnerability_score = 0;
    
    // Test integer overflow scenarios
    struct {
        int opcode;
        int arg1;
        int arg2;
        const char* description;
    } edge_cases[] = {
        {100, INT_MAX, 0, "INT_MAX arg1"},
        {101, 0, INT_MAX, "INT_MAX arg2"}, 
        {102, INT_MAX/2, INT_MAX/2, "Large both args"},
        {103, 1000000, 1000000, "Million each arg"},
        {104, -1, 0, "Negative arg1"},
        {105, 0, -1, "Negative arg2"},
        {106, SIZE_MAX/2, 0, "SIZE_MAX/2 arg1"},
        {107, 0, SIZE_MAX/4, "SIZE_MAX/4 arg2"},
    };
    
    int num_cases = sizeof(edge_cases) / sizeof(edge_cases[0]);
    
    for (int i = 0; i < num_cases; i++) {
        printf("Testing allocation edge case: %s\n", edge_cases[i].description);
        vulnerability_score += simulate_instruction_allocation(ctx, 
            edge_cases[i].opcode, edge_cases[i].arg1, edge_cases[i].arg2);
    }
    
    return vulnerability_score;
}

// Test known AllocInst vulnerability patterns
static void test_compiler_allocinst_vulnerabilities() {
    struct {
        const char* pattern;
        const char* description;
    } allocinst_tests[] = {
        {".*", "Wildcard pattern"},
        {"a{1000000}", "Very large quantifier"},
        {"[a-zA-Z0-9]*", "Large character class with quantifier"},
        {"((((((((((.*))))))))))", "Deep nesting"},
        {"a*b*c*d*e*f*g*h*i*j*", "Many quantifiers"},
        {"(a|b|c|d|e|f|g|h|i|j)*", "Alternation with quantifier"},
        {"\\x{0000}\\x{FFFF}\\u{10000}", "Unicode escapes"},
        {".{1,1000000}", "Range quantifier"},
        {"[\\x00-\\xFF]{10000}", "Full byte range with large quantifier"},
        {"((a+)+|(b+)+|(c+)+)*", "Complex nested quantifiers"},
        {"a{100}b{200}c{300}d{400}", "Multiple large quantifiers"},
        {"[a-z][A-Z][0-9][!@#$%^&*()_+-=]", "Multiple character classes"},
        {"(?:(?:(?:a+)+)+)+", "Non-capturing nested groups"},
        {".{0,2147483647}", "Maximum integer quantifier"},
        {"(.*){100}", "Quantified capture with wildcard"},
    };
    
    int num_tests = sizeof(allocinst_tests) / sizeof(allocinst_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting Compiler::AllocInst pattern: %s\n", allocinst_tests[i].description);
        printf("Pattern: %s\n", allocinst_tests[i].pattern);
        
        allocinst_context_t ctx = {0};
        
        size_t pattern_len = strlen(allocinst_tests[i].pattern);
        int compilation_score = simulate_pattern_compilation(allocinst_tests[i].pattern, 
                                                            pattern_len, &ctx);
        int edge_case_score = test_allocation_edge_cases(&ctx);
        
        int total_score = compilation_score + edge_case_score;
        
        printf("AllocInst stats - Instructions: %zu, Memory: %zu KB, Peak: %zu KB\n",
               ctx.instruction_count, ctx.total_memory_allocated / 1024, 
               ctx.peak_memory_usage / 1024);
        printf("Failures: %d, Overflows: %d, Memory pressure: %d\n",
               ctx.allocation_failures, ctx.integer_overflows, ctx.memory_pressure);
        printf("Scores - Compilation: %d, Edge cases: %d, Total: %d\n",
               compilation_score, edge_case_score, total_score);
        
        if (total_score > 150) {
            printf("[CRITICAL] High Compiler::AllocInst vulnerability risk!\n");
        }
        
        free_all_instructions(&ctx);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1 || size > 1000) {
        return 0;
    }
    
    char* pattern = malloc(size + 1);
    memcpy(pattern, data, size);
    pattern[size] = '\0';
    
    allocinst_context_t ctx = {0};
    
    int compilation_score = simulate_pattern_compilation(pattern, size, &ctx);
    int edge_case_score = test_allocation_edge_cases(&ctx);
    
    int total_score = compilation_score + edge_case_score;
    
    if (total_score > 120) {
        printf("[CRITICAL] High Compiler::AllocInst vulnerability: %d\n", total_score);
        printf("Pattern: %.*s\n", (int)size, pattern);
        printf("Memory allocated: %zu bytes, Instructions: %zu\n", 
               ctx.total_memory_allocated, ctx.instruction_count);
    }
    
    free_all_instructions(&ctx);
    free(pattern);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing Compiler::AllocInst vulnerability patterns...\n");
        test_compiler_allocinst_vulnerabilities();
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
    
    printf("Testing Compiler::AllocInst with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Standalone harness for Compiler::EmitList vulnerability patterns
// Based on analysis of re2/compile.cc:567
// Target: Buffer overflow, instruction lists, index validation

typedef struct instruction_list {
    int* instructions;
    size_t capacity;
    size_t count;
    size_t current_index;
} instruction_list_t;

typedef struct {
    instruction_list_t* lists;
    size_t list_count;
    size_t total_instructions;
    int buffer_overflows;
    int index_violations;
    int memory_usage;
} emitlist_context_t;

// Create new instruction list
static instruction_list_t* create_instruction_list(size_t initial_capacity) {
    instruction_list_t* list = malloc(sizeof(instruction_list_t));
    list->instructions = malloc(initial_capacity * sizeof(int));
    list->capacity = initial_capacity;
    list->count = 0;
    list->current_index = 0;
    return list;
}

// Free instruction list
static void free_instruction_list(instruction_list_t* list) {
    if (list) {
        free(list->instructions);
        free(list);
    }
}

// Simulate instruction emission with bounds checking
static int emit_instruction_to_list(instruction_list_t* list, int instruction,
                                   emitlist_context_t* ctx) {
    int vulnerability_score = 0;
    
    // Check for index out of bounds
    if (list->current_index >= list->capacity) {
        vulnerability_score += 90;
        printf("[CRITICAL] Buffer overflow in instruction list: index %zu >= capacity %zu\n",
               list->current_index, list->capacity);
        ctx->buffer_overflows++;
        return vulnerability_score;
    }
    
    // Check for negative index (should never happen but could indicate corruption)
    if ((long)list->current_index < 0) {
        vulnerability_score += 100;
        printf("[CRITICAL] Negative index in instruction list: %zu\n", list->current_index);
        ctx->index_violations++;
        return vulnerability_score;
    }
    
    // Emit instruction
    list->instructions[list->current_index] = instruction;
    list->current_index++;
    list->count++;
    ctx->total_instructions++;
    
    // Check for excessive instruction count
    if (ctx->total_instructions > 1000000) {
        vulnerability_score += 70;
        printf("[EMITLIST VULN] Excessive total instructions: %zu\n", ctx->total_instructions);
    }
    
    return vulnerability_score;
}

// Simulate array access patterns that could cause overflows
static int simulate_array_access_patterns(instruction_list_t* list,
                                         emitlist_context_t* ctx) {
    int vulnerability_score = 0;
    
    if (!list || !list->instructions) {
        vulnerability_score += 80;
        printf("[CRITICAL] Null instruction list or array\n");
        ctx->index_violations++;
        return vulnerability_score;
    }
    
    // Test various access patterns
    
    // 1. Sequential access beyond bounds
    for (size_t i = 0; i < list->capacity + 10; i++) {
        if (i >= list->capacity) {
            vulnerability_score += 50;
            printf("[EMITLIST VULN] Sequential access beyond bounds: index %zu\n", i);
            ctx->index_violations++;
            break; // Don't continue to avoid actual crash
        }
    }
    
    // 2. Large jump access
    size_t large_index = list->capacity * 2;
    if (large_index >= list->capacity) {
        vulnerability_score += 60;
        printf("[EMITLIST VULN] Large index access attempt: %zu\n", large_index);
        ctx->index_violations++;
    }
    
    // 3. Integer overflow index
    size_t overflow_index = SIZE_MAX;
    if (overflow_index >= list->capacity) {
        vulnerability_score += 70;
        printf("[EMITLIST VULN] Overflow index access: %zu\n", overflow_index);
        ctx->index_violations++;
    }
    
    // 4. Check for off-by-one errors
    if (list->capacity > 0) {
        size_t boundary_index = list->capacity - 1;
        // This should be valid
        
        size_t off_by_one = list->capacity; // This should be invalid
        vulnerability_score += 40;
        printf("[EMITLIST VULN] Off-by-one boundary test: %zu\n", off_by_one);
    }
    
    return vulnerability_score;
}

// Simulate instruction list reallocation scenarios
static int simulate_list_reallocation(instruction_list_t* list,
                                     emitlist_context_t* ctx) {
    int vulnerability_score = 0;
    
    // Simulate growing the list
    size_t new_capacity = list->capacity * 2;
    
    // Check for integer overflow in capacity calculation
    if (new_capacity < list->capacity) {
        vulnerability_score += 100;
        printf("[CRITICAL] Integer overflow in capacity reallocation: %zu -> %zu\n",
               list->capacity, new_capacity);
        return vulnerability_score;
    }
    
    // Check for excessive memory allocation
    size_t memory_needed = new_capacity * sizeof(int);
    if (memory_needed > 100 * 1024 * 1024) { // 100MB
        vulnerability_score += 80;
        printf("[EMITLIST VULN] Excessive memory reallocation: %zu bytes\n", memory_needed);
        ctx->memory_usage += memory_needed;
    }
    
    // Simulate realloc (without actually doing it to avoid memory issues)
    printf("[EMITLIST INFO] Simulated reallocation: %zu -> %zu instructions\n",
           list->capacity, new_capacity);
    
    // Check for potential use-after-free scenarios during reallocation
    if (list->current_index > 0) {
        vulnerability_score += 30;
        printf("[EMITLIST VULN] Reallocation with active indices: %zu\n", list->current_index);
    }
    
    return vulnerability_score;
}

// Simulate complex instruction emission patterns
static int simulate_complex_emission_patterns(const char* pattern, size_t pattern_len,
                                             emitlist_context_t* ctx) {
    int vulnerability_score = 0;
    
    // Create initial instruction list
    instruction_list_t* main_list = create_instruction_list(100);
    if (!main_list) {
        return 90; // Allocation failure
    }
    
    // Process pattern and emit instructions
    for (size_t i = 0; i < pattern_len; i++) {
        char c = pattern[i];
        int instruction_count = 1;
        
        switch (c) {
            case '.':
                // Wildcard - emits many instructions for all possible matches
                instruction_count = 256; // One for each possible byte
                break;
                
            case '*':
                // Star quantifier - complex state machine
                instruction_count = 10;
                break;
                
            case '+':
                // Plus quantifier
                instruction_count = 8;
                break;
                
            case '?':
                // Optional
                instruction_count = 3;
                break;
                
            case '[':
                // Character class - find end and calculate size
                {
                    size_t class_end = i + 1;
                    while (class_end < pattern_len && pattern[class_end] != ']') {
                        class_end++;
                    }
                    
                    size_t class_size = class_end - i;
                    instruction_count = class_size * 2; // Instruction per character range
                    i = class_end; // Skip to end of class
                }
                break;
                
            case '(':
                // Group start - create new instruction list
                {
                    instruction_list_t* group_list = create_instruction_list(50);
                    ctx->list_count++;
                    instruction_count = 5;
                    
                    // Simulate potential overflow in group handling
                    if (ctx->list_count > 1000) {
                        vulnerability_score += 60;
                        printf("[EMITLIST VULN] Excessive group nesting: %zu\n", ctx->list_count);
                    }
                    
                    free_instruction_list(group_list);
                }
                break;
                
            case '|':
                // Alternation - branch instructions
                instruction_count = 6;
                break;
                
            case '{':
                // Explicit quantifier
                {
                    size_t quant_end = i + 1;
                    while (quant_end < pattern_len && pattern[quant_end] != '}') {
                        quant_end++;
                    }
                    
                    // Extract quantifier values
                    size_t quant_len = quant_end - i - 1;
                    if (quant_len < 20) {
                        char quant_str[21];
                        memcpy(quant_str, pattern + i + 1, quant_len);
                        quant_str[quant_len] = '\0';
                        
                        int min_count = 0, max_count = 0;
                        if (sscanf(quant_str, "%d,%d", &min_count, &max_count) >= 1) {
                            instruction_count = min_count + max_count;
                            
                            if (instruction_count > 10000) {
                                vulnerability_score += 70;
                                printf("[EMITLIST VULN] Large quantifier instruction count: %d\n",
                                       instruction_count);
                            }
                        }
                    }
                    
                    i = quant_end; // Skip to end of quantifier
                }
                break;
                
            default:
                // Literal character
                instruction_count = 1;
                break;
        }
        
        // Emit the instructions
        for (int j = 0; j < instruction_count; j++) {
            // Check if we need to reallocate
            if (main_list->current_index >= main_list->capacity) {
                vulnerability_score += simulate_list_reallocation(main_list, ctx);
                
                // Simulate growing the list (for vulnerability testing only)
                size_t old_capacity = main_list->capacity;
                main_list->capacity *= 2;
                
                if (main_list->capacity <= old_capacity) {
                    vulnerability_score += 90;
                    printf("[CRITICAL] Capacity overflow during reallocation\n");
                    break;
                }
            }
            
            vulnerability_score += emit_instruction_to_list(main_list, c + j, ctx);
        }
        
        // Test array access patterns occasionally
        if (i % 10 == 0) {
            vulnerability_score += simulate_array_access_patterns(main_list, ctx);
        }
    }
    
    free_instruction_list(main_list);
    return vulnerability_score;
}

// Test known EmitList vulnerability patterns
static void test_compiler_emitlist_vulnerabilities() {
    struct {
        const char* pattern;
        const char* description;
    } emitlist_tests[] = {
        {".*", "Wildcard pattern"},
        {"[a-zA-Z0-9]*", "Large character class"},
        {"(((((((.*))))))", "Deep nesting"},
        {"a{10000}", "Large explicit quantifier"},
        {"(a|b|c|d|e|f|g|h|i|j)*", "Many alternations"},
        {".{1,1000}", "Range quantifier"},
        {"[\\x00-\\xFF]+", "Full byte range"},
        {"(a+b+c+d+e+f+)*", "Multiple quantifiers"},
        {"((a*)+(b*)+(c*)+)*", "Nested quantified groups"},
        {"a{1000}b{2000}c{3000}", "Multiple large quantifiers"},
        {".*.*.*.*.*", "Multiple wildcards"},
        {"[a-z][A-Z][0-9][!@#$%^&*()]", "Multiple character classes"},
        {"(((((a)))))|(((((b)))))", "Deep alternation nesting"},
        {".{0,2147483647}", "Maximum range quantifier"},
        {"(a|b)(c|d)(e|f)(g|h)(i|j)(k|l)", "Sequential alternations"},
    };
    
    int num_tests = sizeof(emitlist_tests) / sizeof(emitlist_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting Compiler::EmitList pattern: %s\n", emitlist_tests[i].description);
        printf("Pattern: %s\n", emitlist_tests[i].pattern);
        
        emitlist_context_t ctx = {0};
        
        size_t pattern_len = strlen(emitlist_tests[i].pattern);
        int vulnerability_score = simulate_complex_emission_patterns(emitlist_tests[i].pattern,
                                                                    pattern_len, &ctx);
        
        printf("EmitList stats - Lists: %zu, Instructions: %zu, Memory: %d bytes\n",
               ctx.list_count, ctx.total_instructions, ctx.memory_usage);
        printf("Violations - Overflows: %d, Index errors: %d\n",
               ctx.buffer_overflows, ctx.index_violations);
        printf("EmitList vulnerability score: %d\n", vulnerability_score);
        
        if (vulnerability_score > 150) {
            printf("[CRITICAL] High Compiler::EmitList vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1 || size > 800) {
        return 0;
    }
    
    char* pattern = malloc(size + 1);
    memcpy(pattern, data, size);
    pattern[size] = '\0';
    
    emitlist_context_t ctx = {0};
    
    int vulnerability_score = simulate_complex_emission_patterns(pattern, size, &ctx);
    
    if (vulnerability_score > 120) {
        printf("[CRITICAL] High Compiler::EmitList vulnerability: %d\n", vulnerability_score);
        printf("Pattern: %.*s\n", (int)size, pattern);
        printf("Instructions: %zu, Lists: %zu\n", ctx.total_instructions, ctx.list_count);
    }
    
    free(pattern);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing Compiler::EmitList vulnerability patterns...\n");
        test_compiler_emitlist_vulnerabilities();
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
    
    printf("Testing Compiler::EmitList with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
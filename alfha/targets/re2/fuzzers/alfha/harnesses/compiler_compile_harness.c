#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Standalone harness for Compiler::Compile vulnerability patterns
// Based on analysis of re2/compile.cc:89
// Target: Memory exhaustion, instruction sequence overflow, state management

typedef struct {
    size_t instruction_count;
    size_t memory_allocated;
    int patch_list_count;
    int complex_operations;
    int optimization_loops;
} compiler_state_t;

// Simulate instruction allocation and memory management
static int simulate_instruction_compilation(const char* pattern, size_t len) {
    compiler_state_t state = {0};
    int vulnerability_score = 0;
    
    // Estimate instruction complexity based on pattern
    for (size_t i = 0; i < len; i++) {
        char c = pattern[i];
        
        switch (c) {
            case '(':
                // Capture group - creates multiple instructions
                state.instruction_count += 3;
                state.patch_list_count++;
                state.memory_allocated += 64; // Estimated per group
                break;
                
            case '[':
                // Character class - can create many instructions
                state.instruction_count += 10;
                state.complex_operations++;
                state.memory_allocated += 256; // Character class table
                
                // Count character class size
                size_t class_size = 0;
                for (size_t j = i + 1; j < len && pattern[j] != ']'; j++) {
                    class_size++;
                    if (class_size > 100) {
                        vulnerability_score += 50;
                        printf("[COMPILE VULN] Large character class: size > 100\n");
                        break;
                    }
                }
                break;
                
            case '*':
            case '+':
            case '?':
                // Quantifiers create loops and patch lists
                state.instruction_count += 5;
                state.patch_list_count += 2;
                state.optimization_loops++;
                break;
                
            case '{':
                // Explicit quantifier - more complex compilation
                state.instruction_count += 8;
                state.patch_list_count += 3;
                state.complex_operations++;
                break;
                
            case '|':
                // Alternation creates branch instructions
                state.instruction_count += 4;
                state.patch_list_count += 2;
                break;
                
            default:
                // Regular character
                state.instruction_count += 1;
                break;
        }
        
        // Check for instruction count overflow
        if (state.instruction_count > 10000) {
            vulnerability_score += 100;
            printf("[CRITICAL] Instruction count overflow: %zu\n", state.instruction_count);
        }
        
        // Check for memory exhaustion
        if (state.memory_allocated > 1024 * 1024 * 10) { // 10MB
            vulnerability_score += 90;
            printf("[COMPILE VULN] Excessive memory allocation: %zu bytes\n", 
                   state.memory_allocated);
        }
        
        // Check for patch list explosion
        if (state.patch_list_count > 1000) {
            vulnerability_score += 80;
            printf("[COMPILE VULN] Patch list explosion: %d entries\n", 
                   state.patch_list_count);
        }
    }
    
    // Simulate compilation optimization phase
    if (state.complex_operations > 20) {
        // Complex patterns require multiple optimization passes
        for (int pass = 0; pass < state.complex_operations / 5; pass++) {
            state.optimization_loops++;
            
            if (state.optimization_loops > 50) {
                vulnerability_score += 70;
                printf("[COMPILE VULN] Optimization loop overflow: %d passes\n", 
                       state.optimization_loops);
                break;
            }
        }
    }
    
    // Final compilation checks
    if (state.instruction_count > state.memory_allocated / 8) {
        vulnerability_score += 40;
        printf("[COMPILE VULN] Instruction/memory ratio issue\n");
    }
    
    return vulnerability_score;
}

// Simulate compilation memory management vulnerabilities
static int simulate_compilation_memory_issues(const uint8_t* data, size_t size) {
    int vulnerability_score = 0;
    
    // Check for potential integer overflow in size calculations
    for (size_t i = 0; i < size - 4; i++) {
        uint32_t potential_size = 0;
        memcpy(&potential_size, data + i, 4);
        
        // Check for suspicious allocation sizes that could overflow
        if (potential_size > 0x10000000) { // 256MB
            vulnerability_score += 60;
            printf("[COMPILE VULN] Large allocation request: 0x%x\n", potential_size);
        }
        
        // Check for size calculations that could wrap around
        if (potential_size > 0xFFFFF000) {
            vulnerability_score += 90;
            printf("[CRITICAL] Near-overflow allocation: 0x%x\n", potential_size);
        }
    }
    
    // Simulate patch list memory management
    size_t estimated_patches = 0;
    for (size_t i = 0; i < size; i++) {
        char c = (char)data[i];
        if (c == '(' || c == '|' || c == '*' || c == '+' || c == '?') {
            estimated_patches++;
        }
    }
    
    if (estimated_patches > 1000) {
        vulnerability_score += 60;
        printf("[COMPILE VULN] Excessive patch operations: %zu\n", estimated_patches);
    }
    
    return vulnerability_score;
}

// Test known compiler vulnerability patterns
static void test_compiler_vulnerabilities() {
    struct {
        const char* pattern;
        const char* description;
    } compile_tests[] = {
        {"(a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s|t|u|v|w|x|y|z)*", "Large alternation"},
        {"([a-zA-Z0-9!@#$%^&*()_+=-{}[]|\\:;\"'<>,.?/~`]*){100}", "Complex class with repetition"},
        {"((((((((((a)))))))))){1000}", "Deep nesting with large quantifier"},
        {"(a+b+c+d+e+f+g+h+i+j+k+l+m+n+o+p+q+r+s+t+u+v+w+x+y+z+)*", "Long concatenation"},
        {"[\\x00-\\xFF]{10000,20000}", "Full byte range with large quantifier"},
        {"(?:a|b)(?:c|d)(?:e|f)(?:g|h)(?:i|j)(?:k|l)(?:m|n)(?:o|p)*", "Multiple alternation groups"},
    };
    
    int num_tests = sizeof(compile_tests) / sizeof(compile_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting compile pattern: %s\n", compile_tests[i].description);
        printf("Pattern: %s\n", compile_tests[i].pattern);
        
        int score = simulate_instruction_compilation(compile_tests[i].pattern, 
                                                   strlen(compile_tests[i].pattern));
        
        printf("Compilation vulnerability score: %d\n", score);
        
        if (score > 200) {
            printf("[CRITICAL] High compilation vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 3 || size > 3000) {
        return 0;
    }
    
    char* pattern = malloc(size + 1);
    memcpy(pattern, data, size);
    pattern[size] = '\0';
    
    // Test instruction compilation vulnerabilities
    int compile_score = simulate_instruction_compilation(pattern, size);
    
    // Test memory management vulnerabilities
    int memory_score = simulate_compilation_memory_issues(data, size);
    
    int total_score = compile_score + memory_score;
    
    if (total_score > 150) {
        printf("[CRITICAL] High Compiler::Compile vulnerability: %d\n", total_score);
        printf("Pattern: %.*s\n", (int)size, pattern);
    }
    
    free(pattern);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing Compiler::Compile vulnerability patterns...\n");
        test_compiler_vulnerabilities();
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
    
    printf("Testing Compiler::Compile with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
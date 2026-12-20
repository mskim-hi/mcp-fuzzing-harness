#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

// Onepass optimization vulnerability context
typedef struct {
    size_t exponential_behavior_detections;
    size_t infinite_loop_attempts;
    size_t stack_overflow_risks;
    size_t memory_exhaustion_attempts;
    size_t malformed_ast_injections;
    size_t optimization_complexity_explosions;
    size_t recursive_depth_violations;
    size_t pattern_analysis_failures;
} onepass_vuln_context_t;

// Simulated instruction types for regex compilation
typedef enum {
    INST_MATCH = 0,
    INST_CHAR,
    INST_CHARCLASS,
    INST_ANY,
    INST_CAPTURE,
    INST_EMPTY_WIDTH,
    INST_NOP,
    INST_ALT,
    INST_ALT_MATCH,
    INST_FAIL
} inst_op_t;

// Simulated instruction structure
typedef struct instruction {
    inst_op_t op;
    int arg;
    struct instruction* out;
    struct instruction* out1;
    int id;
} instruction_t;

// Simulated program structure
typedef struct {
    instruction_t* instructions;
    size_t inst_count;
    size_t inst_capacity;
    int start_id;
    int match_id;
} prog_t;

// Onepass compilation context
typedef struct {
    prog_t* prog;
    int* onepass_next;
    int onepass_next_size;
    int recursion_depth;
    int max_recursion_depth;
    size_t nodes_processed;
    size_t max_nodes;
    int analysis_iterations;
} onepass_context_t;

// Create onepass context with vulnerability monitoring
onepass_context_t* create_onepass_context(size_t prog_size, onepass_vuln_context_t* vuln_ctx) {
    onepass_context_t* ctx = calloc(1, sizeof(onepass_context_t));
    if (!ctx) {
        vuln_ctx->memory_exhaustion_attempts++;
        return NULL;
    }
    
    ctx->prog = calloc(1, sizeof(prog_t));
    if (!ctx->prog) {
        vuln_ctx->memory_exhaustion_attempts++;
        free(ctx);
        return NULL;
    }
    
    // Check for suspicious program sizes
    if (prog_size > 100000) {
        vuln_ctx->optimization_complexity_explosions++;
        prog_size = 100000;  // Cap it
    }
    
    ctx->prog->instructions = calloc(prog_size, sizeof(instruction_t));
    if (!ctx->prog->instructions) {
        vuln_ctx->memory_exhaustion_attempts++;
        free(ctx->prog);
        free(ctx);
        return NULL;
    }
    
    ctx->prog->inst_capacity = prog_size;
    ctx->prog->inst_count = 0;
    
    ctx->onepass_next = calloc(prog_size, sizeof(int));
    if (!ctx->onepass_next) {
        vuln_ctx->memory_exhaustion_attempts++;
        free(ctx->prog->instructions);
        free(ctx->prog);
        free(ctx);
        return NULL;
    }
    
    ctx->onepass_next_size = prog_size;
    ctx->max_recursion_depth = 1000;  // Reasonable limit
    ctx->max_nodes = 50000;           // Node processing limit
    
    return ctx;
}

// Simulate instruction creation with bounds checking
int add_instruction(onepass_context_t* ctx, inst_op_t op, int arg, onepass_vuln_context_t* vuln_ctx) {
    if (!ctx || !ctx->prog) {
        vuln_ctx->malformed_ast_injections++;
        return -1;
    }
    
    if (ctx->prog->inst_count >= ctx->prog->inst_capacity) {
        vuln_ctx->memory_exhaustion_attempts++;
        return -1;
    }
    
    instruction_t* inst = &ctx->prog->instructions[ctx->prog->inst_count];
    inst->op = op;
    inst->arg = arg;
    inst->out = NULL;
    inst->out1 = NULL;
    inst->id = ctx->prog->inst_count;
    
    ctx->prog->inst_count++;
    return inst->id;
}

// Simulate complex pattern analysis that could cause exponential behavior
int analyze_pattern_complexity(const uint8_t* pattern, size_t len, onepass_vuln_context_t* vuln_ctx) {
    if (!pattern || len == 0) {
        vuln_ctx->malformed_ast_injections++;
        return 0;
    }
    
    int complexity_score = 0;
    int nesting_depth = 0;
    int alternation_count = 0;
    int quantifier_count = 0;
    int max_nesting = 0;
    
    for (size_t i = 0; i < len; i++) {
        switch (pattern[i]) {
            case '(':
                nesting_depth++;
                if (nesting_depth > max_nesting) {
                    max_nesting = nesting_depth;
                }
                
                // Detect dangerous nesting levels
                if (nesting_depth > 100) {
                    vuln_ctx->stack_overflow_risks++;
                }
                break;
                
            case ')':
                if (nesting_depth > 0) {
                    nesting_depth--;
                }
                break;
                
            case '|':
                alternation_count++;
                complexity_score += 2;
                
                // Too many alternations can cause exponential analysis time
                if (alternation_count > 50) {
                    vuln_ctx->exponential_behavior_detections++;
                }
                break;
                
            case '*':
            case '+':
            case '?':
                quantifier_count++;
                complexity_score += 3;
                
                // Multiple consecutive quantifiers are dangerous
                if (i > 0 && (pattern[i-1] == '*' || pattern[i-1] == '+' || pattern[i-1] == '?')) {
                    vuln_ctx->exponential_behavior_detections++;
                    complexity_score += 10;
                }
                break;
                
            case '{':
                // Look for quantifier ranges like {n,m}
                quantifier_count++;
                complexity_score += 2;
                
                // Parse potential numbers
                size_t start = i + 1;
                while (start < len && pattern[start] >= '0' && pattern[start] <= '9') {
                    start++;
                }
                
                if (start < len && pattern[start] == ',') {
                    size_t end = start + 1;
                    while (end < len && pattern[end] >= '0' && pattern[end] <= '9') {
                        end++;
                    }
                    
                    // Check for large quantifier ranges
                    if (end - start > 5) {  // More than 5 digits
                        vuln_ctx->exponential_behavior_detections++;
                        complexity_score += 20;
                    }
                }
                break;
                
            case '\\':
                // Escape sequences
                if (i + 1 < len) {
                    i++;  // Skip next character
                }
                break;
                
            default:
                complexity_score += 1;
                break;
        }
    }
    
    // Additional complexity checks
    if (max_nesting > 20) {
        vuln_ctx->recursive_depth_violations++;
    }
    
    if (complexity_score > 1000) {
        vuln_ctx->optimization_complexity_explosions++;
    }
    
    return complexity_score;
}

// Simulate onepass analysis with vulnerability detection
int simulate_onepass_analysis(onepass_context_t* ctx, int inst_id, 
                            onepass_vuln_context_t* vuln_ctx, int depth) {
    // Prevent infinite recursion
    if (depth > ctx->max_recursion_depth) {
        vuln_ctx->stack_overflow_risks++;
        return 0;
    }
    
    // Prevent excessive node processing
    ctx->nodes_processed++;
    if (ctx->nodes_processed > ctx->max_nodes) {
        vuln_ctx->exponential_behavior_detections++;
        return 0;
    }
    
    // Detect potential infinite loops
    ctx->analysis_iterations++;
    if (ctx->analysis_iterations > 100000) {
        vuln_ctx->infinite_loop_attempts++;
        return 0;
    }
    
    if (inst_id < 0 || inst_id >= (int)ctx->prog->inst_count) {
        vuln_ctx->malformed_ast_injections++;
        return 0;
    }
    
    instruction_t* inst = &ctx->prog->instructions[inst_id];
    
    // Check if already analyzed (cycle detection)
    if (inst_id < ctx->onepass_next_size && ctx->onepass_next[inst_id] != 0) {
        return ctx->onepass_next[inst_id];
    }
    
    int result = 0;
    
    switch (inst->op) {
        case INST_MATCH:
            result = inst_id;
            break;
            
        case INST_CHAR:
        case INST_CHARCLASS:
        case INST_ANY:
            if (inst->out) {
                result = simulate_onepass_analysis(ctx, inst->out->id, vuln_ctx, depth + 1);
            }
            break;
            
        case INST_ALT: {
            // Alternation can cause exponential analysis
            int out0_result = 0;
            int out1_result = 0;
            
            if (inst->out) {
                out0_result = simulate_onepass_analysis(ctx, inst->out->id, vuln_ctx, depth + 1);
            }
            
            if (inst->out1) {
                out1_result = simulate_onepass_analysis(ctx, inst->out1->id, vuln_ctx, depth + 1);
            }
            
            // Check for conflicting onepass assignments
            if (out0_result != 0 && out1_result != 0 && out0_result != out1_result) {
                vuln_ctx->pattern_analysis_failures++;
                result = 0;  // Not onepass-able
            } else if (out0_result != 0) {
                result = out0_result;
            } else if (out1_result != 0) {
                result = out1_result;
            }
            break;
        }
        
        case INST_CAPTURE:
            if (inst->out) {
                result = simulate_onepass_analysis(ctx, inst->out->id, vuln_ctx, depth + 1);
            }
            break;
            
        case INST_EMPTY_WIDTH:
            if (inst->out) {
                result = simulate_onepass_analysis(ctx, inst->out->id, vuln_ctx, depth + 1);
            }
            break;
            
        case INST_NOP:
            if (inst->out) {
                result = simulate_onepass_analysis(ctx, inst->out->id, vuln_ctx, depth + 1);
            }
            break;
            
        case INST_FAIL:
            result = 0;
            break;
            
        default:
            vuln_ctx->malformed_ast_injections++;
            result = 0;
            break;
    }
    
    // Cache result if within bounds
    if (inst_id < ctx->onepass_next_size) {
        ctx->onepass_next[inst_id] = result;
    }
    
    return result;
}

// Build a complex program from pattern data
int build_program_from_pattern(onepass_context_t* ctx, const uint8_t* pattern, 
                              size_t pattern_len, onepass_vuln_context_t* vuln_ctx) {
    if (!ctx || !pattern || pattern_len == 0) {
        vuln_ctx->malformed_ast_injections++;
        return -1;
    }
    
    int complexity = analyze_pattern_complexity(pattern, pattern_len, vuln_ctx);
    
    // Start with a match instruction
    int match_id = add_instruction(ctx, INST_MATCH, 0, vuln_ctx);
    if (match_id < 0) return -1;
    ctx->prog->match_id = match_id;
    
    int current_id = match_id;
    int alternation_stack[100];
    int alt_stack_top = 0;
    
    for (size_t i = 0; i < pattern_len && i < 1000; i++) {  // Limit pattern processing
        uint8_t c = pattern[i];
        
        switch (c) {
            case '*': {
                // Create loop structure that might not be onepass-able
                int alt_id = add_instruction(ctx, INST_ALT, 0, vuln_ctx);
                int char_id = add_instruction(ctx, INST_CHAR, 'a', vuln_ctx);
                
                if (alt_id >= 0 && char_id >= 0) {
                    ctx->prog->instructions[alt_id].out = &ctx->prog->instructions[char_id];
                    ctx->prog->instructions[alt_id].out1 = &ctx->prog->instructions[current_id];
                    ctx->prog->instructions[char_id].out = &ctx->prog->instructions[alt_id];
                    current_id = alt_id;
                }
                break;
            }
            
            case '+': {
                // Create plus quantifier structure
                int char_id = add_instruction(ctx, INST_CHAR, 'a', vuln_ctx);
                int alt_id = add_instruction(ctx, INST_ALT, 0, vuln_ctx);
                
                if (char_id >= 0 && alt_id >= 0) {
                    ctx->prog->instructions[char_id].out = &ctx->prog->instructions[alt_id];
                    ctx->prog->instructions[alt_id].out = &ctx->prog->instructions[char_id];
                    ctx->prog->instructions[alt_id].out1 = &ctx->prog->instructions[current_id];
                    current_id = char_id;
                }
                break;
            }
            
            case '|': {
                // Alternation - push current state
                if (alt_stack_top < 99) {
                    alternation_stack[alt_stack_top++] = current_id;
                }
                
                int alt_id = add_instruction(ctx, INST_ALT, 0, vuln_ctx);
                if (alt_id >= 0) {
                    current_id = alt_id;
                }
                break;
            }
            
            case '(': {
                // Start group - add capture instruction
                int cap_id = add_instruction(ctx, INST_CAPTURE, alt_stack_top, vuln_ctx);
                if (cap_id >= 0) {
                    ctx->prog->instructions[cap_id].out = &ctx->prog->instructions[current_id];
                    current_id = cap_id;
                }
                break;
            }
            
            case ')': {
                // End group - pop from alternation stack
                if (alt_stack_top > 0) {
                    int alt_target = alternation_stack[--alt_stack_top];
                    if (alt_target >= 0 && alt_target < (int)ctx->prog->inst_count) {
                        ctx->prog->instructions[current_id].out = &ctx->prog->instructions[alt_target];
                    }
                }
                break;
            }
            
            case '.': {
                // Any character
                int any_id = add_instruction(ctx, INST_ANY, 0, vuln_ctx);
                if (any_id >= 0) {
                    ctx->prog->instructions[any_id].out = &ctx->prog->instructions[current_id];
                    current_id = any_id;
                }
                break;
            }
            
            default: {
                // Regular character
                int char_id = add_instruction(ctx, INST_CHAR, c, vuln_ctx);
                if (char_id >= 0) {
                    ctx->prog->instructions[char_id].out = &ctx->prog->instructions[current_id];
                    current_id = char_id;
                }
                break;
            }
        }
    }
    
    ctx->prog->start_id = current_id;
    return current_id;
}

// Test onepass optimization with various vulnerability patterns
int test_onepass_vulnerabilities(const uint8_t* data, size_t size, onepass_vuln_context_t* vuln_ctx) {
    if (!data || size < 2) return 0;
    
    int tests_run = 0;
    
    // Test 1: Patterns known to cause exponential onepass analysis
    const char* problematic_patterns[] = {
        "(a|a)*",
        "(a*)*",
        "(a+)+",
        "((a|a)*)*",
        "(a|b)*abb",
        "a|a|a|a|a|a|a|a|a|a|a|a|a|a|a|a",
        "(((((a)))))",
        "a*a*a*a*a*",
        "(a*|b*)*",
        "((a|b)*)*"
    };
    
    for (size_t i = 0; i < sizeof(problematic_patterns)/sizeof(char*); i++) {
        onepass_context_t* ctx = create_onepass_context(1000, vuln_ctx);
        if (ctx) {
            const char* pattern = problematic_patterns[i];
            build_program_from_pattern(ctx, (const uint8_t*)pattern, strlen(pattern), vuln_ctx);
            
            if (ctx->prog->start_id >= 0) {
                simulate_onepass_analysis(ctx, ctx->prog->start_id, vuln_ctx, 0);
            }
            
            free(ctx->onepass_next);
            free(ctx->prog->instructions);
            free(ctx->prog);
            free(ctx);
        }
        tests_run++;
    }
    
    // Test 2: Build pattern from input data
    if (size > 4) {
        onepass_context_t* ctx = create_onepass_context(2000, vuln_ctx);
        if (ctx) {
            // Use input data as pattern, but limit size
            size_t pattern_len = size < 200 ? size : 200;
            build_program_from_pattern(ctx, data, pattern_len, vuln_ctx);
            
            if (ctx->prog->start_id >= 0) {
                simulate_onepass_analysis(ctx, ctx->prog->start_id, vuln_ctx, 0);
            }
            
            free(ctx->onepass_next);
            free(ctx->prog->instructions);
            free(ctx->prog);
            free(ctx);
        }
        tests_run++;
    }
    
    // Test 3: Create deeply nested alternations from data
    if (size > 10) {
        char nested_pattern[2000];
        strcpy(nested_pattern, "(");
        
        for (size_t i = 0; i < size && i < 100; i++) {
            char c = (data[i] % 26) + 'a';
            strncat(nested_pattern, &c, 1);
            if (i < 99 && strlen(nested_pattern) < 1990) {
                strcat(nested_pattern, "|");
            }
        }
        strcat(nested_pattern, ")*");
        
        onepass_context_t* ctx = create_onepass_context(3000, vuln_ctx);
        if (ctx) {
            build_program_from_pattern(ctx, (const uint8_t*)nested_pattern, strlen(nested_pattern), vuln_ctx);
            
            if (ctx->prog->start_id >= 0) {
                simulate_onepass_analysis(ctx, ctx->prog->start_id, vuln_ctx, 0);
            }
            
            free(ctx->onepass_next);
            free(ctx->prog->instructions);
            free(ctx->prog);
            free(ctx);
        }
        tests_run++;
    }
    
    return tests_run;
}

// Main test function
int test_onepass_buildonepass_vulnerability(const uint8_t* data, size_t size, onepass_vuln_context_t* vuln_ctx) {
    if (!data || size < 1) return 0;
    
    int total_tests = 0;
    
    // Run onepass vulnerability tests
    total_tests += test_onepass_vulnerabilities(data, size, vuln_ctx);
    
    // Test with edge cases
    onepass_context_t* empty_ctx = create_onepass_context(0, vuln_ctx);
    if (empty_ctx) {
        free(empty_ctx->prog);
        free(empty_ctx);
    }
    total_tests++;
    
    onepass_context_t* huge_ctx = create_onepass_context(SIZE_MAX, vuln_ctx);
    if (huge_ctx) {
        free(huge_ctx->onepass_next);
        free(huge_ctx->prog->instructions);
        free(huge_ctx->prog);
        free(huge_ctx);
    }
    total_tests++;
    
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
    
    onepass_vuln_context_t vuln_ctx = {0};
    
    // Run tests with different data slices
    for (int i = 0; i < 20 && i * 50 < size; i++) {
        test_onepass_buildonepass_vulnerability(data + i * 50, 
                                              (size - i * 50) < 400 ? (size - i * 50) : 400, 
                                              &vuln_ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += vuln_ctx.exponential_behavior_detections * 100;
    vulnerability_score += vuln_ctx.infinite_loop_attempts * 95;
    vulnerability_score += vuln_ctx.stack_overflow_risks * 90;
    vulnerability_score += vuln_ctx.memory_exhaustion_attempts * 85;
    vulnerability_score += vuln_ctx.malformed_ast_injections * 75;
    vulnerability_score += vuln_ctx.optimization_complexity_explosions * 95;
    vulnerability_score += vuln_ctx.recursive_depth_violations * 80;
    vulnerability_score += vuln_ctx.pattern_analysis_failures * 70;
    
    printf("Onepass BuildOnePass Vulnerability Analysis:\n");
    printf("Exponential behavior detections: %zu (Score: +%zu)\n", vuln_ctx.exponential_behavior_detections, vuln_ctx.exponential_behavior_detections * 100);
    printf("Infinite loop attempts: %zu (Score: +%zu)\n", vuln_ctx.infinite_loop_attempts, vuln_ctx.infinite_loop_attempts * 95);
    printf("Stack overflow risks: %zu (Score: +%zu)\n", vuln_ctx.stack_overflow_risks, vuln_ctx.stack_overflow_risks * 90);
    printf("Memory exhaustion attempts: %zu (Score: +%zu)\n", vuln_ctx.memory_exhaustion_attempts, vuln_ctx.memory_exhaustion_attempts * 85);
    printf("Malformed AST injections: %zu (Score: +%zu)\n", vuln_ctx.malformed_ast_injections, vuln_ctx.malformed_ast_injections * 75);
    printf("Optimization complexity explosions: %zu (Score: +%zu)\n", vuln_ctx.optimization_complexity_explosions, vuln_ctx.optimization_complexity_explosions * 95);
    printf("Recursive depth violations: %zu (Score: +%zu)\n", vuln_ctx.recursive_depth_violations, vuln_ctx.recursive_depth_violations * 80);
    printf("Pattern analysis failures: %zu (Score: +%zu)\n", vuln_ctx.pattern_analysis_failures, vuln_ctx.pattern_analysis_failures * 70);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 400) ? 1 : 0;
}
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Standalone harness for FactorAlternation vulnerability patterns  
// Based on analysis of re2/regexp.cc:1245
// Target: Regex complexity, alternation optimization, exponential behavior

typedef struct alternation_node {
    char* branch_content;
    int branch_length;
    int complexity_score;
    struct alternation_node* next;
} alternation_node_t;

typedef struct {
    alternation_node_t* branches;
    int branch_count;
    int total_complexity;
    int optimization_attempts;
    int exponential_risk;
    int memory_usage;
    int nesting_depth;
} alternation_context_t;

// Create new alternation branch
static alternation_node_t* create_alternation_branch(const char* content, int length) {
    alternation_node_t* branch = calloc(1, sizeof(alternation_node_t));
    branch->branch_content = malloc(length + 1);
    memcpy(branch->branch_content, content, length);
    branch->branch_content[length] = '\0';
    branch->branch_length = length;
    return branch;
}

// Free alternation context
static void free_alternation_context(alternation_context_t* ctx) {
    alternation_node_t* current = ctx->branches;
    while (current) {
        alternation_node_t* next = current->next;
        free(current->branch_content);
        free(current);
        current = next;
    }
}

// Simulate alternation complexity analysis
static int analyze_alternation_complexity(alternation_context_t* ctx) {
    int vulnerability_score = 0;
    
    // Check for exponential branch count
    if (ctx->branch_count > 50) {
        vulnerability_score += 90;
        printf("[CRITICAL] Excessive alternation branches: %d\n", ctx->branch_count);
        ctx->exponential_risk++;
    } else if (ctx->branch_count > 20) {
        vulnerability_score += 60;
        printf("[ALTERNATION VULN] Many branches: %d\n", ctx->branch_count);
    }
    
    // Analyze complexity of individual branches
    alternation_node_t* current = ctx->branches;
    int max_branch_complexity = 0;
    int similar_branches = 0;
    
    while (current) {
        // Calculate branch complexity
        int branch_complexity = current->branch_length;
        
        // Increase complexity for special patterns
        for (int i = 0; i < current->branch_length; i++) {
            char c = current->branch_content[i];
            switch (c) {
                case '*':
                case '+':
                case '?':
                    branch_complexity += 10;
                    break;
                case '(':
                    branch_complexity += 5;
                    break;
                case '[':
                    branch_complexity += 8;
                    break;
                case '.':
                    branch_complexity += 3;
                    break;
            }
        }
        
        current->complexity_score = branch_complexity;
        if (branch_complexity > max_branch_complexity) {
            max_branch_complexity = branch_complexity;
        }
        
        // Check for similar branches (optimization failure indicator)
        alternation_node_t* other = ctx->branches;
        while (other && other != current) {
            if (other->branch_length == current->branch_length &&
                memcmp(other->branch_content, current->branch_content, 
                       current->branch_length) == 0) {
                similar_branches++;
                break;
            }
            other = other->next;
        }
        
        current = current->next;
    }
    
    ctx->total_complexity = max_branch_complexity * ctx->branch_count;
    
    // Check for optimization complexity explosion
    if (ctx->total_complexity > 5000) {
        vulnerability_score += 100;
        printf("[CRITICAL] Alternation complexity explosion: %d\n", ctx->total_complexity);
        ctx->exponential_risk++;
    } else if (ctx->total_complexity > 1000) {
        vulnerability_score += 70;
        printf("[ALTERNATION VULN] High complexity: %d\n", ctx->total_complexity);
    }
    
    // Check for similar branches that should be optimized
    if (similar_branches > 3) {
        vulnerability_score += 50;
        printf("[ALTERNATION VULN] Many similar branches: %d\n", similar_branches);
    }
    
    return vulnerability_score;
}

// Simulate nested alternation handling
static int simulate_nested_alternations(const char* pattern, size_t len, 
                                       alternation_context_t* ctx) {
    int vulnerability_score = 0;
    int alternation_depth = 0;
    int max_depth = 0;
    int paren_depth = 0;
    
    for (size_t i = 0; i < len; i++) {
        char c = pattern[i];
        
        switch (c) {
            case '(':
                paren_depth++;
                break;
                
            case ')':
                paren_depth--;
                if (alternation_depth > 0) {
                    alternation_depth--;
                }
                break;
                
            case '|':
                if (paren_depth > 0) {
                    alternation_depth = paren_depth;
                    if (alternation_depth > max_depth) {
                        max_depth = alternation_depth;
                    }
                }
                break;
        }
    }
    
    ctx->nesting_depth = max_depth;
    
    // Deep nesting creates exponential optimization complexity
    if (max_depth > 10) {
        vulnerability_score += 90;
        printf("[CRITICAL] Deep alternation nesting: %d levels\n", max_depth);
        ctx->exponential_risk++;
    } else if (max_depth > 5) {
        vulnerability_score += 60;
        printf("[ALTERNATION VULN] Nested alternations: %d levels\n", max_depth);
    }
    
    // Estimate optimization attempts based on nesting
    ctx->optimization_attempts = (1 << (max_depth > 15 ? 15 : max_depth));
    
    if (ctx->optimization_attempts > 10000) {
        vulnerability_score += 80;
        printf("[ALTERNATION VULN] Excessive optimization attempts: %d\n", 
               ctx->optimization_attempts);
    }
    
    return vulnerability_score;
}

// Parse alternation branches from pattern
static int parse_alternation_branches(const char* pattern, size_t len,
                                     alternation_context_t* ctx) {
    int vulnerability_score = 0;
    
    // Simple alternation parsing (not fully accurate but sufficient for vulnerability testing)
    size_t branch_start = 0;
    int paren_depth = 0;
    alternation_node_t* last_branch = NULL;
    
    for (size_t i = 0; i <= len; i++) {
        char c = (i < len) ? pattern[i] : '\0';
        
        if (c == '(') {
            paren_depth++;
        } else if (c == ')') {
            paren_depth--;
        } else if ((c == '|' && paren_depth == 0) || c == '\0') {
            // Found end of branch
            if (i > branch_start) {
                size_t branch_len = i - branch_start;
                alternation_node_t* branch = create_alternation_branch(
                    pattern + branch_start, branch_len);
                
                if (last_branch) {
                    last_branch->next = branch;
                } else {
                    ctx->branches = branch;
                }
                last_branch = branch;
                ctx->branch_count++;
                
                // Estimate memory usage
                ctx->memory_usage += sizeof(alternation_node_t) + branch_len + 1;
            }
            branch_start = i + 1;
        }
    }
    
    // Memory usage vulnerability
    if (ctx->memory_usage > 100 * 1024) { // 100KB
        vulnerability_score += 70;
        printf("[ALTERNATION VULN] High memory usage: %d bytes\n", ctx->memory_usage);
    }
    
    return vulnerability_score;
}

// Simulate prefix/suffix analysis for alternation optimization
static int simulate_alternation_optimization(alternation_context_t* ctx) {
    int vulnerability_score = 0;
    
    if (!ctx->branches || ctx->branch_count < 2) {
        return 0;
    }
    
    // Check for common prefixes (expensive to compute)
    alternation_node_t* first = ctx->branches;
    alternation_node_t* current = first->next;
    
    int optimization_cost = 0;
    
    while (current) {
        // Simulate prefix comparison cost
        int min_len = (first->branch_length < current->branch_length) ? 
                      first->branch_length : current->branch_length;
        
        optimization_cost += min_len * min_len; // Quadratic comparison cost
        
        current = current->next;
    }
    
    // Check for excessive optimization cost
    if (optimization_cost > 50000) {
        vulnerability_score += 90;
        printf("[CRITICAL] Excessive alternation optimization cost: %d\n", optimization_cost);
    } else if (optimization_cost > 10000) {
        vulnerability_score += 60;
        printf("[ALTERNATION VULN] High optimization cost: %d\n", optimization_cost);
    }
    
    // Simulate exponential behavior in complex cases
    if (ctx->branch_count > 10 && ctx->nesting_depth > 3) {
        int exponential_factor = ctx->branch_count * ctx->nesting_depth;
        if (exponential_factor > 100) {
            vulnerability_score += 80;
            printf("[ALTERNATION VULN] Exponential optimization complexity: %d\n", 
                   exponential_factor);
            ctx->exponential_risk++;
        }
    }
    
    return vulnerability_score;
}

// Test known FactorAlternation vulnerability patterns
static void test_factor_alternation_vulnerabilities() {
    struct {
        const char* pattern;
        const char* description;
    } alternation_tests[] = {
        {"a|b|c|d|e|f|g|h|i|j|k|l|m|n|o", "Many simple alternations"},
        {"(abc|def|ghi|jkl|mno|pqr|stu)", "Multiple word alternations"},
        {"((a|b)|(c|d))|((e|f)|(g|h))", "Nested alternation groups"},
        {"a+|a*|a?|a{1,10}|a{5}", "Quantifier alternations"},
        {"[a-z]|[A-Z]|[0-9]|[!@#]", "Character class alternations"},
        {"(hello|help|helicopter|helmets)", "Common prefix alternations"},
        {".*abc|.*def|.*ghi|.*jkl", "Wildcard prefix alternations"},
        {"(((a|b|c)))|(((d|e|f)))|(((g|h|i)))", "Deep nesting with alternations"},
        {"a{100}|b{100}|c{100}|d{100}", "Large quantifier alternations"},
        {"(a|b)(c|d)(e|f)(g|h)(i|j)", "Multiple alternation sequences"},
        {"very|long|alternation|with|many|branches|that|could|cause|exponential|behavior", "Very long alternation list"},
        {"(a|a|a|a|a)|(b|b|b|b|b)|(c|c|c|c|c)", "Repeated branch patterns"},
        {"((a|b)*|(c|d)*)*", "Nested quantified alternations"},
        {"(prefix_a|prefix_b|prefix_c|prefix_d|prefix_e)", "Common prefix optimization test"},
        {"(suffix_a|suffix_b|suffix_c|suffix_d|suffix_e)", "Common suffix optimization test"},
    };
    
    int num_tests = sizeof(alternation_tests) / sizeof(alternation_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting FactorAlternation pattern: %s\n", alternation_tests[i].description);
        printf("Pattern: %s\n", alternation_tests[i].pattern);
        
        alternation_context_t ctx = {0};
        size_t pattern_len = strlen(alternation_tests[i].pattern);
        
        int parse_score = parse_alternation_branches(alternation_tests[i].pattern, pattern_len, &ctx);
        int nesting_score = simulate_nested_alternations(alternation_tests[i].pattern, pattern_len, &ctx);
        int complexity_score = analyze_alternation_complexity(&ctx);
        int optimization_score = simulate_alternation_optimization(&ctx);
        
        int total_score = parse_score + nesting_score + complexity_score + optimization_score;
        
        printf("Alternation stats - Branches: %d, Depth: %d, Complexity: %d, Memory: %d bytes\n",
               ctx.branch_count, ctx.nesting_depth, ctx.total_complexity, ctx.memory_usage);
        printf("Scores - Parse: %d, Nesting: %d, Complexity: %d, Optimization: %d, Total: %d\n",
               parse_score, nesting_score, complexity_score, optimization_score, total_score);
        
        if (ctx.exponential_risk > 0) {
            printf("[WARNING] Exponential behavior risk: %d\n", ctx.exponential_risk);
        }
        
        if (total_score > 150) {
            printf("[CRITICAL] High FactorAlternation vulnerability risk!\n");
        }
        
        free_alternation_context(&ctx);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 3 || size > 1000) {
        return 0;
    }
    
    char* pattern = malloc(size + 1);
    memcpy(pattern, data, size);
    pattern[size] = '\0';
    
    alternation_context_t ctx = {0};
    
    int parse_score = parse_alternation_branches(pattern, size, &ctx);
    int nesting_score = simulate_nested_alternations(pattern, size, &ctx);
    int complexity_score = analyze_alternation_complexity(&ctx);
    int optimization_score = simulate_alternation_optimization(&ctx);
    
    int total_score = parse_score + nesting_score + complexity_score + optimization_score;
    
    if (total_score > 120) {
        printf("[CRITICAL] High FactorAlternation vulnerability: %d\n", total_score);
        printf("Pattern: %.*s\n", (int)size, pattern);
    }
    
    free_alternation_context(&ctx);
    free(pattern);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing FactorAlternation vulnerability patterns...\n");
        test_factor_alternation_vulnerabilities();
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
    
    printf("Testing FactorAlternation with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
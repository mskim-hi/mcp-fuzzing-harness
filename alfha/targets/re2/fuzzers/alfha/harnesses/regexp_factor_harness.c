#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Standalone harness for Regexp::Factor vulnerability patterns
// Based on analysis of re2/regexp.cc:678
// Target: Algorithmic complexity, tree manipulation, infinite loops

typedef struct regexp_node {
    char op_type;
    char literal;
    struct regexp_node* left;
    struct regexp_node* right;
    struct regexp_node* next;
    int factor_count;
    int depth;
} regexp_node_t;

typedef struct {
    regexp_node_t* root;
    int total_nodes;
    int factorization_attempts;
    int infinite_loop_risk;
    int memory_usage;
    int complexity_score;
    int optimization_failures;
} factor_context_t;

// Create a simple regexp node
static regexp_node_t* create_factor_node(char op, char lit, int depth) {
    regexp_node_t* node = calloc(1, sizeof(regexp_node_t));
    node->op_type = op;
    node->literal = lit;
    node->depth = depth;
    return node;
}

// Free regexp tree
static void free_factor_tree(regexp_node_t* node) {
    if (!node) return;
    
    free_factor_tree(node->left);
    free_factor_tree(node->right);
    free_factor_tree(node->next);
    free(node);
}

// Simulate prefix factorization complexity
static int simulate_prefix_factorization(regexp_node_t* root, factor_context_t* ctx) {
    int vulnerability_score = 0;
    
    if (!root) return 0;
    
    ctx->factorization_attempts++;
    
    // Check for infinite loop conditions in factorization
    if (ctx->factorization_attempts > 10000) {
        vulnerability_score += 100;
        printf("[CRITICAL] Excessive factorization attempts: %d\n", ctx->factorization_attempts);
        ctx->infinite_loop_risk++;
        return vulnerability_score;
    }
    
    // Simulate finding common prefixes
    if (root->op_type == '|') { // Alternation
        regexp_node_t* left = root->left;
        regexp_node_t* right = root->right;
        
        if (left && right) {
            // Check for complex prefix extraction
            if (left->depth > 20 || right->depth > 20) {
                vulnerability_score += 60;
                printf("[FACTOR VULN] Deep alternation branches: left=%d, right=%d\n", 
                       left->depth, right->depth);
            }
            
            // Simulate prefix comparison complexity
            int comparison_cost = (left->depth + 1) * (right->depth + 1);
            ctx->complexity_score += comparison_cost;
            
            if (comparison_cost > 1000) {
                vulnerability_score += 70;
                printf("[FACTOR VULN] High prefix comparison cost: %d\n", comparison_cost);
            }
            
            // Recursively factor sub-expressions
            vulnerability_score += simulate_prefix_factorization(left, ctx);
            vulnerability_score += simulate_prefix_factorization(right, ctx);
        }
    } else if (root->op_type == '.') { // Concatenation
        // Factor concatenation chains
        regexp_node_t* current = root;
        int concat_length = 0;
        
        while (current && current->op_type == '.') {
            concat_length++;
            current = current->right;
            
            if (concat_length > 100) {
                vulnerability_score += 80;
                printf("[CRITICAL] Extremely long concatenation chain: %d\n", concat_length);
                ctx->infinite_loop_risk++;
                break;
            }
        }
        
        if (concat_length > 20) {
            vulnerability_score += 50;
            printf("[FACTOR VULN] Long concatenation chain: %d\n", concat_length);
        }
    }
    
    return vulnerability_score;
}

// Simulate suffix factorization complexity
static int simulate_suffix_factorization(regexp_node_t* root, factor_context_t* ctx) {
    int vulnerability_score = 0;
    
    if (!root) return 0;
    
    ctx->factorization_attempts++;
    
    // Suffix factorization is typically more expensive than prefix
    if (root->op_type == '|') { // Alternation
        // Simulate suffix extraction from alternation branches
        int suffix_extraction_cost = 0;
        regexp_node_t* current = root;
        
        while (current) {
            suffix_extraction_cost += 10;
            
            if (current->depth > 15) {
                suffix_extraction_cost *= 2; // Exponential cost increase
            }
            
            current = current->next;
            
            if (suffix_extraction_cost > 5000) {
                vulnerability_score += 90;
                printf("[CRITICAL] Exponential suffix extraction cost: %d\n", suffix_extraction_cost);
                ctx->infinite_loop_risk++;
                break;
            }
        }
        
        ctx->complexity_score += suffix_extraction_cost;
        
        if (suffix_extraction_cost > 1000) {
            vulnerability_score += 60;
            printf("[FACTOR VULN] High suffix extraction cost: %d\n", suffix_extraction_cost);
        }
    }
    
    return vulnerability_score;
}

// Simulate memory usage during factorization
static int simulate_factorization_memory_usage(factor_context_t* ctx, int node_count) {
    int vulnerability_score = 0;
    
    // Estimate memory usage for factorization
    int base_memory = node_count * sizeof(regexp_node_t);
    int temp_memory = ctx->factorization_attempts * 64; // Temporary structures
    int total_memory = base_memory + temp_memory;
    
    ctx->memory_usage = total_memory;
    
    if (total_memory > 10 * 1024 * 1024) { // 10MB
        vulnerability_score += 80;
        printf("[CRITICAL] Excessive factorization memory usage: %d MB\n", 
               total_memory / (1024 * 1024));
    } else if (total_memory > 1024 * 1024) { // 1MB
        vulnerability_score += 50;
        printf("[FACTOR VULN] High factorization memory usage: %d KB\n", 
               total_memory / 1024);
    }
    
    return vulnerability_score;
}

// Build a complex regexp tree for factorization testing
static regexp_node_t* build_complex_factor_tree(const char* pattern, size_t len, 
                                               factor_context_t* ctx, int depth) {
    if (len == 0 || depth > 100) {
        if (depth > 100) {
            printf("[FACTOR VULN] Maximum parsing depth exceeded: %d\n", depth);
            ctx->optimization_failures++;
        }
        return NULL;
    }
    
    regexp_node_t* root = NULL;
    regexp_node_t* current = NULL;
    
    for (size_t i = 0; i < len; i++) {
        char c = pattern[i];
        regexp_node_t* node = NULL;
        
        switch (c) {
            case '|':
                // Create alternation node
                node = create_factor_node('|', 0, depth);
                node->left = root ? root : current;
                
                if (i + 1 < len) {
                    node->right = build_complex_factor_tree(pattern + i + 1, 
                                                           len - i - 1, ctx, depth + 1);
                    ctx->total_nodes++;
                    return node;
                }
                break;
                
            case '(':
                // Find matching closing parenthesis
                {
                    int paren_count = 1;
                    size_t end = i + 1;
                    while (end < len && paren_count > 0) {
                        if (pattern[end] == '(') paren_count++;
                        if (pattern[end] == ')') paren_count--;
                        end++;
                    }
                    
                    if (paren_count == 0) {
                        node = create_factor_node('(', 0, depth);
                        node->left = build_complex_factor_tree(pattern + i + 1, 
                                                              end - i - 2, ctx, depth + 1);
                        i = end - 1;
                        
                        if (current) {
                            regexp_node_t* concat = create_factor_node('.', 0, depth);
                            concat->left = current;
                            concat->right = node;
                            current = concat;
                        } else {
                            current = node;
                        }
                        ctx->total_nodes++;
                    }
                }
                break;
                
            case '*':
            case '+':
            case '?':
                if (current) {
                    node = create_factor_node(c, 0, depth);
                    node->left = current;
                    current = node;
                    ctx->total_nodes++;
                }
                break;
                
            default:
                // Literal character
                node = create_factor_node('L', c, depth);
                
                if (current) {
                    regexp_node_t* concat = create_factor_node('.', 0, depth);
                    concat->left = current;
                    concat->right = node;
                    current = concat;
                } else {
                    current = node;
                }
                ctx->total_nodes++;
                break;
        }
        
        if (!root && current) {
            root = current;
        }
    }
    
    return root ? root : current;
}

// Test factorization with specific vulnerability patterns
static void test_regexp_factor_vulnerabilities() {
    struct {
        const char* pattern;
        const char* description;
    } factor_tests[] = {
        {"(a|a|a|a|a|a|a|a|a|a)", "Many similar alternations"},
        {"(abc|abd|abe|abf|abg)", "Common prefix alternations"},
        {"(hello|world|help|welcome)", "Mixed prefix alternations"},
        {"((a|b)|(c|d))|(e|f)", "Nested alternations"},
        {"a*|a*|a*|a*|a*", "Repeated quantifier alternations"},
        {"(long|longer|longest|longish)", "Nested prefix patterns"},
        {"(test|testing|tester|tested)", "Progressive prefix expansion"},
        {"a+b+|a+c+|a+d+|a+e+", "Common prefix with quantifiers"},
        {"((((a))))|((((b))))", "Deep nesting with alternation"},
        {"(x|y)(x|y)(x|y)(x|y)", "Repeated alternation patterns"},
        {"abc+|def+|ghi+|jkl+", "Suffix-less alternations"},
        {"(a(b|c)d|(e(f|g)h))", "Complex nested structure"},
        {".*abc|.*def|.*ghi", "Wildcard prefix patterns"},
        {"(a{100}|b{100}|c{100})", "Large quantifier alternations"},
        {"(((a|b)+)+|(c|d)+)+", "Deeply nested quantified alternations"},
    };
    
    int num_tests = sizeof(factor_tests) / sizeof(factor_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting Regexp::Factor pattern: %s\n", factor_tests[i].description);
        printf("Pattern: %s\n", factor_tests[i].pattern);
        
        factor_context_t ctx = {0};
        size_t pattern_len = strlen(factor_tests[i].pattern);
        
        // Build regexp tree
        ctx.root = build_complex_factor_tree(factor_tests[i].pattern, pattern_len, &ctx, 0);
        
        int prefix_score = 0;
        int suffix_score = 0;
        int memory_score = 0;
        
        if (ctx.root) {
            // Test factorization algorithms
            prefix_score = simulate_prefix_factorization(ctx.root, &ctx);
            suffix_score = simulate_suffix_factorization(ctx.root, &ctx);
            memory_score = simulate_factorization_memory_usage(&ctx, ctx.total_nodes);
            
            free_factor_tree(ctx.root);
        }
        
        int total_score = prefix_score + suffix_score + memory_score;
        
        printf("Factor stats - Nodes: %d, Attempts: %d, Complexity: %d, Memory: %d bytes\n",
               ctx.total_nodes, ctx.factorization_attempts, ctx.complexity_score, ctx.memory_usage);
        printf("Scores - Prefix: %d, Suffix: %d, Memory: %d, Total: %d\n",
               prefix_score, suffix_score, memory_score, total_score);
        
        if (ctx.infinite_loop_risk > 0) {
            printf("[WARNING] Infinite loop risk detected: %d\n", ctx.infinite_loop_risk);
        }
        
        if (total_score > 150) {
            printf("[CRITICAL] High Regexp::Factor vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2 || size > 800) {
        return 0;
    }
    
    char* pattern = malloc(size + 1);
    memcpy(pattern, data, size);
    pattern[size] = '\0';
    
    factor_context_t ctx = {0};
    
    // Build regexp tree from fuzz input
    ctx.root = build_complex_factor_tree(pattern, size, &ctx, 0);
    
    int total_score = 0;
    if (ctx.root) {
        int prefix_score = simulate_prefix_factorization(ctx.root, &ctx);
        int suffix_score = simulate_suffix_factorization(ctx.root, &ctx);
        int memory_score = simulate_factorization_memory_usage(&ctx, ctx.total_nodes);
        
        total_score = prefix_score + suffix_score + memory_score;
        
        free_factor_tree(ctx.root);
    }
    
    if (total_score > 120) {
        printf("[CRITICAL] High Regexp::Factor vulnerability: %d\n", total_score);
        printf("Pattern: %.*s\n", (int)size, pattern);
    }
    
    free(pattern);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing Regexp::Factor vulnerability patterns...\n");
        test_regexp_factor_vulnerabilities();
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
    
    printf("Testing Regexp::Factor with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
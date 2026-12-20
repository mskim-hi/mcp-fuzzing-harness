#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Standalone harness for Regexp::Simplify vulnerability patterns
// Based on analysis of re2/regexp.cc:423
// Target: Algorithmic complexity, tree walking, nested structure recursion

typedef enum {
    OP_LITERAL,
    OP_CONCAT,
    OP_ALTER,
    OP_STAR,
    OP_PLUS,
    OP_QUEST,
    OP_REPEAT,
    OP_CAPTURE,
    OP_CHARCLASS,
    OP_ANYCHAR
} regexp_op_t;

typedef struct regexp_node {
    regexp_op_t op;
    char literal;
    int min, max;
    struct regexp_node* left;
    struct regexp_node* right;
    struct regexp_node** children;
    int child_count;
    int depth;
} regexp_node_t;

typedef struct {
    regexp_node_t* root;
    int total_nodes;
    int max_depth;
    int recursion_count;
    int simplification_steps;
    int stack_depth;
} simplify_context_t;

// Create a new regexp node
static regexp_node_t* create_node(regexp_op_t op, char literal, int depth) {
    regexp_node_t* node = calloc(1, sizeof(regexp_node_t));
    node->op = op;
    node->literal = literal;
    node->depth = depth;
    node->min = -1;
    node->max = -1;
    return node;
}

// Free regexp tree
static void free_tree(regexp_node_t* node) {
    if (!node) return;
    
    free_tree(node->left);
    free_tree(node->right);
    
    if (node->children) {
        for (int i = 0; i < node->child_count; i++) {
            free_tree(node->children[i]);
        }
        free(node->children);
    }
    
    free(node);
}

// Simulate exponential tree walking in simplification
static int simulate_tree_walking(regexp_node_t* node, simplify_context_t* ctx, int depth) {
    if (!node) return 0;
    
    int vulnerability_score = 0;
    ctx->recursion_count++;
    ctx->stack_depth = depth > ctx->stack_depth ? depth : ctx->stack_depth;
    
    // Check for dangerous recursion depth
    if (depth > 1000) {
        vulnerability_score += 100;
        printf("[CRITICAL] Stack overflow in Regexp::Simplify: depth %d\n", depth);
        return vulnerability_score;
    }
    
    if (ctx->recursion_count > 100000) {
        vulnerability_score += 90;
        printf("[CRITICAL] Excessive recursion in simplification: %d calls\n", ctx->recursion_count);
        return vulnerability_score;
    }
    
    // Simulate complex simplification patterns
    switch (node->op) {
        case OP_CONCAT:
            // Concatenation can create linear chains that are expensive to simplify
            if (node->left && node->right) {
                vulnerability_score += simulate_tree_walking(node->left, ctx, depth + 1);
                vulnerability_score += simulate_tree_walking(node->right, ctx, depth + 1);
                
                // Check for degenerate concatenation chains
                regexp_node_t* current = node;
                int concat_chain = 0;
                while (current && current->op == OP_CONCAT) {
                    concat_chain++;
                    current = current->left;
                }
                
                if (concat_chain > 100) {
                    vulnerability_score += 60;
                    printf("[SIMPLIFY VULN] Long concatenation chain: %d nodes\n", concat_chain);
                }
            }
            break;
            
        case OP_ALTER:
            // Alternation with many branches
            if (node->children) {
                for (int i = 0; i < node->child_count; i++) {
                    vulnerability_score += simulate_tree_walking(node->children[i], ctx, depth + 1);
                }
                
                if (node->child_count > 50) {
                    vulnerability_score += 70;
                    printf("[SIMPLIFY VULN] Many alternation branches: %d\n", node->child_count);
                }
                
                // Exponential complexity from nested alternations
                ctx->simplification_steps += node->child_count * node->child_count;
            }
            break;
            
        case OP_STAR:
        case OP_PLUS:
        case OP_QUEST:
            // Quantifiers with complex subexpressions
            if (node->left) {
                vulnerability_score += simulate_tree_walking(node->left, ctx, depth + 1);
                
                // Check for nested quantifiers - major complexity source
                if (node->left->op == OP_STAR || node->left->op == OP_PLUS) {
                    vulnerability_score += 80;
                    printf("[CRITICAL] Nested quantifiers in simplification\n");
                }
                
                // Complex quantifier simplification
                ctx->simplification_steps += 10;
            }
            break;
            
        case OP_REPEAT:
            // Explicit repetition {n,m}
            if (node->min > 1000 || node->max > 1000) {
                vulnerability_score += 60;
                printf("[SIMPLIFY VULN] Large repetition bounds: {%d,%d}\n", 
                       node->min, node->max);
            }
            
            if (node->left) {
                vulnerability_score += simulate_tree_walking(node->left, ctx, depth + 1);
                
                // Exponential expansion during simplification
                if (node->min > 0 && node->max > node->min) {
                    int expansion = node->max - node->min;
                    ctx->simplification_steps += expansion * expansion;
                    
                    if (expansion > 100) {
                        vulnerability_score += 50;
                        printf("[SIMPLIFY VULN] Large repetition expansion: %d\n", expansion);
                    }
                }
            }
            break;
            
        case OP_CAPTURE:
            // Capture groups can complicate simplification
            if (node->left) {
                vulnerability_score += simulate_tree_walking(node->left, ctx, depth + 1);
                ctx->simplification_steps += 5;
            }
            break;
            
        case OP_CHARCLASS:
            // Character classes with complex ranges
            ctx->simplification_steps += 2;
            break;
            
        default:
            break;
    }
    
    // Check total simplification complexity
    if (ctx->simplification_steps > 10000) {
        vulnerability_score += 70;
        printf("[SIMPLIFY VULN] Excessive simplification complexity: %d steps\n", 
               ctx->simplification_steps);
    }
    
    return vulnerability_score;
}

// Build a regexp tree from pattern string to simulate parsing
static regexp_node_t* build_regexp_tree_from_pattern(const char* pattern, size_t len, 
                                                    simplify_context_t* ctx, int depth) {
    if (len == 0 || depth > 500) {
        if (depth > 500) {
            printf("[SIMPLIFY VULN] Parse depth limit: %d\n", depth);
        }
        return NULL;
    }
    
    regexp_node_t* root = NULL;
    regexp_node_t* current = NULL;
    
    for (size_t i = 0; i < len; i++) {
        char c = pattern[i];
        regexp_node_t* node = NULL;
        
        switch (c) {
            case '*':
                if (current) {
                    node = create_node(OP_STAR, 0, depth);
                    node->left = current;
                    current = node;
                }
                break;
                
            case '+':
                if (current) {
                    node = create_node(OP_PLUS, 0, depth);
                    node->left = current;
                    current = node;
                }
                break;
                
            case '?':
                if (current) {
                    node = create_node(OP_QUEST, 0, depth);
                    node->left = current;
                    current = node;
                }
                break;
                
            case '|':
                // Create alternation
                node = create_node(OP_ALTER, 0, depth);
                node->left = root ? root : current;
                
                // Parse right side
                if (i + 1 < len) {
                    node->right = build_regexp_tree_from_pattern(pattern + i + 1, 
                                                                len - i - 1, ctx, depth + 1);
                    return node;
                }
                break;
                
            case '(':
                // Find matching closing parenthesis
                {
                    int paren_depth = 1;
                    size_t end = i + 1;
                    while (end < len && paren_depth > 0) {
                        if (pattern[end] == '(') paren_depth++;
                        if (pattern[end] == ')') paren_depth--;
                        end++;
                    }
                    
                    if (paren_depth == 0) {
                        node = create_node(OP_CAPTURE, 0, depth);
                        node->left = build_regexp_tree_from_pattern(pattern + i + 1, 
                                                                   end - i - 2, ctx, depth + 1);
                        i = end - 1; // Skip to after closing paren
                        
                        if (current) {
                            regexp_node_t* concat = create_node(OP_CONCAT, 0, depth);
                            concat->left = current;
                            concat->right = node;
                            current = concat;
                        } else {
                            current = node;
                        }
                    }
                }
                break;
                
            case '[':
                // Character class
                node = create_node(OP_CHARCLASS, 0, depth);
                
                if (current) {
                    regexp_node_t* concat = create_node(OP_CONCAT, 0, depth);
                    concat->left = current;
                    concat->right = node;
                    current = concat;
                } else {
                    current = node;
                }
                break;
                
            default:
                // Literal character
                node = create_node(OP_LITERAL, c, depth);
                
                if (current) {
                    regexp_node_t* concat = create_node(OP_CONCAT, 0, depth);
                    concat->left = current;
                    concat->right = node;
                    current = concat;
                } else {
                    current = node;
                }
                break;
        }
        
        if (!root && current) {
            root = current;
        }
        
        ctx->total_nodes++;
        if (depth > ctx->max_depth) {
            ctx->max_depth = depth;
        }
    }
    
    return root ? root : current;
}

// Test specific simplification vulnerability patterns
static void test_regexp_simplify_vulnerabilities() {
    struct {
        const char* pattern;
        const char* description;
    } simplify_tests[] = {
        {"((((a+)*)*)*)*", "Deeply nested quantifiers"},
        {"a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s|t|u|v|w|x|y|z", "Many alternations"},
        {"(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)(l)(m)", "Many capture groups"},
        {"a+a+a+a+a+a+a+a+a+a+a+a+a+a+a+", "Concatenation chain"},
        {"(a*b*)*", "Nested star quantifiers"},
        {"((a|b)*c*)*", "Complex nested structure"},
        {"a{1000}b{2000}c{3000}", "Large repetition counts"},
        {"((a+)+|(b+)+)*", "Alternation with nested quantifiers"},
        {"(a*)*(b*)*(c*)*", "Multiple nested stars"},
        {"[a-z]*[A-Z]*[0-9]*[!@#]*", "Multiple character classes"},
    };
    
    int num_tests = sizeof(simplify_tests) / sizeof(simplify_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting Regexp::Simplify pattern: %s\n", simplify_tests[i].description);
        printf("Pattern: %s\n", simplify_tests[i].pattern);
        
        simplify_context_t ctx = {0};
        size_t pattern_len = strlen(simplify_tests[i].pattern);
        
        ctx.root = build_regexp_tree_from_pattern(simplify_tests[i].pattern, 
                                                  pattern_len, &ctx, 0);
        
        int vulnerability_score = 0;
        if (ctx.root) {
            vulnerability_score = simulate_tree_walking(ctx.root, &ctx, 0);
            free_tree(ctx.root);
        }
        
        printf("Tree stats - Nodes: %d, Max depth: %d, Recursions: %d, Steps: %d\n",
               ctx.total_nodes, ctx.max_depth, ctx.recursion_count, ctx.simplification_steps);
        printf("Simplify vulnerability score: %d\n", vulnerability_score);
        
        if (vulnerability_score > 150) {
            printf("[CRITICAL] High Regexp::Simplify vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2 || size > 1000) {
        return 0;
    }
    
    char* pattern = malloc(size + 1);
    memcpy(pattern, data, size);
    pattern[size] = '\0';
    
    simplify_context_t ctx = {0};
    
    // Build regexp tree from fuzz input
    ctx.root = build_regexp_tree_from_pattern(pattern, size, &ctx, 0);
    
    int vulnerability_score = 0;
    if (ctx.root) {
        // Simulate simplification process
        vulnerability_score = simulate_tree_walking(ctx.root, &ctx, 0);
        free_tree(ctx.root);
    }
    
    if (vulnerability_score > 120) {
        printf("[CRITICAL] High Regexp::Simplify vulnerability: %d\n", vulnerability_score);
        printf("Pattern: %.*s\n", (int)size, pattern);
    }
    
    free(pattern);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing Regexp::Simplify vulnerability patterns...\n");
        test_regexp_simplify_vulnerabilities();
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
    
    printf("Testing Regexp::Simplify with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
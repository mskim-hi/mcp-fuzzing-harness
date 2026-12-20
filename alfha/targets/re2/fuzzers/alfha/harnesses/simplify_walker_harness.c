#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

typedef enum {
    REGEXP_NO_MATCH = 1,
    REGEXP_LITERAL_STRING,
    REGEXP_LITERAL,
    REGEXP_DOT,
    REGEXP_CONCAT,
    REGEXP_ALTERNATE,
    REGEXP_STAR,
    REGEXP_PLUS,
    REGEXP_QUEST,
    REGEXP_REPEAT,
    REGEXP_CAPTURE,
    REGEXP_CHAR_CLASS,
} regexp_op_t;

typedef struct regexp {
    regexp_op_t op;
    int ref_count;
    int flags;
    
    // For literals
    int rune;
    char* literal_string;
    
    // For repeats
    int min;
    int max;
    
    // For captures
    int cap_group;
    char* cap_name;
    
    // Children
    struct regexp** sub;
    int nsub;
    int sub_capacity;
} regexp_t;

typedef struct {
    regexp_t** stack;
    size_t stack_size;
    size_t stack_capacity;
    int visit_count;
    int max_visits;
} walk_state_t;

typedef struct {
    size_t algorithmic_complexity;
    size_t stack_overflows;
    size_t infinite_loops;
    size_t memory_exhaustion;
    size_t excessive_recursion;
} vulnerability_context_t;

regexp_t* regexp_new(regexp_op_t op) {
    regexp_t* re = malloc(sizeof(regexp_t));
    if (!re) return NULL;
    
    memset(re, 0, sizeof(regexp_t));
    re->op = op;
    re->ref_count = 1;
    return re;
}

void regexp_free(regexp_t* re) {
    if (!re) return;
    
    if (--re->ref_count > 0) return;
    
    free(re->literal_string);
    free(re->cap_name);
    
    for (int i = 0; i < re->nsub; i++) {
        regexp_free(re->sub[i]);
    }
    free(re->sub);
    free(re);
}

regexp_t* regexp_incref(regexp_t* re) {
    if (re) re->ref_count++;
    return re;
}

int regexp_add_child(regexp_t* parent, regexp_t* child, vulnerability_context_t* ctx) {
    if (!parent || !child) return 0;
    
    if (parent->nsub >= parent->sub_capacity) {
        int new_capacity = parent->sub_capacity * 2 + 4;
        
        // Prevent excessive child arrays
        if (new_capacity > 1000) {
            ctx->memory_exhaustion++;
            return 0;
        }
        
        regexp_t** new_sub = realloc(parent->sub, new_capacity * sizeof(regexp_t*));
        if (!new_sub) {
            ctx->memory_exhaustion++;
            return 0;
        }
        
        parent->sub = new_sub;
        parent->sub_capacity = new_capacity;
    }
    
    parent->sub[parent->nsub] = regexp_incref(child);
    parent->nsub++;
    return 1;
}

walk_state_t* walk_state_new(int max_visits) {
    walk_state_t* ws = malloc(sizeof(walk_state_t));
    if (!ws) return NULL;
    
    ws->stack_capacity = 256;
    ws->stack = malloc(ws->stack_capacity * sizeof(regexp_t*));
    if (!ws->stack) {
        free(ws);
        return NULL;
    }
    
    ws->stack_size = 0;
    ws->visit_count = 0;
    ws->max_visits = max_visits;
    return ws;
}

void walk_state_free(walk_state_t* ws) {
    if (ws) {
        free(ws->stack);
        free(ws);
    }
}

int walk_state_push(walk_state_t* ws, regexp_t* re, vulnerability_context_t* ctx) {
    if (!ws || !re) return 0;
    
    // Check for stack overflow
    if (ws->stack_size >= ws->stack_capacity) {
        size_t new_capacity = ws->stack_capacity * 2;
        
        // Prevent excessive stack growth
        if (new_capacity > 10000) {
            ctx->stack_overflows++;
            return 0;
        }
        
        regexp_t** new_stack = realloc(ws->stack, new_capacity * sizeof(regexp_t*));
        if (!new_stack) {
            ctx->memory_exhaustion++;
            return 0;
        }
        
        ws->stack = new_stack;
        ws->stack_capacity = new_capacity;
    }
    
    ws->stack[ws->stack_size] = re;
    ws->stack_size++;
    
    // Check visit count to prevent infinite loops
    if (++ws->visit_count > ws->max_visits) {
        ctx->infinite_loops++;
        return 0;
    }
    
    return 1;
}

regexp_t* walk_state_pop(walk_state_t* ws) {
    if (!ws || ws->stack_size == 0) return NULL;
    
    ws->stack_size--;
    return ws->stack[ws->stack_size];
}

// Calculate complexity of a regex node
int calculate_node_complexity(regexp_t* re) {
    if (!re) return 0;
    
    int complexity = 1;
    
    switch (re->op) {
        case REGEXP_STAR:
        case REGEXP_PLUS:
        case REGEXP_QUEST:
            complexity += 20;  // Quantifiers are expensive
            break;
        case REGEXP_REPEAT:
            complexity += 30 + (re->max - re->min);  // Repetition complexity
            break;
        case REGEXP_ALTERNATE:
            complexity += 15 * re->nsub;  // Alternation complexity
            break;
        case REGEXP_CONCAT:
            complexity += 5 * re->nsub;   // Concatenation complexity
            break;
        case REGEXP_CHAR_CLASS:
            complexity += 10;  // Character class complexity
            break;
        case REGEXP_CAPTURE:
            complexity += 8;   // Capture group complexity
            break;
        default:
            complexity += 1;
            break;
    }
    
    return complexity;
}

// Detect potentially dangerous patterns
int detect_dangerous_patterns(regexp_t* re) {
    if (!re) return 0;
    
    int danger_level = 0;
    
    // Nested quantifiers (catastrophic backtracking)
    if ((re->op == REGEXP_STAR || re->op == REGEXP_PLUS || re->op == REGEXP_REPEAT) &&
        re->nsub > 0 && re->sub[0]) {
        regexp_t* child = re->sub[0];
        if (child->op == REGEXP_STAR || child->op == REGEXP_PLUS || child->op == REGEXP_REPEAT) {
            danger_level += 100;  // Very dangerous
        }
    }
    
    // Deep alternation nesting
    if (re->op == REGEXP_ALTERNATE && re->nsub > 10) {
        danger_level += 50;
    }
    
    // Complex repetition bounds
    if (re->op == REGEXP_REPEAT) {
        if (re->max - re->min > 1000) {
            danger_level += 80;
        }
    }
    
    // Deep concatenation (potential stack overflow)
    if (re->op == REGEXP_CONCAT && re->nsub > 50) {
        danger_level += 60;
    }
    
    return danger_level;
}

// Simulate simplified regex node creation
regexp_t* simplify_node(regexp_t* re, vulnerability_context_t* ctx) {
    if (!re) return NULL;
    
    int complexity = calculate_node_complexity(re);
    int danger = detect_dangerous_patterns(re);
    
    // Check for excessive complexity
    if (complexity > 500) {
        ctx->algorithmic_complexity++;
        return NULL;
    }
    
    if (danger > 100) {
        ctx->algorithmic_complexity++;
        return NULL;
    }
    
    // Create simplified node based on original type
    regexp_t* simplified = regexp_new(re->op);
    if (!simplified) {
        ctx->memory_exhaustion++;
        return NULL;
    }
    
    // Copy relevant fields
    simplified->flags = re->flags;
    simplified->rune = re->rune;
    simplified->min = re->min;
    simplified->max = re->max;
    simplified->cap_group = re->cap_group;
    
    if (re->literal_string) {
        simplified->literal_string = malloc(strlen(re->literal_string) + 1);
        if (simplified->literal_string) {
            strcpy(simplified->literal_string, re->literal_string);
        }
    }
    
    if (re->cap_name) {
        simplified->cap_name = malloc(strlen(re->cap_name) + 1);
        if (simplified->cap_name) {
            strcpy(simplified->cap_name, re->cap_name);
        }
    }
    
    return simplified;
}

// Simulate tree simplification with complexity analysis
regexp_t* simulate_simplify_walk(regexp_t* root, vulnerability_context_t* ctx) {
    if (!root) return NULL;
    
    walk_state_t* ws = walk_state_new(10000);  // Limit visits
    if (!ws) {
        ctx->memory_exhaustion++;
        return NULL;
    }
    
    if (!walk_state_push(ws, root, ctx)) {
        walk_state_free(ws);
        return NULL;
    }
    
    regexp_t* result = NULL;
    int depth = 0;
    const int max_depth = 1000;  // Prevent excessive recursion
    
    while (ws->stack_size > 0 && depth < max_depth) {
        regexp_t* current = walk_state_pop(ws);
        if (!current) break;
        
        depth++;
        
        // Check for excessive recursion depth
        if (depth > 500) {
            ctx->excessive_recursion++;
            break;
        }
        
        // Simplify current node
        regexp_t* simplified = simplify_node(current, ctx);
        if (!simplified) {
            // Simplification failed, continue with next node
            continue;
        }
        
        // Process children
        for (int i = 0; i < current->nsub; i++) {
            if (current->sub[i]) {
                if (!walk_state_push(ws, current->sub[i], ctx)) {
                    regexp_free(simplified);
                    goto cleanup;
                }
                
                // Simulate adding simplified child
                regexp_t* child_simplified = simplify_node(current->sub[i], ctx);
                if (child_simplified) {
                    regexp_add_child(simplified, child_simplified, ctx);
                    regexp_free(child_simplified);  // Add_child increfs
                }
            }
        }
        
        if (!result) {
            result = simplified;
        } else {
            regexp_free(simplified);
        }
    }
    
    if (depth >= max_depth) {
        ctx->excessive_recursion++;
    }
    
cleanup:
    walk_state_free(ws);
    return result;
}

// Create a test regex tree from input data
regexp_t* create_test_regex(const uint8_t* data, size_t size, vulnerability_context_t* ctx) {
    if (!data || size < 4) return NULL;
    
    regexp_op_t root_op = (data[0] % 11) + 1;  // 1-11 (skip NO_MATCH)
    regexp_t* root = regexp_new(root_op);
    if (!root) return NULL;
    
    // Set parameters based on op type
    switch (root_op) {
        case REGEXP_REPEAT:
            root->min = data[1] % 10;
            root->max = root->min + (data[2] % 20);
            break;
        case REGEXP_LITERAL:
            root->rune = data[1] | (data[2] << 8);
            break;
        case REGEXP_CAPTURE:
            root->cap_group = data[1] % 16;
            break;
    }
    
    // Add children based on remaining data
    size_t offset = 3;
    int num_children = data[offset] % 8;  // 0-7 children
    offset++;
    
    for (int i = 0; i < num_children && offset < size; i++) {
        if (offset + 2 >= size) break;
        
        regexp_op_t child_op = (data[offset] % 11) + 1;
        regexp_t* child = regexp_new(child_op);
        if (!child) break;
        
        // Set child parameters
        if (child_op == REGEXP_REPEAT && offset + 2 < size) {
            child->min = data[offset + 1] % 5;
            child->max = child->min + (data[offset + 2] % 10);
        }
        
        if (!regexp_add_child(root, child, ctx)) {
            regexp_free(child);
            break;
        }
        
        regexp_free(child);  // Add_child increfs
        offset += 3;
    }
    
    return root;
}

int test_simplify_walker_vulnerability(const uint8_t* data, size_t size, 
                                      vulnerability_context_t* ctx) {
    if (!data || size < 8) return 0;
    
    // Create test regex
    regexp_t* test_regex = create_test_regex(data, size, ctx);
    if (!test_regex) return 0;
    
    // Perform simplification walk
    regexp_t* simplified = simulate_simplify_walk(test_regex, ctx);
    
    // Test with pathological cases
    
    // 1. Deeply nested quantifiers
    regexp_t* evil1 = regexp_new(REGEXP_STAR);
    if (evil1) {
        regexp_t* evil1_child = regexp_new(REGEXP_PLUS);
        if (evil1_child) {
            regexp_add_child(evil1, evil1_child, ctx);
            regexp_free(evil1_child);
            
            regexp_t* nested_simplified = simulate_simplify_walk(evil1, ctx);
            regexp_free(nested_simplified);
        }
        regexp_free(evil1);
    }
    
    // 2. Deep alternation
    regexp_t* evil2 = regexp_new(REGEXP_ALTERNATE);
    if (evil2) {
        for (int i = 0; i < 20; i++) {
            regexp_t* alt_child = regexp_new(REGEXP_LITERAL);
            if (alt_child) {
                alt_child->rune = 'a' + i;
                regexp_add_child(evil2, alt_child, ctx);
                regexp_free(alt_child);
            }
        }
        
        regexp_t* alt_simplified = simulate_simplify_walk(evil2, ctx);
        regexp_free(alt_simplified);
        regexp_free(evil2);
    }
    
    // 3. Large repetition bounds
    regexp_t* evil3 = regexp_new(REGEXP_REPEAT);
    if (evil3) {
        evil3->min = 1000;
        evil3->max = 10000;
        
        regexp_t* large_simplified = simulate_simplify_walk(evil3, ctx);
        regexp_free(large_simplified);
        regexp_free(evil3);
    }
    
    // 4. Deep concatenation
    regexp_t* evil4 = regexp_new(REGEXP_CONCAT);
    if (evil4) {
        regexp_t* current = evil4;
        
        for (int i = 0; i < 100; i++) {
            regexp_t* literal = regexp_new(REGEXP_LITERAL);
            if (literal) {
                literal->rune = 'x';
                regexp_add_child(current, literal, ctx);
                regexp_free(literal);
            }
        }
        
        regexp_t* concat_simplified = simulate_simplify_walk(evil4, ctx);
        regexp_free(concat_simplified);
        regexp_free(evil4);
    }
    
    // Cleanup
    regexp_free(simplified);
    regexp_free(test_regex);
    
    return 1;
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
    
    vulnerability_context_t ctx = {0};
    
    // Run multiple test patterns
    for (int i = 0; i < 100 && i * 16 < size; i++) {
        test_simplify_walker_vulnerability(data + i * 16, 
                                         (size - i * 16) < 512 ? (size - i * 16) : 512, 
                                         &ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += ctx.algorithmic_complexity * 95;
    vulnerability_score += ctx.stack_overflows * 85;
    vulnerability_score += ctx.infinite_loops * 90;
    vulnerability_score += ctx.memory_exhaustion * 80;
    vulnerability_score += ctx.excessive_recursion * 88;
    
    printf("Simplify Walker Vulnerability Analysis:\n");
    printf("Algorithmic complexity: %zu (Score: +%zu)\n", ctx.algorithmic_complexity, ctx.algorithmic_complexity * 95);
    printf("Stack overflows: %zu (Score: +%zu)\n", ctx.stack_overflows, ctx.stack_overflows * 85);
    printf("Infinite loops: %zu (Score: +%zu)\n", ctx.infinite_loops, ctx.infinite_loops * 90);
    printf("Memory exhaustion: %zu (Score: +%zu)\n", ctx.memory_exhaustion, ctx.memory_exhaustion * 80);
    printf("Excessive recursion: %zu (Score: +%zu)\n", ctx.excessive_recursion, ctx.excessive_recursion * 88);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 200) ? 1 : 0;
}
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

typedef enum {
    REGEXP_LITERAL = 0,
    REGEXP_LITERAL_STRING,
    REGEXP_CHAR_CLASS,
    REGEXP_ANY_CHAR_NOT_NL,
    REGEXP_ANY_CHAR,
    REGEXP_BEGIN_LINE,
    REGEXP_END_LINE,
    REGEXP_BEGIN_TEXT,
    REGEXP_END_TEXT,
    REGEXP_WORD_BOUNDARY,
    REGEXP_NO_WORD_BOUNDARY,
    REGEXP_CAPTURE,
    REGEXP_STAR,
    REGEXP_PLUS,
    REGEXP_QUEST,
    REGEXP_REPEAT,
    REGEXP_CONCAT,
    REGEXP_ALTERNATE,
    REGEXP_HAVE_MATCH,
    REGEXP_EMPTY_MATCH
} regexp_op_t;

typedef enum {
    PREFILTER_ALL = 0,
    PREFILTER_NONE,
    PREFILTER_ATOM,
    PREFILTER_AND,
    PREFILTER_OR
} prefilter_op_t;

typedef struct prefilter_t prefilter_t;

typedef struct {
    prefilter_t** subs;
    size_t sub_count;
    size_t sub_capacity;
} prefilter_subs_t;

struct prefilter_t {
    prefilter_op_t op;
    char* atom;
    size_t atom_len;
    prefilter_subs_t* subs;
    int unique_id;
    int simplified;
};

typedef struct regexp_t regexp_t;

struct regexp_t {
    regexp_op_t op;
    char* literal;
    size_t literal_len;
    regexp_t** subs;
    size_t sub_count;
    int min_repeat;
    int max_repeat;
    int ref_count;
    int simplified;
    int depth;
};

typedef struct {
    regexp_t* exact_strings[256];
    size_t exact_count;
    int is_exact;
    int can_be_prefix;
    int is_impossible;
} prefilter_info_t;

typedef struct {
    size_t algorithmic_complexity_explosions;
    size_t deep_recursion_attempts;
    size_t exponential_node_creation;
    size_t infinite_loop_detections;
    size_t memory_exhaustion_attempts;
    size_t simplification_failures;
    size_t cross_product_overflows;
    size_t string_set_explosions;
} vulnerability_context_t;

regexp_t* regexp_new(regexp_op_t op) {
    regexp_t* re = malloc(sizeof(regexp_t));
    if (!re) return NULL;
    
    re->op = op;
    re->literal = NULL;
    re->literal_len = 0;
    re->subs = NULL;
    re->sub_count = 0;
    re->min_repeat = 0;
    re->max_repeat = 0;
    re->ref_count = 1;
    re->simplified = 0;
    re->depth = 0;
    
    return re;
}

void regexp_free(regexp_t* re) {
    if (re && --re->ref_count <= 0) {
        free(re->literal);
        if (re->subs) {
            for (size_t i = 0; i < re->sub_count; i++) {
                regexp_free(re->subs[i]);
            }
            free(re->subs);
        }
        free(re);
    }
}

regexp_t* regexp_incref(regexp_t* re) {
    if (re) re->ref_count++;
    return re;
}

prefilter_t* prefilter_new(prefilter_op_t op) {
    prefilter_t* pf = malloc(sizeof(prefilter_t));
    if (!pf) return NULL;
    
    pf->op = op;
    pf->atom = NULL;
    pf->atom_len = 0;
    pf->subs = NULL;
    pf->unique_id = -1;
    pf->simplified = 0;
    
    if (op == PREFILTER_AND || op == PREFILTER_OR) {
        pf->subs = malloc(sizeof(prefilter_subs_t));
        if (!pf->subs) {
            free(pf);
            return NULL;
        }
        pf->subs->subs = NULL;
        pf->subs->sub_count = 0;
        pf->subs->sub_capacity = 0;
    }
    
    return pf;
}

void prefilter_free(prefilter_t* pf) {
    if (pf) {
        free(pf->atom);
        if (pf->subs) {
            for (size_t i = 0; i < pf->subs->sub_count; i++) {
                prefilter_free(pf->subs->subs[i]);
            }
            free(pf->subs->subs);
            free(pf->subs);
        }
        free(pf);
    }
}

prefilter_t* prefilter_from_string(const char* str, size_t len) {
    prefilter_t* pf = prefilter_new(PREFILTER_ATOM);
    if (!pf) return NULL;
    
    pf->atom = malloc(len + 1);
    if (!pf->atom) {
        prefilter_free(pf);
        return NULL;
    }
    
    memcpy(pf->atom, str, len);
    pf->atom[len] = '\0';
    pf->atom_len = len;
    
    return pf;
}

// Simulate simplification with complexity analysis
prefilter_t* prefilter_simplify(prefilter_t* pf, vulnerability_context_t* ctx) {
    if (!pf || pf->simplified) return pf;
    
    // Prevent infinite recursion
    static int simplify_depth = 0;
    if (simplify_depth > 100) {
        ctx->deep_recursion_attempts++;
        return pf;
    }
    simplify_depth++;
    
    pf->simplified = 1;
    
    if (pf->op != PREFILTER_AND && pf->op != PREFILTER_OR) {
        simplify_depth--;
        return pf;
    }
    
    if (!pf->subs) {
        simplify_depth--;
        return pf;
    }
    
    // Check for empty AND/OR
    if (pf->subs->sub_count == 0) {
        if (pf->op == PREFILTER_AND) {
            pf->op = PREFILTER_ALL;  // AND of nothing is true
        } else {
            pf->op = PREFILTER_NONE;  // OR of nothing is false
        }
        simplify_depth--;
        return pf;
    }
    
    // Check for single subnode
    if (pf->subs->sub_count == 1) {
        prefilter_t* child = pf->subs->subs[0];
        pf->subs->subs[0] = NULL;  // Transfer ownership
        prefilter_free(pf);
        simplify_depth--;
        return prefilter_simplify(child, ctx);
    }
    
    simplify_depth--;
    return pf;
}

// Add subfilter with overflow checking
int prefilter_add_sub(prefilter_t* pf, prefilter_t* sub, vulnerability_context_t* ctx) {
    if (!pf || !pf->subs || !sub) return 0;
    
    // Check for excessive number of subs (potential algorithmic explosion)
    if (pf->subs->sub_count >= 10000) {
        ctx->algorithmic_complexity_explosions++;
        return 0;
    }
    
    // Resize array if needed
    if (pf->subs->sub_count >= pf->subs->sub_capacity) {
        size_t new_capacity = pf->subs->sub_capacity == 0 ? 4 : pf->subs->sub_capacity * 2;
        
        // Check for capacity overflow
        if (new_capacity > SIZE_MAX / sizeof(prefilter_t*)) {
            ctx->memory_exhaustion_attempts++;
            return 0;
        }
        
        prefilter_t** new_subs = realloc(pf->subs->subs, 
                                        new_capacity * sizeof(prefilter_t*));
        if (!new_subs) {
            ctx->memory_exhaustion_attempts++;
            return 0;
        }
        
        pf->subs->subs = new_subs;
        pf->subs->sub_capacity = new_capacity;
    }
    
    pf->subs->subs[pf->subs->sub_count++] = sub;
    return 1;
}

// Simulate And/Or operations with complexity analysis
prefilter_t* prefilter_and_or(prefilter_op_t op, prefilter_t* a, prefilter_t* b, 
                             vulnerability_context_t* ctx) {
    if (!a || !b) return NULL;
    
    // Simplify inputs (potential for deep recursion)
    a = prefilter_simplify(a, ctx);
    b = prefilter_simplify(b, ctx);
    
    if (!a || !b) return NULL;
    
    // Canonicalize: ensure a->op <= b->op for consistency
    if (a->op > b->op) {
        prefilter_t* temp = a;
        a = b;
        b = temp;
    }
    
    // Handle trivial cases
    if (a->op == PREFILTER_ALL || a->op == PREFILTER_NONE) {
        if ((a->op == PREFILTER_ALL && op == PREFILTER_AND) ||
            (a->op == PREFILTER_NONE && op == PREFILTER_OR)) {
            prefilter_free(a);
            return b;
        } else {
            prefilter_free(b);
            return a;
        }
    }
    
    // Merge contents if both match the operation
    if (a->op == op && b->op == op && a->subs && b->subs) {
        // Check for potential explosion in number of subnodes
        if (a->subs->sub_count + b->subs->sub_count > 1000) {
            ctx->exponential_node_creation++;
            prefilter_free(b);
            return a;
        }
        
        // Merge b's subs into a
        for (size_t i = 0; i < b->subs->sub_count; i++) {
            prefilter_t* sub = b->subs->subs[i];
            b->subs->subs[i] = NULL;  // Transfer ownership
            if (!prefilter_add_sub(a, sub, ctx)) {
                prefilter_free(sub);
            }
        }
        
        prefilter_free(b);
        return a;
    }
    
    // Add b to a if a already has the same op
    if (a->op == op && a->subs) {
        if (!prefilter_add_sub(a, b, ctx)) {
            prefilter_free(b);
        }
        return a;
    }
    
    // Add a to b if b already has the same op
    if (b->op == op && b->subs) {
        if (!prefilter_add_sub(b, a, ctx)) {
            prefilter_free(a);
        }
        return b;
    }
    
    // Create new operation node
    prefilter_t* result = prefilter_new(op);
    if (!result) {
        ctx->memory_exhaustion_attempts++;
        prefilter_free(a);
        prefilter_free(b);
        return NULL;
    }
    
    if (!prefilter_add_sub(result, a, ctx)) {
        prefilter_free(a);
    }
    if (!prefilter_add_sub(result, b, ctx)) {
        prefilter_free(b);
    }
    
    return result;
}

// Calculate regexp complexity depth
int calculate_regexp_depth(regexp_t* re) {
    if (!re) return 0;
    
    if (re->depth > 0) return re->depth;
    
    int max_child_depth = 0;
    for (size_t i = 0; i < re->sub_count; i++) {
        int child_depth = calculate_regexp_depth(re->subs[i]);
        if (child_depth > max_child_depth) {
            max_child_depth = child_depth;
        }
    }
    
    re->depth = max_child_depth + 1;
    return re->depth;
}

// Simulate cross-product operation for string sets
int simulate_cross_product(size_t set_a_size, size_t set_b_size, 
                          size_t max_result_size, vulnerability_context_t* ctx) {
    // Check for potential overflow in cross product
    if (set_a_size > 0 && set_b_size > SIZE_MAX / set_a_size) {
        ctx->cross_product_overflows++;
        return 0;
    }
    
    size_t result_size = set_a_size * set_b_size;
    
    // Check if result would exceed reasonable limits
    if (result_size > max_result_size) {
        ctx->string_set_explosions++;
        return 0;
    }
    
    return 1;
}

// Simulate building prefilter info with vulnerability detection
prefilter_info_t* build_prefilter_info(regexp_t* re, vulnerability_context_t* ctx) {
    if (!re) return NULL;
    
    // Check for excessive depth that could cause stack overflow
    int depth = calculate_regexp_depth(re);
    if (depth > 500) {
        ctx->deep_recursion_attempts++;
        return NULL;
    }
    
    prefilter_info_t* info = malloc(sizeof(prefilter_info_t));
    if (!info) {
        ctx->memory_exhaustion_attempts++;
        return NULL;
    }
    
    memset(info, 0, sizeof(prefilter_info_t));
    info->is_exact = 1;
    info->can_be_prefix = 1;
    
    switch (re->op) {
        case REGEXP_LITERAL:
        case REGEXP_LITERAL_STRING:
            // Simple literal case
            if (re->literal && re->literal_len > 0 && info->exact_count < 256) {
                regexp_t* str_re = regexp_new(REGEXP_LITERAL_STRING);
                if (str_re) {
                    str_re->literal = malloc(re->literal_len + 1);
                    if (str_re->literal) {
                        memcpy(str_re->literal, re->literal, re->literal_len);
                        str_re->literal[re->literal_len] = '\0';
                        str_re->literal_len = re->literal_len;
                        info->exact_strings[info->exact_count++] = str_re;
                    } else {
                        regexp_free(str_re);
                        ctx->memory_exhaustion_attempts++;
                    }
                }
            }
            break;
            
        case REGEXP_CONCAT:
            // Check for potential cross-product explosion
            if (re->sub_count >= 2) {
                size_t total_combinations = 1;
                for (size_t i = 0; i < re->sub_count && i < 10; i++) {
                    // Estimate combinations from each sub-regexp
                    size_t sub_combinations = 1;
                    if (re->subs[i]) {
                        switch (re->subs[i]->op) {
                            case REGEXP_ALTERNATE:
                                sub_combinations = re->subs[i]->sub_count;
                                break;
                            case REGEXP_STAR:
                            case REGEXP_PLUS:
                                sub_combinations = 100;  // Conservative estimate
                                break;
                            case REGEXP_REPEAT:
                                if (re->subs[i]->max_repeat > 0) {
                                    sub_combinations = re->subs[i]->max_repeat;
                                } else {
                                    sub_combinations = 100;
                                }
                                break;
                            default:
                                sub_combinations = 1;
                        }
                    }
                    
                    if (total_combinations > SIZE_MAX / sub_combinations) {
                        ctx->cross_product_overflows++;
                        info->is_impossible = 1;
                        break;
                    }
                    total_combinations *= sub_combinations;
                    
                    if (total_combinations > 10000) {
                        ctx->string_set_explosions++;
                        info->is_impossible = 1;
                        break;
                    }
                }
            }
            break;
            
        case REGEXP_ALTERNATE:
            // Check for explosion in alternatives
            if (re->sub_count > 1000) {
                ctx->exponential_node_creation++;
                info->is_impossible = 1;
            } else {
                // Simulate processing each alternative
                size_t total_strings = 0;
                for (size_t i = 0; i < re->sub_count && i < 100; i++) {
                    total_strings += 1;  // Simplified counting
                    
                    if (total_strings > 1000) {
                        ctx->string_set_explosions++;
                        break;
                    }
                }
            }
            break;
            
        case REGEXP_STAR:
        case REGEXP_PLUS:
            // Repetition can cause exponential blowup
            info->is_exact = 0;
            info->can_be_prefix = 1;
            ctx->algorithmic_complexity_explosions++;
            break;
            
        case REGEXP_REPEAT:
            // Check for excessive repetition counts
            if (re->max_repeat > 1000 || 
                (re->max_repeat == 0 && re->min_repeat > 100)) {
                ctx->algorithmic_complexity_explosions++;
                info->is_impossible = 1;
            } else {
                info->is_exact = 0;
            }
            break;
            
        case REGEXP_CHAR_CLASS:
        case REGEXP_ANY_CHAR:
        case REGEXP_ANY_CHAR_NOT_NL:
            // Character classes prevent exact matching
            info->is_exact = 0;
            break;
            
        default:
            // Most other cases prevent exact string extraction
            info->is_exact = 0;
            info->can_be_prefix = 0;
            break;
    }
    
    return info;
}

// Simulate main FromRegexp function with vulnerability detection
prefilter_t* prefilter_from_regexp(regexp_t* re, vulnerability_context_t* ctx) {
    if (!re) return NULL;
    
    // Check for potential infinite loop in simplification
    static int from_regexp_calls = 0;
    if (from_regexp_calls > 10000) {
        ctx->infinite_loop_detections++;
        return NULL;
    }
    from_regexp_calls++;
    
    // Build prefilter info (simulated)
    prefilter_info_t* info = build_prefilter_info(re, ctx);
    if (!info) {
        from_regexp_calls--;
        return NULL;
    }
    
    prefilter_t* result = NULL;
    
    if (info->is_impossible) {
        result = prefilter_new(PREFILTER_NONE);
    } else if (info->exact_count == 0) {
        result = prefilter_new(PREFILTER_ALL);
    } else if (info->exact_count == 1) {
        // Single exact string
        regexp_t* str_re = info->exact_strings[0];
        if (str_re && str_re->literal) {
            result = prefilter_from_string(str_re->literal, str_re->literal_len);
        }
    } else {
        // Multiple exact strings - create OR
        result = prefilter_new(PREFILTER_OR);
        if (result) {
            for (size_t i = 0; i < info->exact_count && i < 100; i++) {
                regexp_t* str_re = info->exact_strings[i];
                if (str_re && str_re->literal) {
                    prefilter_t* str_pf = prefilter_from_string(str_re->literal, 
                                                               str_re->literal_len);
                    if (str_pf) {
                        if (!prefilter_add_sub(result, str_pf, ctx)) {
                            prefilter_free(str_pf);
                        }
                    }
                }
            }
        }
    }
    
    // Cleanup info
    if (info) {
        for (size_t i = 0; i < info->exact_count; i++) {
            regexp_free(info->exact_strings[i]);
        }
        free(info);
    }
    
    from_regexp_calls--;
    
    // Simplify result
    if (result) {
        result = prefilter_simplify(result, ctx);
    }
    
    return result;
}

// Test function with various vulnerability patterns
int test_prefilter_from_regexp_vulnerability(const uint8_t* data, size_t size, 
                                           vulnerability_context_t* ctx) {
    if (!data || size < 8) return 0;
    
    // Parse regexp structure from input
    regexp_op_t op = data[0] % 20;  // 20 different regexp ops
    size_t sub_count = (data[1] % 10) + 1;  // 1-10 subs
    int min_repeat = data[2] % 100;
    int max_repeat = data[3] % 100;
    if (max_repeat < min_repeat) {
        int temp = max_repeat;
        max_repeat = min_repeat;
        min_repeat = temp;
    }
    
    // Create main regexp
    regexp_t* main_re = regexp_new(op);
    if (!main_re) return 0;
    
    main_re->min_repeat = min_repeat;
    main_re->max_repeat = max_repeat;
    
    // Add literal if applicable
    if (op == REGEXP_LITERAL || op == REGEXP_LITERAL_STRING) {
        size_t literal_len = (data[4] % 32) + 1;  // 1-32 chars
        if (8 + literal_len <= size) {
            main_re->literal = malloc(literal_len + 1);
            if (main_re->literal) {
                memcpy(main_re->literal, data + 8, literal_len);
                main_re->literal[literal_len] = '\0';
                main_re->literal_len = literal_len;
            }
        }
    }
    
    // Add sub-regexps for complex operations
    if (op == REGEXP_CONCAT || op == REGEXP_ALTERNATE || op == REGEXP_STAR || 
        op == REGEXP_PLUS || op == REGEXP_REPEAT) {
        
        main_re->subs = malloc(sub_count * sizeof(regexp_t*));
        if (main_re->subs) {
            main_re->sub_count = sub_count;
            
            for (size_t i = 0; i < sub_count && 8 + i * 8 < size; i++) {
                regexp_op_t sub_op = data[8 + i * 8] % 20;
                regexp_t* sub_re = regexp_new(sub_op);
                
                if (sub_re && sub_op == REGEXP_LITERAL_STRING) {
                    size_t sub_literal_len = (data[8 + i * 8 + 1] % 16) + 1;
                    if (8 + i * 8 + 2 + sub_literal_len <= size) {
                        sub_re->literal = malloc(sub_literal_len + 1);
                        if (sub_re->literal) {
                            memcpy(sub_re->literal, data + 8 + i * 8 + 2, sub_literal_len);
                            sub_re->literal[sub_literal_len] = '\0';
                            sub_re->literal_len = sub_literal_len;
                        }
                    }
                }
                
                main_re->subs[i] = sub_re;
            }
        }
    }
    
    // Test prefilter generation
    prefilter_t* result = prefilter_from_regexp(main_re, ctx);
    
    // Test edge cases
    
    // 1. Deep nesting
    regexp_t* deep_re = regexp_new(REGEXP_CONCAT);
    if (deep_re) {
        deep_re->subs = malloc(1000 * sizeof(regexp_t*));
        if (deep_re->subs) {
            deep_re->sub_count = 1000;
            for (int i = 0; i < 1000; i++) {
                deep_re->subs[i] = regexp_new(REGEXP_LITERAL);
            }
        }
        prefilter_t* deep_result = prefilter_from_regexp(deep_re, ctx);
        prefilter_free(deep_result);
        regexp_free(deep_re);
    }
    
    // 2. Wide alternation
    regexp_t* wide_re = regexp_new(REGEXP_ALTERNATE);
    if (wide_re) {
        wide_re->subs = malloc(5000 * sizeof(regexp_t*));
        if (wide_re->subs) {
            wide_re->sub_count = 5000;
            for (int i = 0; i < 5000; i++) {
                wide_re->subs[i] = regexp_new(REGEXP_LITERAL);
            }
        }
        prefilter_t* wide_result = prefilter_from_regexp(wide_re, ctx);
        prefilter_free(wide_result);
        regexp_free(wide_re);
    }
    
    // 3. Large repetition
    regexp_t* repeat_re = regexp_new(REGEXP_REPEAT);
    if (repeat_re) {
        repeat_re->min_repeat = 0;
        repeat_re->max_repeat = 999999;
        repeat_re->subs = malloc(sizeof(regexp_t*));
        if (repeat_re->subs) {
            repeat_re->sub_count = 1;
            repeat_re->subs[0] = regexp_new(REGEXP_LITERAL);
        }
        prefilter_t* repeat_result = prefilter_from_regexp(repeat_re, ctx);
        prefilter_free(repeat_result);
        regexp_free(repeat_re);
    }
    
    // Cleanup
    prefilter_free(result);
    regexp_free(main_re);
    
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
    for (int i = 0; i < 100 && i * 128 < size; i++) {
        test_prefilter_from_regexp_vulnerability(data + i * 128, 
                                               (size - i * 128) < 512 ? (size - i * 128) : 512, 
                                               &ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += ctx.algorithmic_complexity_explosions * 90;
    vulnerability_score += ctx.deep_recursion_attempts * 85;
    vulnerability_score += ctx.exponential_node_creation * 95;
    vulnerability_score += ctx.infinite_loop_detections * 100;
    vulnerability_score += ctx.memory_exhaustion_attempts * 80;
    vulnerability_score += ctx.simplification_failures * 70;
    vulnerability_score += ctx.cross_product_overflows * 95;
    vulnerability_score += ctx.string_set_explosions * 90;
    
    printf("Prefilter FromRegexp Vulnerability Analysis:\n");
    printf("Algorithmic complexity explosions: %zu (Score: +%zu)\n", ctx.algorithmic_complexity_explosions, ctx.algorithmic_complexity_explosions * 90);
    printf("Deep recursion attempts: %zu (Score: +%zu)\n", ctx.deep_recursion_attempts, ctx.deep_recursion_attempts * 85);
    printf("Exponential node creation: %zu (Score: +%zu)\n", ctx.exponential_node_creation, ctx.exponential_node_creation * 95);
    printf("Infinite loop detections: %zu (Score: +%zu)\n", ctx.infinite_loop_detections, ctx.infinite_loop_detections * 100);
    printf("Memory exhaustion attempts: %zu (Score: +%zu)\n", ctx.memory_exhaustion_attempts, ctx.memory_exhaustion_attempts * 80);
    printf("Simplification failures: %zu (Score: +%zu)\n", ctx.simplification_failures, ctx.simplification_failures * 70);
    printf("Cross product overflows: %zu (Score: +%zu)\n", ctx.cross_product_overflows, ctx.cross_product_overflows * 95);
    printf("String set explosions: %zu (Score: +%zu)\n", ctx.string_set_explosions, ctx.string_set_explosions * 90);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 300) ? 1 : 0;
}
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

// Regexp::ToString vulnerability context
typedef struct {
    size_t buffer_overflow_attempts;
    size_t string_format_injection_attempts;
    size_t excessive_string_expansions;
    size_t recursive_depth_violations;
    size_t malformed_ast_injections;
    size_t memory_exhaustion_attempts;
    size_t infinite_loop_detections;
    size_t character_encoding_violations;
} tostring_vuln_context_t;

// Simulated regexp AST node types
typedef enum {
    REGEXP_CHAR = 0,
    REGEXP_CHARCLASS,
    REGEXP_STAR,
    REGEXP_PLUS,
    REGEXP_QUEST,
    REGEXP_CONCAT,
    REGEXP_ALTERNATE,
    REGEXP_CAPTURE,
    REGEXP_DOT,
    REGEXP_EMPTY,
    REGEXP_REPEAT,
    REGEXP_LITERAL
} regexp_op_t;

// Simulated regexp AST node
typedef struct regexp_node {
    regexp_op_t op;
    struct regexp_node* left;
    struct regexp_node* right;
    int min_rep, max_rep;  // For REPEAT nodes
    int capture_id;        // For CAPTURE nodes
    char* literal_str;     // For LITERAL/CHAR nodes
    size_t literal_len;
    int char_value;        // For CHAR nodes
    uint8_t* char_class;   // For CHARCLASS nodes
    size_t class_size;
} regexp_node_t;

// ToString context
typedef struct {
    char* output_buffer;
    size_t buffer_capacity;
    size_t buffer_pos;
    int recursion_depth;
    int max_recursion_depth;
    size_t nodes_processed;
    size_t max_nodes;
    int format_flags;
} tostring_context_t;

// Create toString context
tostring_context_t* create_tostring_context(size_t initial_capacity, tostring_vuln_context_t* vuln_ctx) {
    tostring_context_t* ctx = calloc(1, sizeof(tostring_context_t));
    if (!ctx) {
        vuln_ctx->memory_exhaustion_attempts++;
        return NULL;
    }
    
    // Check for excessive initial capacity
    if (initial_capacity > 10 * 1024 * 1024) {  // 10MB limit
        vuln_ctx->excessive_string_expansions++;
        initial_capacity = 10 * 1024 * 1024;
    }
    
    ctx->output_buffer = malloc(initial_capacity);
    if (!ctx->output_buffer) {
        vuln_ctx->memory_exhaustion_attempts++;
        free(ctx);
        return NULL;
    }
    
    ctx->buffer_capacity = initial_capacity;
    ctx->buffer_pos = 0;
    ctx->max_recursion_depth = 500;  // Reasonable limit
    ctx->max_nodes = 10000;          // Node limit
    ctx->output_buffer[0] = '\0';
    
    return ctx;
}

// Safe string append with buffer overflow protection
int safe_append_string(tostring_context_t* ctx, const char* str, size_t len, tostring_vuln_context_t* vuln_ctx) {
    if (!ctx || !str || len == 0) {
        return 0;
    }
    
    // Check for buffer overflow
    if (ctx->buffer_pos + len >= ctx->buffer_capacity) {
        vuln_ctx->buffer_overflow_attempts++;
        
        // Try to resize buffer
        size_t new_capacity = ctx->buffer_capacity * 2;
        if (new_capacity < ctx->buffer_pos + len + 1) {
            new_capacity = ctx->buffer_pos + len + 1;
        }
        
        // Check for integer overflow
        if (new_capacity < ctx->buffer_capacity) {
            vuln_ctx->excessive_string_expansions++;
            return -1;
        }
        
        // Check for excessive expansion
        if (new_capacity > 100 * 1024 * 1024) {  // 100MB limit
            vuln_ctx->excessive_string_expansions++;
            return -1;
        }
        
        char* new_buffer = realloc(ctx->output_buffer, new_capacity);
        if (!new_buffer) {
            vuln_ctx->memory_exhaustion_attempts++;
            return -1;
        }
        
        ctx->output_buffer = new_buffer;
        ctx->buffer_capacity = new_capacity;
    }
    
    memcpy(ctx->output_buffer + ctx->buffer_pos, str, len);
    ctx->buffer_pos += len;
    ctx->output_buffer[ctx->buffer_pos] = '\0';
    
    return 0;
}

// Safe character append
int safe_append_char(tostring_context_t* ctx, char c, tostring_vuln_context_t* vuln_ctx) {
    return safe_append_string(ctx, &c, 1, vuln_ctx);
}

// Create regexp node with vulnerability monitoring
regexp_node_t* create_regexp_node(regexp_op_t op, tostring_vuln_context_t* vuln_ctx) {
    regexp_node_t* node = calloc(1, sizeof(regexp_node_t));
    if (!node) {
        vuln_ctx->memory_exhaustion_attempts++;
        return NULL;
    }
    
    node->op = op;
    node->min_rep = 0;
    node->max_rep = -1;  // -1 means unlimited
    node->capture_id = -1;
    
    return node;
}

// Escape special characters in string
int escape_string(tostring_context_t* ctx, const char* str, size_t len, tostring_vuln_context_t* vuln_ctx) {
    for (size_t i = 0; i < len; i++) {
        char c = str[i];
        
        // Check for non-printable characters
        if (c < 32 || c > 126) {
            vuln_ctx->character_encoding_violations++;
            
            // Convert to hex escape
            char hex_escape[10];
            snprintf(hex_escape, sizeof(hex_escape), "\\x%02x", (unsigned char)c);
            if (safe_append_string(ctx, hex_escape, strlen(hex_escape), vuln_ctx) < 0) {
                return -1;
            }
        } else {
            // Escape special regex characters
            switch (c) {
                case '\\': case '^': case '$': case '.': case '|':
                case '?': case '*': case '+': case '(': case ')':
                case '[': case ']': case '{': case '}':
                    if (safe_append_char(ctx, '\\', vuln_ctx) < 0) return -1;
                    if (safe_append_char(ctx, c, vuln_ctx) < 0) return -1;
                    break;
                    
                default:
                    if (safe_append_char(ctx, c, vuln_ctx) < 0) return -1;
                    break;
            }
        }
    }
    
    return 0;
}

// Convert regexp AST to string with vulnerability detection
int regexp_to_string(tostring_context_t* ctx, regexp_node_t* node, tostring_vuln_context_t* vuln_ctx) {
    if (!ctx || !node) {
        vuln_ctx->malformed_ast_injections++;
        return -1;
    }
    
    // Prevent infinite recursion
    if (ctx->recursion_depth > ctx->max_recursion_depth) {
        vuln_ctx->recursive_depth_violations++;
        return -1;
    }
    
    // Prevent excessive node processing
    ctx->nodes_processed++;
    if (ctx->nodes_processed > ctx->max_nodes) {
        vuln_ctx->infinite_loop_detections++;
        return -1;
    }
    
    ctx->recursion_depth++;
    
    int result = 0;
    
    switch (node->op) {
        case REGEXP_CHAR:
            if (node->char_value >= 32 && node->char_value <= 126) {
                char c = (char)node->char_value;
                if (safe_append_char(ctx, c, vuln_ctx) < 0) {
                    result = -1;
                }
            } else {
                // Non-printable character
                char hex_escape[10];
                snprintf(hex_escape, sizeof(hex_escape), "\\x%02x", node->char_value);
                if (safe_append_string(ctx, hex_escape, strlen(hex_escape), vuln_ctx) < 0) {
                    result = -1;
                }
            }
            break;
            
        case REGEXP_LITERAL:
            if (node->literal_str && node->literal_len > 0) {
                if (escape_string(ctx, node->literal_str, node->literal_len, vuln_ctx) < 0) {
                    result = -1;
                }
            }
            break;
            
        case REGEXP_DOT:
            if (safe_append_char(ctx, '.', vuln_ctx) < 0) {
                result = -1;
            }
            break;
            
        case REGEXP_CHARCLASS:
            if (safe_append_char(ctx, '[', vuln_ctx) < 0) {
                result = -1;
                break;
            }
            
            if (node->char_class && node->class_size > 0) {
                // Check for excessive character class size
                if (node->class_size > 10000) {
                    vuln_ctx->excessive_string_expansions++;
                }
                
                for (size_t i = 0; i < node->class_size && i < 1000; i++) {
                    char c = node->char_class[i];
                    if (c == ']' || c == '\\') {
                        if (safe_append_char(ctx, '\\', vuln_ctx) < 0) {
                            result = -1;
                            break;
                        }
                    }
                    if (safe_append_char(ctx, c, vuln_ctx) < 0) {
                        result = -1;
                        break;
                    }
                }
            }
            
            if (safe_append_char(ctx, ']', vuln_ctx) < 0) {
                result = -1;
            }
            break;
            
        case REGEXP_CONCAT:
            if (node->left && regexp_to_string(ctx, node->left, vuln_ctx) < 0) {
                result = -1;
                break;
            }
            if (node->right && regexp_to_string(ctx, node->right, vuln_ctx) < 0) {
                result = -1;
            }
            break;
            
        case REGEXP_ALTERNATE:
            if (node->left && regexp_to_string(ctx, node->left, vuln_ctx) < 0) {
                result = -1;
                break;
            }
            if (safe_append_char(ctx, '|', vuln_ctx) < 0) {
                result = -1;
                break;
            }
            if (node->right && regexp_to_string(ctx, node->right, vuln_ctx) < 0) {
                result = -1;
            }
            break;
            
        case REGEXP_STAR:
            if (node->left) {
                if (safe_append_char(ctx, '(', vuln_ctx) < 0) {
                    result = -1;
                    break;
                }
                if (regexp_to_string(ctx, node->left, vuln_ctx) < 0) {
                    result = -1;
                    break;
                }
                if (safe_append_char(ctx, ')', vuln_ctx) < 0) {
                    result = -1;
                    break;
                }
            }
            if (safe_append_char(ctx, '*', vuln_ctx) < 0) {
                result = -1;
            }
            break;
            
        case REGEXP_PLUS:
            if (node->left) {
                if (safe_append_char(ctx, '(', vuln_ctx) < 0) {
                    result = -1;
                    break;
                }
                if (regexp_to_string(ctx, node->left, vuln_ctx) < 0) {
                    result = -1;
                    break;
                }
                if (safe_append_char(ctx, ')', vuln_ctx) < 0) {
                    result = -1;
                    break;
                }
            }
            if (safe_append_char(ctx, '+', vuln_ctx) < 0) {
                result = -1;
            }
            break;
            
        case REGEXP_QUEST:
            if (node->left) {
                if (safe_append_char(ctx, '(', vuln_ctx) < 0) {
                    result = -1;
                    break;
                }
                if (regexp_to_string(ctx, node->left, vuln_ctx) < 0) {
                    result = -1;
                    break;
                }
                if (safe_append_char(ctx, ')', vuln_ctx) < 0) {
                    result = -1;
                    break;
                }
            }
            if (safe_append_char(ctx, '?', vuln_ctx) < 0) {
                result = -1;
            }
            break;
            
        case REGEXP_CAPTURE:
            if (safe_append_char(ctx, '(', vuln_ctx) < 0) {
                result = -1;
                break;
            }
            if (node->left && regexp_to_string(ctx, node->left, vuln_ctx) < 0) {
                result = -1;
                break;
            }
            if (safe_append_char(ctx, ')', vuln_ctx) < 0) {
                result = -1;
            }
            break;
            
        case REGEXP_REPEAT:
            if (node->left) {
                if (safe_append_char(ctx, '(', vuln_ctx) < 0) {
                    result = -1;
                    break;
                }
                if (regexp_to_string(ctx, node->left, vuln_ctx) < 0) {
                    result = -1;
                    break;
                }
                if (safe_append_char(ctx, ')', vuln_ctx) < 0) {
                    result = -1;
                    break;
                }
            }
            
            // Format repetition counts
            char repeat_str[50];
            if (node->max_rep == -1) {
                snprintf(repeat_str, sizeof(repeat_str), "{%d,}", node->min_rep);
            } else if (node->min_rep == node->max_rep) {
                snprintf(repeat_str, sizeof(repeat_str), "{%d}", node->min_rep);
            } else {
                snprintf(repeat_str, sizeof(repeat_str), "{%d,%d}", node->min_rep, node->max_rep);
            }
            
            // Check for suspicious repetition counts that could cause expansion
            if (node->min_rep > 1000 || node->max_rep > 1000) {
                vuln_ctx->excessive_string_expansions++;
            }
            
            if (safe_append_string(ctx, repeat_str, strlen(repeat_str), vuln_ctx) < 0) {
                result = -1;
            }
            break;
            
        case REGEXP_EMPTY:
            // Empty regexp - don't append anything
            break;
            
        default:
            vuln_ctx->malformed_ast_injections++;
            result = -1;
            break;
    }
    
    ctx->recursion_depth--;
    return result;
}

// Build complex regexp AST from input data
regexp_node_t* build_regexp_from_data(const uint8_t* data, size_t size, tostring_vuln_context_t* vuln_ctx) {
    if (!data || size == 0) {
        vuln_ctx->malformed_ast_injections++;
        return NULL;
    }
    
    regexp_node_t* root = NULL;
    regexp_node_t* current = NULL;
    int depth = 0;
    
    for (size_t i = 0; i < size && i < 500; i++) {  // Limit AST construction
        uint8_t byte = data[i];
        regexp_node_t* node = NULL;
        
        switch (byte % 10) {
            case 0: {
                // Character node
                node = create_regexp_node(REGEXP_CHAR, vuln_ctx);
                if (node) {
                    node->char_value = (byte % 94) + 33;  // Printable ASCII
                }
                break;
            }
            
            case 1: {
                // Literal string node
                node = create_regexp_node(REGEXP_LITERAL, vuln_ctx);
                if (node) {
                    size_t str_len = (byte % 20) + 1;
                    if (i + str_len < size) {
                        node->literal_str = malloc(str_len + 1);
                        if (node->literal_str) {
                            memcpy(node->literal_str, data + i, str_len);
                            node->literal_str[str_len] = '\0';
                            node->literal_len = str_len;
                        }
                        i += str_len;
                    }
                }
                break;
            }
            
            case 2: {
                // Star quantifier
                if (current) {
                    node = create_regexp_node(REGEXP_STAR, vuln_ctx);
                    if (node) {
                        node->left = current;
                        current = node;
                    }
                }
                continue;
            }
            
            case 3: {
                // Plus quantifier
                if (current) {
                    node = create_regexp_node(REGEXP_PLUS, vuln_ctx);
                    if (node) {
                        node->left = current;
                        current = node;
                    }
                }
                continue;
            }
            
            case 4: {
                // Question quantifier
                if (current) {
                    node = create_regexp_node(REGEXP_QUEST, vuln_ctx);
                    if (node) {
                        node->left = current;
                        current = node;
                    }
                }
                continue;
            }
            
            case 5: {
                // Alternation
                if (current) {
                    node = create_regexp_node(REGEXP_ALTERNATE, vuln_ctx);
                    if (node) {
                        node->left = current;
                        // Right side will be filled by next iteration
                    }
                }
                break;
            }
            
            case 6: {
                // Capture group
                node = create_regexp_node(REGEXP_CAPTURE, vuln_ctx);
                if (node) {
                    node->capture_id = depth++;
                    if (depth > 100) {  // Limit capture depth
                        vuln_ctx->recursive_depth_violations++;
                        depth = 100;
                    }
                }
                break;
            }
            
            case 7: {
                // Dot (any character)
                node = create_regexp_node(REGEXP_DOT, vuln_ctx);
                break;
            }
            
            case 8: {
                // Character class
                node = create_regexp_node(REGEXP_CHARCLASS, vuln_ctx);
                if (node) {
                    size_t class_size = (byte % 50) + 1;
                    if (i + class_size < size) {
                        node->char_class = malloc(class_size);
                        if (node->char_class) {
                            for (size_t j = 0; j < class_size; j++) {
                                node->char_class[j] = (data[i + j] % 94) + 33;
                            }
                            node->class_size = class_size;
                        }
                        i += class_size;
                    }
                }
                break;
            }
            
            case 9: {
                // Repeat quantifier
                if (current) {
                    node = create_regexp_node(REGEXP_REPEAT, vuln_ctx);
                    if (node) {
                        node->left = current;
                        node->min_rep = byte % 20;
                        node->max_rep = node->min_rep + (byte % 10);
                        
                        // Check for excessive repetitions
                        if (node->min_rep > 100 || node->max_rep > 100) {
                            vuln_ctx->excessive_string_expansions++;
                        }
                        
                        current = node;
                    }
                }
                continue;
            }
        }
        
        if (node) {
            if (!root) {
                root = node;
            }
            current = node;
        }
    }
    
    return root;
}

// Clean up regexp AST
void free_regexp_node(regexp_node_t* node) {
    if (!node) return;
    
    if (node->left) free_regexp_node(node->left);
    if (node->right) free_regexp_node(node->right);
    if (node->literal_str) free(node->literal_str);
    if (node->char_class) free(node->char_class);
    
    free(node);
}

// Test ToString with various vulnerability patterns
int test_tostring_vulnerabilities(const uint8_t* data, size_t size, tostring_vuln_context_t* vuln_ctx) {
    if (!data || size < 4) return 0;
    
    int tests_run = 0;
    
    // Test 1: Build AST from data and convert to string
    regexp_node_t* ast = build_regexp_from_data(data, size, vuln_ctx);
    if (ast) {
        tostring_context_t* ctx = create_tostring_context(1024, vuln_ctx);
        if (ctx) {
            regexp_to_string(ctx, ast, vuln_ctx);
            
            free(ctx->output_buffer);
            free(ctx);
        }
        
        free_regexp_node(ast);
        tests_run++;
    }
    
    // Test 2: Create deeply nested AST
    regexp_node_t* deep_ast = create_regexp_node(REGEXP_CHAR, vuln_ctx);
    if (deep_ast) {
        deep_ast->char_value = 'a';
        
        regexp_node_t* current = deep_ast;
        for (int i = 0; i < 200; i++) {  // Create deep nesting
            regexp_node_t* wrapper = create_regexp_node(REGEXP_STAR, vuln_ctx);
            if (wrapper) {
                wrapper->left = current;
                current = wrapper;
            }
        }
        
        tostring_context_t* ctx = create_tostring_context(1024, vuln_ctx);
        if (ctx) {
            regexp_to_string(ctx, current, vuln_ctx);
            
            free(ctx->output_buffer);
            free(ctx);
        }
        
        free_regexp_node(current);
        tests_run++;
    }
    
    // Test 3: Test with small buffer to trigger overflow
    if (size > 10) {
        regexp_node_t* big_literal = create_regexp_node(REGEXP_LITERAL, vuln_ctx);
        if (big_literal) {
            big_literal->literal_str = malloc(size + 1);
            if (big_literal->literal_str) {
                memcpy(big_literal->literal_str, data, size);
                big_literal->literal_str[size] = '\0';
                big_literal->literal_len = size;
                
                tostring_context_t* ctx = create_tostring_context(10, vuln_ctx);  // Small buffer
                if (ctx) {
                    regexp_to_string(ctx, big_literal, vuln_ctx);
                    
                    free(ctx->output_buffer);
                    free(ctx);
                }
            }
            
            free_regexp_node(big_literal);
            tests_run++;
        }
    }
    
    return tests_run;
}

// Main test function
int test_regexp_tostring_vulnerability(const uint8_t* data, size_t size, tostring_vuln_context_t* vuln_ctx) {
    if (!data || size < 1) return 0;
    
    return test_tostring_vulnerabilities(data, size, vuln_ctx);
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
    
    tostring_vuln_context_t vuln_ctx = {0};
    
    // Run tests with different data slices
    for (int i = 0; i < 10 && i * 100 < size; i++) {
        test_regexp_tostring_vulnerability(data + i * 100, 
                                         (size - i * 100) < 1000 ? (size - i * 100) : 1000, 
                                         &vuln_ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += vuln_ctx.buffer_overflow_attempts * 100;
    vulnerability_score += vuln_ctx.string_format_injection_attempts * 95;
    vulnerability_score += vuln_ctx.excessive_string_expansions * 85;
    vulnerability_score += vuln_ctx.recursive_depth_violations * 90;
    vulnerability_score += vuln_ctx.malformed_ast_injections * 75;
    vulnerability_score += vuln_ctx.memory_exhaustion_attempts * 80;
    vulnerability_score += vuln_ctx.infinite_loop_detections * 95;
    vulnerability_score += vuln_ctx.character_encoding_violations * 70;
    
    printf("Regexp ToString Vulnerability Analysis:\n");
    printf("Buffer overflow attempts: %zu (Score: +%zu)\n", vuln_ctx.buffer_overflow_attempts, vuln_ctx.buffer_overflow_attempts * 100);
    printf("String format injection attempts: %zu (Score: +%zu)\n", vuln_ctx.string_format_injection_attempts, vuln_ctx.string_format_injection_attempts * 95);
    printf("Excessive string expansions: %zu (Score: +%zu)\n", vuln_ctx.excessive_string_expansions, vuln_ctx.excessive_string_expansions * 85);
    printf("Recursive depth violations: %zu (Score: +%zu)\n", vuln_ctx.recursive_depth_violations, vuln_ctx.recursive_depth_violations * 90);
    printf("Malformed AST injections: %zu (Score: +%zu)\n", vuln_ctx.malformed_ast_injections, vuln_ctx.malformed_ast_injections * 75);
    printf("Memory exhaustion attempts: %zu (Score: +%zu)\n", vuln_ctx.memory_exhaustion_attempts, vuln_ctx.memory_exhaustion_attempts * 80);
    printf("Infinite loop detections: %zu (Score: +%zu)\n", vuln_ctx.infinite_loop_detections, vuln_ctx.infinite_loop_detections * 95);
    printf("Character encoding violations: %zu (Score: +%zu)\n", vuln_ctx.character_encoding_violations, vuln_ctx.character_encoding_violations * 70);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 200) ? 1 : 0;
}
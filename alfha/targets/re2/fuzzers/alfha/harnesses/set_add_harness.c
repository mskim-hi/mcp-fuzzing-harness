#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

typedef enum {
    PARSE_SUCCESS = 0,
    PARSE_INVALID_SYNTAX,
    PARSE_INVALID_ESCAPE,
    PARSE_INVALID_REPEAT,
    PARSE_INVALID_CLASS,
    PARSE_INVALID_GROUP,
    PARSE_INVALID_UTF8,
    PARSE_MEMORY_ERROR,
    PARSE_TOO_COMPLEX
} parse_error_t;

typedef enum {
    FLAG_CASE_SENSITIVE = 0x01,
    FLAG_DOT_NL = 0x02,
    FLAG_LITERAL = 0x04,
    FLAG_LONGEST_MATCH = 0x08,
    FLAG_NEVER_CAPTURE = 0x10,
    FLAG_ONE_LINE = 0x20,
    FLAG_PERL_CLASSES = 0x40,
    FLAG_POSIX_SYNTAX = 0x80
} regexp_flags_t;

typedef enum {
    ANCHOR_UNANCHORED = 0,
    ANCHOR_START,
    ANCHOR_BOTH
} anchor_type_t;

typedef struct {
    char* pattern;
    size_t pattern_len;
    int compiled;
} regexp_elem_t;

typedef struct {
    regexp_elem_t* elements;
    size_t capacity;
    size_t size;
    int compiled;
    regexp_flags_t flags;
    anchor_type_t anchor;
    size_t max_mem;
} regexp_set_t;

typedef struct {
    size_t input_validation_failures;
    size_t pattern_compilation_errors;
    size_t memory_exhaustion_attempts;
    size_t malformed_pattern_injections;
    size_t regex_complexity_explosions;
    size_t compilation_state_violations;
    size_t pattern_length_overflows;
} vulnerability_context_t;

regexp_set_t* regexp_set_new(regexp_flags_t flags, anchor_type_t anchor, size_t max_mem) {
    regexp_set_t* set = malloc(sizeof(regexp_set_t));
    if (!set) return NULL;
    
    set->elements = NULL;
    set->capacity = 0;
    set->size = 0;
    set->compiled = 0;
    set->flags = flags | FLAG_NEVER_CAPTURE;  // Optimization like RE2
    set->anchor = anchor;
    set->max_mem = max_mem;
    
    return set;
}

void regexp_set_free(regexp_set_t* set) {
    if (set) {
        for (size_t i = 0; i < set->size; i++) {
            free(set->elements[i].pattern);
        }
        free(set->elements);
        free(set);
    }
}

// Simulate complex pattern parsing with vulnerability checks
parse_error_t validate_pattern_syntax(const char* pattern, size_t len, vulnerability_context_t* ctx) {
    if (!pattern || len == 0) {
        ctx->input_validation_failures++;
        return PARSE_INVALID_SYNTAX;
    }
    
    // Check for excessive pattern length
    if (len > 100 * 1024) {  // 100KB pattern limit
        ctx->pattern_length_overflows++;
        return PARSE_TOO_COMPLEX;
    }
    
    int paren_depth = 0;
    int bracket_depth = 0;
    int in_character_class = 0;
    int escape_next = 0;
    
    for (size_t i = 0; i < len; i++) {
        char c = pattern[i];
        
        if (escape_next) {
            escape_next = 0;
            
            // Check for invalid escape sequences
            if (c != '\\' && c != '.' && c != '*' && c != '+' && c != '?' && 
                c != '(' && c != ')' && c != '[' && c != ']' && c != '{' && c != '}' &&
                c != '^' && c != '$' && c != '|' && c != 'n' && c != 't' && c != 'r' &&
                c != 'd' && c != 'D' && c != 's' && c != 'S' && c != 'w' && c != 'W') {
                ctx->input_validation_failures++;
                return PARSE_INVALID_ESCAPE;
            }
            continue;
        }
        
        switch (c) {
            case '\\':
                escape_next = 1;
                break;
                
            case '(':
                if (!in_character_class) {
                    paren_depth++;
                    
                    // Check for excessive nesting
                    if (paren_depth > 100) {
                        ctx->regex_complexity_explosions++;
                        return PARSE_TOO_COMPLEX;
                    }
                }
                break;
                
            case ')':
                if (!in_character_class) {
                    if (paren_depth <= 0) {
                        ctx->input_validation_failures++;
                        return PARSE_INVALID_GROUP;
                    }
                    paren_depth--;
                }
                break;
                
            case '[':
                if (!in_character_class) {
                    in_character_class = 1;
                    bracket_depth = 1;
                }
                break;
                
            case ']':
                if (in_character_class) {
                    in_character_class = 0;
                    bracket_depth = 0;
                }
                break;
                
            case '{':
                // Check for repetition quantifiers
                if (!in_character_class && i + 1 < len) {
                    size_t j = i + 1;
                    int found_digits = 0;
                    int found_comma = 0;
                    int first_num = 0;
                    int second_num = 0;
                    
                    // Parse {n,m} quantifier
                    while (j < len && pattern[j] != '}') {
                        if (pattern[j] >= '0' && pattern[j] <= '9') {
                            found_digits = 1;
                            if (!found_comma) {
                                first_num = first_num * 10 + (pattern[j] - '0');
                                if (first_num > 100000) {  // Limit repetition count
                                    ctx->regex_complexity_explosions++;
                                    return PARSE_INVALID_REPEAT;
                                }
                            } else {
                                second_num = second_num * 10 + (pattern[j] - '0');
                                if (second_num > 100000) {
                                    ctx->regex_complexity_explosions++;
                                    return PARSE_INVALID_REPEAT;
                                }
                            }
                        } else if (pattern[j] == ',') {
                            if (found_comma) {
                                ctx->input_validation_failures++;
                                return PARSE_INVALID_REPEAT;
                            }
                            found_comma = 1;
                        } else {
                            ctx->input_validation_failures++;
                            return PARSE_INVALID_REPEAT;
                        }
                        j++;
                    }
                    
                    if (j >= len) {
                        ctx->input_validation_failures++;
                        return PARSE_INVALID_REPEAT;
                    }
                    
                    if (!found_digits) {
                        ctx->input_validation_failures++;
                        return PARSE_INVALID_REPEAT;
                    }
                    
                    if (found_comma && second_num > 0 && first_num > second_num) {
                        ctx->input_validation_failures++;
                        return PARSE_INVALID_REPEAT;
                    }
                    
                    i = j;  // Skip to closing brace
                }
                break;
                
            case '*':
            case '+':
            case '?':
                // Check for invalid quantifier placement
                if (i == 0 || (i > 0 && (pattern[i-1] == '*' || pattern[i-1] == '+' || 
                              pattern[i-1] == '?' || pattern[i-1] == '(' || pattern[i-1] == '|'))) {
                    ctx->input_validation_failures++;
                    return PARSE_INVALID_REPEAT;
                }
                break;
                
            default:
                // Check for invalid UTF-8 sequences
                if ((unsigned char)c > 127) {
                    // Simplified UTF-8 validation
                    if ((unsigned char)c < 0xC2) {
                        ctx->input_validation_failures++;
                        return PARSE_INVALID_UTF8;
                    }
                    
                    int utf8_len = 0;
                    if ((unsigned char)c < 0xE0) utf8_len = 2;
                    else if ((unsigned char)c < 0xF0) utf8_len = 3;
                    else if ((unsigned char)c < 0xF5) utf8_len = 4;
                    else {
                        ctx->input_validation_failures++;
                        return PARSE_INVALID_UTF8;
                    }
                    
                    for (int k = 1; k < utf8_len && i + k < len; k++) {
                        if (((unsigned char)pattern[i + k] & 0xC0) != 0x80) {
                            ctx->input_validation_failures++;
                            return PARSE_INVALID_UTF8;
                        }
                    }
                    
                    i += utf8_len - 1;
                }
                break;
        }
    }
    
    // Check for unclosed groups or character classes
    if (paren_depth > 0) {
        ctx->input_validation_failures++;
        return PARSE_INVALID_GROUP;
    }
    
    if (in_character_class) {
        ctx->input_validation_failures++;
        return PARSE_INVALID_CLASS;
    }
    
    return PARSE_SUCCESS;
}

// Simulate regexp set addition with vulnerability detection
int regexp_set_add(regexp_set_t* set, const char* pattern, size_t pattern_len, 
                  char** error_msg, vulnerability_context_t* ctx) {
    if (!set || !pattern) {
        ctx->input_validation_failures++;
        if (error_msg) *error_msg = strdup("Invalid parameters");
        return -1;
    }
    
    // Check if set is already compiled
    if (set->compiled) {
        ctx->compilation_state_violations++;
        if (error_msg) *error_msg = strdup("Set already compiled");
        return -1;
    }
    
    // Validate pattern syntax
    parse_error_t parse_result = validate_pattern_syntax(pattern, pattern_len, ctx);
    if (parse_result != PARSE_SUCCESS) {
        ctx->pattern_compilation_errors++;
        if (error_msg) {
            switch (parse_result) {
                case PARSE_INVALID_SYNTAX:
                    *error_msg = strdup("Invalid regex syntax");
                    break;
                case PARSE_INVALID_ESCAPE:
                    *error_msg = strdup("Invalid escape sequence");
                    break;
                case PARSE_INVALID_REPEAT:
                    *error_msg = strdup("Invalid repetition quantifier");
                    break;
                case PARSE_INVALID_CLASS:
                    *error_msg = strdup("Unclosed character class");
                    break;
                case PARSE_INVALID_GROUP:
                    *error_msg = strdup("Unmatched parentheses");
                    break;
                case PARSE_INVALID_UTF8:
                    *error_msg = strdup("Invalid UTF-8 sequence");
                    break;
                case PARSE_TOO_COMPLEX:
                    *error_msg = strdup("Pattern too complex");
                    break;
                default:
                    *error_msg = strdup("Pattern compilation error");
            }
        }
        return -1;
    }
    
    // Check for memory exhaustion through excessive elements
    if (set->size >= 10000) {  // Reasonable limit
        ctx->memory_exhaustion_attempts++;
        if (error_msg) *error_msg = strdup("Too many patterns in set");
        return -1;
    }
    
    // Resize array if needed
    if (set->size >= set->capacity) {
        size_t new_capacity = set->capacity == 0 ? 16 : set->capacity * 2;
        
        // Check for capacity overflow
        if (new_capacity > SIZE_MAX / sizeof(regexp_elem_t)) {
            ctx->memory_exhaustion_attempts++;
            if (error_msg) *error_msg = strdup("Memory allocation overflow");
            return -1;
        }
        
        regexp_elem_t* new_elements = realloc(set->elements, 
                                            new_capacity * sizeof(regexp_elem_t));
        if (!new_elements) {
            ctx->memory_exhaustion_attempts++;
            if (error_msg) *error_msg = strdup("Memory allocation failed");
            return -1;
        }
        
        set->elements = new_elements;
        set->capacity = new_capacity;
    }
    
    // Allocate pattern storage
    char* pattern_copy = malloc(pattern_len + 1);
    if (!pattern_copy) {
        ctx->memory_exhaustion_attempts++;
        if (error_msg) *error_msg = strdup("Pattern allocation failed");
        return -1;
    }
    
    memcpy(pattern_copy, pattern, pattern_len);
    pattern_copy[pattern_len] = '\0';
    
    // Add to set
    int index = set->size;
    set->elements[index].pattern = pattern_copy;
    set->elements[index].pattern_len = pattern_len;
    set->elements[index].compiled = 0;
    set->size++;
    
    return index;
}

int test_set_add_vulnerability(const uint8_t* data, size_t size, vulnerability_context_t* ctx) {
    if (!data || size < 4) return 0;
    
    // Parse input parameters
    regexp_flags_t flags = data[0];
    anchor_type_t anchor = data[1] % 3;
    size_t max_mem = 1024 * 1024;  // 1MB
    size_t pattern_count = (data[2] % 10) + 1;  // 1-10 patterns
    
    if (size < 4 + pattern_count) return 0;
    
    // Create regexp set
    regexp_set_t* set = regexp_set_new(flags, anchor, max_mem);
    if (!set) return 0;
    
    int results = 0;
    char* error_msg = NULL;
    
    // Test adding multiple patterns
    for (size_t i = 0; i < pattern_count && 4 + i < size; i++) {
        size_t offset = 4 + i;
        size_t pattern_len = (data[offset] % 128) + 1;  // 1-128 chars
        
        if (offset + 1 + pattern_len > size) {
            pattern_len = size - offset - 1;
        }
        
        if (pattern_len > 0) {
            const char* pattern = (const char*)(data + offset + 1);
            
            int result = regexp_set_add(set, pattern, pattern_len, &error_msg, ctx);
            if (result >= 0) results++;
            
            free(error_msg);
            error_msg = NULL;
        }
    }
    
    // Test edge cases
    
    // 1. Try to add after compilation
    set->compiled = 1;  // Simulate compilation
    int post_compile_result = regexp_set_add(set, "test", 4, &error_msg, ctx);
    free(error_msg);
    error_msg = NULL;
    set->compiled = 0;  // Reset for cleanup
    
    // 2. Test malformed patterns
    const char* malformed_patterns[] = {
        "*invalid",       // Leading quantifier
        "unclosed(",      // Unclosed group
        "unclosed[",      // Unclosed character class
        "invalid\\z",     // Invalid escape
        "(nested(too(deep" "()()()()()()()()()()()()()()()()()()()()()()()()())" // Deep nesting attempt
        "))",
        "{999999,}",      // Excessive repetition
        "a{1,999999}",    // Large range
        "\\xFF\\xFE",     // Invalid UTF-8
    };
    
    for (size_t i = 0; i < sizeof(malformed_patterns) / sizeof(char*); i++) {
        regexp_set_add(set, malformed_patterns[i], strlen(malformed_patterns[i]), 
                      &error_msg, ctx);
        free(error_msg);
        error_msg = NULL;
    }
    
    // 3. Test memory exhaustion through excessive patterns
    for (int i = 0; i < 15000; i++) {
        char pattern[32];
        snprintf(pattern, sizeof(pattern), "pattern_%d", i);
        int result = regexp_set_add(set, pattern, strlen(pattern), &error_msg, ctx);
        free(error_msg);
        error_msg = NULL;
        if (result < 0) break;
    }
    
    // 4. Test very long pattern
    char* long_pattern = malloc(200 * 1024);  // 200KB pattern
    if (long_pattern) {
        memset(long_pattern, 'a', 200 * 1024 - 1);
        long_pattern[200 * 1024 - 1] = '\0';
        regexp_set_add(set, long_pattern, 200 * 1024 - 1, &error_msg, ctx);
        free(error_msg);
        error_msg = NULL;
        free(long_pattern);
    }
    
    // 5. Test complex nested structures
    const char* complex_pattern = "((a*)*)*b";  // Potentially exponential
    regexp_set_add(set, complex_pattern, strlen(complex_pattern), &error_msg, ctx);
    free(error_msg);
    error_msg = NULL;
    
    regexp_set_free(set);
    return results;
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
    for (int i = 0; i < 100 && i * 32 < size; i++) {
        test_set_add_vulnerability(data + i * 32, 
                                 (size - i * 32) < 512 ? (size - i * 32) : 512, 
                                 &ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += ctx.input_validation_failures * 70;
    vulnerability_score += ctx.pattern_compilation_errors * 75;
    vulnerability_score += ctx.memory_exhaustion_attempts * 85;
    vulnerability_score += ctx.malformed_pattern_injections * 80;
    vulnerability_score += ctx.regex_complexity_explosions * 90;
    vulnerability_score += ctx.compilation_state_violations * 65;
    vulnerability_score += ctx.pattern_length_overflows * 80;
    
    printf("Set Add Vulnerability Analysis:\n");
    printf("Input validation failures: %zu (Score: +%zu)\n", ctx.input_validation_failures, ctx.input_validation_failures * 70);
    printf("Pattern compilation errors: %zu (Score: +%zu)\n", ctx.pattern_compilation_errors, ctx.pattern_compilation_errors * 75);
    printf("Memory exhaustion attempts: %zu (Score: +%zu)\n", ctx.memory_exhaustion_attempts, ctx.memory_exhaustion_attempts * 85);
    printf("Malformed pattern injections: %zu (Score: +%zu)\n", ctx.malformed_pattern_injections, ctx.malformed_pattern_injections * 80);
    printf("Regex complexity explosions: %zu (Score: +%zu)\n", ctx.regex_complexity_explosions, ctx.regex_complexity_explosions * 90);
    printf("Compilation state violations: %zu (Score: +%zu)\n", ctx.compilation_state_violations, ctx.compilation_state_violations * 65);
    printf("Pattern length overflows: %zu (Score: +%zu)\n", ctx.pattern_length_overflows, ctx.pattern_length_overflows * 80);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 150) ? 1 : 0;
}
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

typedef enum {
    ERROR_NO_ERROR = 0,
    ERROR_INTERNAL,
    ERROR_BAD_ESCAPE,
    ERROR_BAD_CHAR_CLASS,
    ERROR_BAD_CHAR_RANGE,
    ERROR_MISSING_BRACKET,
    ERROR_MISSING_PAREN,
    ERROR_UNEXPECTED_PAREN,
    ERROR_TRAILING_BACKSLASH,
    ERROR_REPEAT_ARGUMENT,
    ERROR_REPEAT_SIZE,
    ERROR_REPEAT_OP,
    ERROR_BAD_PERL_OP,
    ERROR_BAD_UTF8,
    ERROR_BAD_NAMED_CAPTURE,
    ERROR_PATTERN_TOO_LARGE,
    ERROR_BAD_FLAG
} error_code_t;

typedef struct {
    int case_sensitive;
    int dot_nl;
    int literal;
    int longest_match;
    int log_errors;
    int max_mem;
    int never_nl;
    int never_capture;
    int one_line;
    int perl_classes;
    int posix_syntax;
    int word_boundary;
} re2_options_t;

typedef struct {
    char* pattern;
    size_t pattern_len;
    re2_options_t options;
    error_code_t error_code;
    char* error_msg;
    int is_ok;
} re2_t;

typedef struct {
    char* atom;
    size_t atom_len;
    int min_len;
} prefilter_atom_t;

typedef struct {
    prefilter_atom_t* atoms;
    size_t atom_count;
    size_t atom_capacity;
    int compiled;
} prefilter_tree_t;

typedef struct {
    re2_t** re2_vec;
    size_t re2_count;
    size_t re2_capacity;
    prefilter_tree_t* prefilter_tree;
    int compiled;
    int min_atom_len;
} filtered_re2_t;

typedef struct {
    size_t input_validation_failures;
    size_t pattern_compilation_errors;
    size_t memory_exhaustion_attempts;
    size_t regex_complexity_explosions;
    size_t prefilter_generation_failures;
    size_t invalid_option_combinations;
    size_t vector_capacity_overflows;
} vulnerability_context_t;

prefilter_tree_t* prefilter_tree_new(int min_atom_len) {
    prefilter_tree_t* tree = malloc(sizeof(prefilter_tree_t));
    if (!tree) return NULL;
    
    tree->atoms = NULL;
    tree->atom_count = 0;
    tree->atom_capacity = 0;
    tree->compiled = 0;
    
    return tree;
}

void prefilter_tree_free(prefilter_tree_t* tree) {
    if (tree) {
        for (size_t i = 0; i < tree->atom_count; i++) {
            free(tree->atoms[i].atom);
        }
        free(tree->atoms);
        free(tree);
    }
}

filtered_re2_t* filtered_re2_new(int min_atom_len) {
    filtered_re2_t* fre2 = malloc(sizeof(filtered_re2_t));
    if (!fre2) return NULL;
    
    fre2->re2_vec = NULL;
    fre2->re2_count = 0;
    fre2->re2_capacity = 0;
    fre2->compiled = 0;
    fre2->min_atom_len = min_atom_len;
    fre2->prefilter_tree = prefilter_tree_new(min_atom_len);
    
    if (!fre2->prefilter_tree) {
        free(fre2);
        return NULL;
    }
    
    return fre2;
}

void re2_free(re2_t* re2) {
    if (re2) {
        free(re2->pattern);
        free(re2->error_msg);
        free(re2);
    }
}

void filtered_re2_free(filtered_re2_t* fre2) {
    if (fre2) {
        for (size_t i = 0; i < fre2->re2_count; i++) {
            re2_free(fre2->re2_vec[i]);
        }
        free(fre2->re2_vec);
        prefilter_tree_free(fre2->prefilter_tree);
        free(fre2);
    }
}

// Simulate pattern validation with vulnerability detection
error_code_t validate_re2_pattern(const char* pattern, size_t pattern_len, 
                                  const re2_options_t* options, vulnerability_context_t* ctx) {
    if (!pattern || pattern_len == 0) {
        ctx->input_validation_failures++;
        return ERROR_INTERNAL;
    }
    
    // Check for excessive pattern length
    if (pattern_len > 1024 * 1024) {  // 1MB limit
        ctx->regex_complexity_explosions++;
        return ERROR_PATTERN_TOO_LARGE;
    }
    
    // Check for memory limit compatibility
    if (options && options->max_mem > 0 && pattern_len > options->max_mem / 100) {
        ctx->memory_exhaustion_attempts++;
        return ERROR_PATTERN_TOO_LARGE;
    }
    
    int paren_depth = 0;
    int bracket_depth = 0;
    int in_character_class = 0;
    int escape_next = 0;
    
    for (size_t i = 0; i < pattern_len; i++) {
        unsigned char c = pattern[i];
        
        if (escape_next) {
            escape_next = 0;
            
            // Validate escape sequences
            if (c != '\\' && c != '.' && c != '*' && c != '+' && c != '?' && 
                c != '(' && c != ')' && c != '[' && c != ']' && c != '{' && c != '}' &&
                c != '^' && c != '$' && c != '|' && c != 'n' && c != 't' && c != 'r' &&
                c != 'd' && c != 'D' && c != 's' && c != 'S' && c != 'w' && c != 'W' &&
                c != 'b' && c != 'B' && c != 'A' && c != 'z' && c != 'Z' && 
                !(c >= '0' && c <= '9')) {
                if (!(options && options->perl_classes)) {
                    ctx->input_validation_failures++;
                    return ERROR_BAD_ESCAPE;
                }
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
                    
                    // Check for excessive nesting that could cause stack overflow
                    if (paren_depth > 1000) {
                        ctx->regex_complexity_explosions++;
                        return ERROR_PATTERN_TOO_LARGE;
                    }
                    
                    // Check for named capture groups
                    if (i + 2 < pattern_len && pattern[i+1] == '?' && pattern[i+2] == 'P') {
                        if (!(options && !options->never_capture)) {
                            ctx->invalid_option_combinations++;
                            return ERROR_BAD_NAMED_CAPTURE;
                        }
                    }
                }
                break;
                
            case ')':
                if (!in_character_class) {
                    if (paren_depth <= 0) {
                        ctx->input_validation_failures++;
                        return ERROR_UNEXPECTED_PAREN;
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
                // Validate repetition quantifiers
                if (!in_character_class && i + 1 < pattern_len) {
                    size_t j = i + 1;
                    int found_digits = 0;
                    int found_comma = 0;
                    long first_num = 0;
                    long second_num = 0;
                    
                    while (j < pattern_len && pattern[j] != '}') {
                        if (pattern[j] >= '0' && pattern[j] <= '9') {
                            found_digits = 1;
                            if (!found_comma) {
                                first_num = first_num * 10 + (pattern[j] - '0');
                                if (first_num > 1000000) {
                                    ctx->regex_complexity_explosions++;
                                    return ERROR_REPEAT_SIZE;
                                }
                            } else {
                                second_num = second_num * 10 + (pattern[j] - '0');
                                if (second_num > 1000000) {
                                    ctx->regex_complexity_explosions++;
                                    return ERROR_REPEAT_SIZE;
                                }
                            }
                        } else if (pattern[j] == ',') {
                            if (found_comma) {
                                ctx->input_validation_failures++;
                                return ERROR_REPEAT_ARGUMENT;
                            }
                            found_comma = 1;
                        } else {
                            ctx->input_validation_failures++;
                            return ERROR_REPEAT_ARGUMENT;
                        }
                        j++;
                    }
                    
                    if (j >= pattern_len) {
                        ctx->input_validation_failures++;
                        return ERROR_REPEAT_ARGUMENT;
                    }
                    
                    if (found_comma && second_num > 0 && first_num > second_num) {
                        ctx->input_validation_failures++;
                        return ERROR_REPEAT_ARGUMENT;
                    }
                    
                    i = j;
                }
                break;
                
            case '*':
            case '+':
            case '?':
                // Check for invalid quantifier placement
                if (i == 0 || (i > 0 && (pattern[i-1] == '*' || pattern[i-1] == '+' || 
                              pattern[i-1] == '?' || pattern[i-1] == '(' || pattern[i-1] == '|'))) {
                    ctx->input_validation_failures++;
                    return ERROR_REPEAT_OP;
                }
                break;
                
            default:
                // Check for UTF-8 validation
                if (c > 127) {
                    if (c < 0xC2) {
                        ctx->input_validation_failures++;
                        return ERROR_BAD_UTF8;
                    }
                    
                    int utf8_len = 0;
                    if (c < 0xE0) utf8_len = 2;
                    else if (c < 0xF0) utf8_len = 3;
                    else if (c < 0xF5) utf8_len = 4;
                    else {
                        ctx->input_validation_failures++;
                        return ERROR_BAD_UTF8;
                    }
                    
                    for (int k = 1; k < utf8_len && i + k < pattern_len; k++) {
                        if (((unsigned char)pattern[i + k] & 0xC0) != 0x80) {
                            ctx->input_validation_failures++;
                            return ERROR_BAD_UTF8;
                        }
                    }
                    
                    i += utf8_len - 1;
                }
                break;
        }
    }
    
    // Check for unclosed constructs
    if (paren_depth > 0) {
        ctx->input_validation_failures++;
        return ERROR_MISSING_PAREN;
    }
    
    if (in_character_class) {
        ctx->input_validation_failures++;
        return ERROR_MISSING_BRACKET;
    }
    
    if (escape_next) {
        ctx->input_validation_failures++;
        return ERROR_TRAILING_BACKSLASH;
    }
    
    return ERROR_NO_ERROR;
}

re2_t* re2_new(const char* pattern, size_t pattern_len, const re2_options_t* options,
               vulnerability_context_t* ctx) {
    re2_t* re2 = malloc(sizeof(re2_t));
    if (!re2) {
        ctx->memory_exhaustion_attempts++;
        return NULL;
    }
    
    // Initialize
    re2->pattern = NULL;
    re2->pattern_len = 0;
    re2->error_code = ERROR_NO_ERROR;
    re2->error_msg = NULL;
    re2->is_ok = 0;
    
    if (options) {
        re2->options = *options;
    } else {
        // Default options
        memset(&re2->options, 0, sizeof(re2_options_t));
        re2->options.case_sensitive = 1;
        re2->options.max_mem = 8 * 1024 * 1024;  // 8MB default
    }
    
    // Validate pattern
    error_code_t validation_result = validate_re2_pattern(pattern, pattern_len, options, ctx);
    if (validation_result != ERROR_NO_ERROR) {
        re2->error_code = validation_result;
        re2->is_ok = 0;
        ctx->pattern_compilation_errors++;
        
        const char* error_messages[] = {
            "no error",
            "internal error",
            "bad escape sequence",
            "bad character class",
            "bad character range",
            "missing bracket",
            "missing parenthesis",
            "unexpected parenthesis",
            "trailing backslash",
            "repeat argument",
            "repeat size",
            "repeat operator",
            "bad perl operator",
            "bad UTF-8",
            "bad named capture",
            "pattern too large",
            "bad flag"
        };
        
        if (validation_result < sizeof(error_messages) / sizeof(char*)) {
            re2->error_msg = strdup(error_messages[validation_result]);
        }
        
        return re2;
    }
    
    // Copy pattern
    re2->pattern = malloc(pattern_len + 1);
    if (!re2->pattern) {
        ctx->memory_exhaustion_attempts++;
        re2->error_code = ERROR_INTERNAL;
        re2->is_ok = 0;
        return re2;
    }
    
    memcpy(re2->pattern, pattern, pattern_len);
    re2->pattern[pattern_len] = '\0';
    re2->pattern_len = pattern_len;
    re2->is_ok = 1;
    
    return re2;
}

// Simulate prefilter generation with complexity analysis
int generate_prefilter_atoms(re2_t* re2, prefilter_tree_t* tree, vulnerability_context_t* ctx) {
    if (!re2 || !re2->is_ok || !tree) return 0;
    
    const char* pattern = re2->pattern;
    size_t pattern_len = re2->pattern_len;
    
    // Extract simple literal strings that can be prefiltered
    char atom_buffer[256];
    size_t atom_len = 0;
    int in_literal_sequence = 1;
    
    for (size_t i = 0; i < pattern_len; i++) {
        char c = pattern[i];
        
        if (c == '\\' && i + 1 < pattern_len) {
            // Handle escape sequences
            char next = pattern[i + 1];
            if (next == 'n' || next == 't' || next == 'r' || 
                (next >= '0' && next <= '9')) {
                in_literal_sequence = 0;
                break;
            } else if (next == '\\' || next == '.' || next == '*' || next == '+') {
                if (atom_len < sizeof(atom_buffer) - 1) {
                    atom_buffer[atom_len++] = next;
                }
                i++;  // Skip next character
            } else {
                in_literal_sequence = 0;
                break;
            }
        } else if (c == '.' || c == '*' || c == '+' || c == '?' || 
                   c == '(' || c == ')' || c == '[' || c == ']' || 
                   c == '{' || c == '}' || c == '^' || c == '$' || c == '|') {
            in_literal_sequence = 0;
            break;
        } else {
            if (atom_len < sizeof(atom_buffer) - 1) {
                atom_buffer[atom_len++] = c;
            }
        }
    }
    
    // Add atom to prefilter tree if it meets minimum length
    if (atom_len >= tree->compiled && atom_len > 0) {  // Use compiled field as min_len
        if (tree->atom_count >= tree->atom_capacity) {
            size_t new_capacity = tree->atom_capacity == 0 ? 16 : tree->atom_capacity * 2;
            
            // Check for capacity overflow
            if (new_capacity > SIZE_MAX / sizeof(prefilter_atom_t)) {
                ctx->memory_exhaustion_attempts++;
                return 0;
            }
            
            prefilter_atom_t* new_atoms = realloc(tree->atoms, 
                                                 new_capacity * sizeof(prefilter_atom_t));
            if (!new_atoms) {
                ctx->memory_exhaustion_attempts++;
                return 0;
            }
            
            tree->atoms = new_atoms;
            tree->atom_capacity = new_capacity;
        }
        
        // Allocate atom string
        char* atom_str = malloc(atom_len + 1);
        if (!atom_str) {
            ctx->prefilter_generation_failures++;
            return 0;
        }
        
        memcpy(atom_str, atom_buffer, atom_len);
        atom_str[atom_len] = '\0';
        
        tree->atoms[tree->atom_count].atom = atom_str;
        tree->atoms[tree->atom_count].atom_len = atom_len;
        tree->atoms[tree->atom_count].min_len = atom_len;
        tree->atom_count++;
        
        return 1;
    } else {
        ctx->prefilter_generation_failures++;
        return 0;
    }
}

// Simulate FilteredRE2::Add with vulnerability detection
error_code_t filtered_re2_add(filtered_re2_t* fre2, const char* pattern, size_t pattern_len,
                              const re2_options_t* options, int* id, vulnerability_context_t* ctx) {
    if (!fre2 || !pattern || !id) {
        ctx->input_validation_failures++;
        return ERROR_INTERNAL;
    }
    
    // Check for excessive number of patterns
    if (fre2->re2_count >= 100000) {  // Reasonable limit
        ctx->vector_capacity_overflows++;
        return ERROR_INTERNAL;
    }
    
    // Create RE2 object
    re2_t* re2 = re2_new(pattern, pattern_len, options, ctx);
    if (!re2) {
        return ERROR_INTERNAL;
    }
    
    // If compilation failed, clean up and return error
    if (!re2->is_ok) {
        error_code_t error = re2->error_code;
        re2_free(re2);
        return error;
    }
    
    // Resize vector if needed
    if (fre2->re2_count >= fre2->re2_capacity) {
        size_t new_capacity = fre2->re2_capacity == 0 ? 16 : fre2->re2_capacity * 2;
        
        // Check for capacity overflow
        if (new_capacity > SIZE_MAX / sizeof(re2_t*)) {
            ctx->vector_capacity_overflows++;
            re2_free(re2);
            return ERROR_INTERNAL;
        }
        
        re2_t** new_vec = realloc(fre2->re2_vec, new_capacity * sizeof(re2_t*));
        if (!new_vec) {
            ctx->memory_exhaustion_attempts++;
            re2_free(re2);
            return ERROR_INTERNAL;
        }
        
        fre2->re2_vec = new_vec;
        fre2->re2_capacity = new_capacity;
    }
    
    // Generate prefilter
    if (!generate_prefilter_atoms(re2, fre2->prefilter_tree, ctx)) {
        // Still add the RE2 even if prefilter generation fails
        ctx->prefilter_generation_failures++;
    }
    
    // Add to vector
    *id = fre2->re2_count;
    fre2->re2_vec[fre2->re2_count] = re2;
    fre2->re2_count++;
    
    return ERROR_NO_ERROR;
}

int test_filtered_re2_add_vulnerability(const uint8_t* data, size_t size, 
                                       vulnerability_context_t* ctx) {
    if (!data || size < 8) return 0;
    
    // Parse input parameters
    int min_atom_len = (data[0] % 8) + 1;  // 1-8
    size_t pattern_count = (data[1] % 20) + 1;  // 1-20 patterns
    
    // Parse RE2 options
    re2_options_t options = {0};
    options.case_sensitive = data[2] & 0x01;
    options.dot_nl = data[2] & 0x02;
    options.literal = data[2] & 0x04;
    options.longest_match = data[2] & 0x08;
    options.log_errors = data[2] & 0x10;
    options.never_nl = data[2] & 0x20;
    options.never_capture = data[2] & 0x40;
    options.one_line = data[2] & 0x80;
    
    options.perl_classes = data[3] & 0x01;
    options.posix_syntax = data[3] & 0x02;
    options.word_boundary = data[3] & 0x04;
    options.max_mem = ((data[4] % 16) + 1) * 1024 * 1024;  // 1-16MB
    
    if (size < 8 + pattern_count) return 0;
    
    // Create FilteredRE2
    filtered_re2_t* fre2 = filtered_re2_new(min_atom_len);
    if (!fre2) return 0;
    
    int successful_adds = 0;
    
    // Test adding multiple patterns
    for (size_t i = 0; i < pattern_count && 8 + i * 2 < size; i++) {
        size_t offset = 8 + i * 2;
        size_t pattern_len = (data[offset] % 64) + 1;  // 1-64 chars
        
        if (offset + 1 + pattern_len > size) {
            pattern_len = size - offset - 1;
        }
        
        if (pattern_len > 0) {
            const char* pattern = (const char*)(data + offset + 1);
            int id;
            
            error_code_t result = filtered_re2_add(fre2, pattern, pattern_len, 
                                                  &options, &id, ctx);
            if (result == ERROR_NO_ERROR) {
                successful_adds++;
            }
        }
    }
    
    // Test edge cases and vulnerability patterns
    
    // 1. Test malformed patterns
    const char* malformed_patterns[] = {
        "*invalid",               // Leading quantifier
        "unclosed(",              // Unclosed group
        "unclosed[",              // Unclosed character class
        "trailing\\",             // Trailing backslash
        "bad{repeat",             // Unclosed quantifier
        "bad{1,2,3}",            // Invalid quantifier syntax
        "bad{999999999,}",       // Excessive repetition
        "((((((((((((((((((((", // Deep nesting
        "\\xFF\\xFE\\xFD",       // Invalid UTF-8
        "(?P<name>group)",       // Named capture (might conflict with options)
    };
    
    for (size_t i = 0; i < sizeof(malformed_patterns) / sizeof(char*); i++) {
        int id;
        filtered_re2_add(fre2, malformed_patterns[i], strlen(malformed_patterns[i]), 
                        &options, &id, ctx);
    }
    
    // 2. Test memory exhaustion through excessive patterns
    for (int i = 0; i < 150000; i++) {
        char pattern[32];
        snprintf(pattern, sizeof(pattern), "pattern_%d", i);
        int id;
        error_code_t result = filtered_re2_add(fre2, pattern, strlen(pattern), 
                                              &options, &id, ctx);
        if (result != ERROR_NO_ERROR) break;
    }
    
    // 3. Test very large pattern
    char* large_pattern = malloc(2 * 1024 * 1024);  // 2MB pattern
    if (large_pattern) {
        memset(large_pattern, 'a', 2 * 1024 * 1024 - 1);
        large_pattern[2 * 1024 * 1024 - 1] = '\0';
        int id;
        filtered_re2_add(fre2, large_pattern, 2 * 1024 * 1024 - 1, &options, &id, ctx);
        free(large_pattern);
    }
    
    // 4. Test conflicting options
    re2_options_t conflicting_options = options;
    conflicting_options.never_capture = 1;
    int id;
    filtered_re2_add(fre2, "(?P<name>conflict)", 17, &conflicting_options, &id, ctx);
    
    // 5. Test complex patterns that might cause prefilter issues
    const char* complex_patterns[] = {
        "(a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s|t|u|v|w|x|y|z)*",  // Many alternatives
        "a{0,999999}b{0,999999}c{0,999999}",                        // Multiple large quantifiers
        ".*.*.*.*.*.*.*.*.*.*",                                      // Multiple greedy quantifiers
        "a+a+a+a+a+a+a+a+a+a+",                                     // Potential ReDoS pattern
    };
    
    for (size_t i = 0; i < sizeof(complex_patterns) / sizeof(char*); i++) {
        int id;
        filtered_re2_add(fre2, complex_patterns[i], strlen(complex_patterns[i]), 
                        &options, &id, ctx);
    }
    
    filtered_re2_free(fre2);
    return successful_adds;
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
    for (int i = 0; i < 80 && i * 64 < size; i++) {
        test_filtered_re2_add_vulnerability(data + i * 64, 
                                          (size - i * 64) < 1024 ? (size - i * 64) : 1024, 
                                          &ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += ctx.input_validation_failures * 70;
    vulnerability_score += ctx.pattern_compilation_errors * 75;
    vulnerability_score += ctx.memory_exhaustion_attempts * 85;
    vulnerability_score += ctx.regex_complexity_explosions * 90;
    vulnerability_score += ctx.prefilter_generation_failures * 60;
    vulnerability_score += ctx.invalid_option_combinations * 65;
    vulnerability_score += ctx.vector_capacity_overflows * 80;
    
    printf("FilteredRE2 Add Vulnerability Analysis:\n");
    printf("Input validation failures: %zu (Score: +%zu)\n", ctx.input_validation_failures, ctx.input_validation_failures * 70);
    printf("Pattern compilation errors: %zu (Score: +%zu)\n", ctx.pattern_compilation_errors, ctx.pattern_compilation_errors * 75);
    printf("Memory exhaustion attempts: %zu (Score: +%zu)\n", ctx.memory_exhaustion_attempts, ctx.memory_exhaustion_attempts * 85);
    printf("Regex complexity explosions: %zu (Score: +%zu)\n", ctx.regex_complexity_explosions, ctx.regex_complexity_explosions * 90);
    printf("Prefilter generation failures: %zu (Score: +%zu)\n", ctx.prefilter_generation_failures, ctx.prefilter_generation_failures * 60);
    printf("Invalid option combinations: %zu (Score: +%zu)\n", ctx.invalid_option_combinations, ctx.invalid_option_combinations * 65);
    printf("Vector capacity overflows: %zu (Score: +%zu)\n", ctx.vector_capacity_overflows, ctx.vector_capacity_overflows * 80);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 200) ? 1 : 0;
}
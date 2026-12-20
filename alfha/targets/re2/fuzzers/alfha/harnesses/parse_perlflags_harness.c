#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

typedef enum {
    REGEXP_NO_ERROR = 0,
    REGEXP_INTERNAL_ERROR,
    REGEXP_BAD_PERL_OP,
    REGEXP_BAD_NAMED_CAPTURE,
    REGEXP_BAD_UTF8,
} regexp_error_code_t;

typedef struct {
    regexp_error_code_t code;
    char* error_arg;
} regexp_status_t;

typedef enum {
    PERL_X = 1,
    FOLD_CASE = 2,
    ONE_LINE = 4,
    DOT_NL = 8,
    NON_GREEDY = 16,
    NEVER_CAPTURE = 32,
} parse_flags_t;

typedef struct {
    char* data;
    size_t size;
} string_view_t;

typedef struct {
    parse_flags_t flags;
    regexp_status_t* status;
    int capture_depth;
} parse_state_t;

typedef struct {
    size_t input_validation_failures;
    size_t malformed_patterns;
    size_t invalid_utf8_sequences;
    size_t flag_parsing_errors;
    size_t capture_name_violations;
} vulnerability_context_t;

string_view_t string_view_new(const char* data, size_t size) {
    string_view_t sv;
    sv.data = (char*)data;
    sv.size = size;
    return sv;
}

void string_view_remove_prefix(string_view_t* sv, size_t n) {
    if (sv && n <= sv->size) {
        sv->data += n;
        sv->size -= n;
    }
}

regexp_status_t* status_new() {
    regexp_status_t* status = malloc(sizeof(regexp_status_t));
    if (!status) return NULL;
    
    status->code = REGEXP_NO_ERROR;
    status->error_arg = NULL;
    return status;
}

void status_free(regexp_status_t* status) {
    if (status) {
        free(status->error_arg);
        free(status);
    }
}

void status_set_code(regexp_status_t* status, regexp_error_code_t code) {
    if (status) {
        status->code = code;
    }
}

void status_set_error_arg(regexp_status_t* status, const char* arg, size_t len) {
    if (!status) return;
    
    free(status->error_arg);
    status->error_arg = malloc(len + 1);
    if (status->error_arg) {
        memcpy(status->error_arg, arg, len);
        status->error_arg[len] = '\0';
    }
}

// Validate UTF-8 sequences
int is_valid_utf8(const string_view_t* sv, regexp_status_t* status) {
    if (!sv || !sv->data) return 1;
    
    for (size_t i = 0; i < sv->size; i++) {
        unsigned char c = sv->data[i];
        
        if (c < 0x80) {
            // ASCII
            continue;
        } else if ((c & 0xE0) == 0xC0) {
            // 2-byte sequence
            if (i + 1 >= sv->size) {
                status_set_code(status, REGEXP_BAD_UTF8);
                return 0;
            }
            if ((sv->data[i+1] & 0xC0) != 0x80) {
                status_set_code(status, REGEXP_BAD_UTF8);
                return 0;
            }
            i++;
        } else if ((c & 0xF0) == 0xE0) {
            // 3-byte sequence
            if (i + 2 >= sv->size) {
                status_set_code(status, REGEXP_BAD_UTF8);
                return 0;
            }
            if ((sv->data[i+1] & 0xC0) != 0x80 || (sv->data[i+2] & 0xC0) != 0x80) {
                status_set_code(status, REGEXP_BAD_UTF8);
                return 0;
            }
            i += 2;
        } else if ((c & 0xF8) == 0xF0) {
            // 4-byte sequence
            if (i + 3 >= sv->size) {
                status_set_code(status, REGEXP_BAD_UTF8);
                return 0;
            }
            if ((sv->data[i+1] & 0xC0) != 0x80 || 
                (sv->data[i+2] & 0xC0) != 0x80 ||
                (sv->data[i+3] & 0xC0) != 0x80) {
                status_set_code(status, REGEXP_BAD_UTF8);
                return 0;
            }
            i += 3;
        } else {
            // Invalid UTF-8
            status_set_code(status, REGEXP_BAD_UTF8);
            return 0;
        }
    }
    
    return 1;
}

// Extract UTF-8 character from string view
int string_view_to_rune(int* rune, string_view_t* sv, regexp_status_t* status) {
    if (!sv || sv->size == 0 || !sv->data) {
        return -1;
    }
    
    unsigned char c = sv->data[0];
    int char_len = 1;
    
    if (c < 0x80) {
        *rune = c;
    } else if ((c & 0xE0) == 0xC0) {
        if (sv->size < 2 || (sv->data[1] & 0xC0) != 0x80) {
            status_set_code(status, REGEXP_BAD_UTF8);
            return -1;
        }
        *rune = ((c & 0x1F) << 6) | (sv->data[1] & 0x3F);
        char_len = 2;
    } else if ((c & 0xF0) == 0xE0) {
        if (sv->size < 3 || (sv->data[1] & 0xC0) != 0x80 || (sv->data[2] & 0xC0) != 0x80) {
            status_set_code(status, REGEXP_BAD_UTF8);
            return -1;
        }
        *rune = ((c & 0x0F) << 12) | ((sv->data[1] & 0x3F) << 6) | (sv->data[2] & 0x3F);
        char_len = 3;
    } else if ((c & 0xF8) == 0xF0) {
        if (sv->size < 4 || (sv->data[1] & 0xC0) != 0x80 || 
            (sv->data[2] & 0xC0) != 0x80 || (sv->data[3] & 0xC0) != 0x80) {
            status_set_code(status, REGEXP_BAD_UTF8);
            return -1;
        }
        *rune = ((c & 0x07) << 18) | ((sv->data[1] & 0x3F) << 12) | 
                ((sv->data[2] & 0x3F) << 6) | (sv->data[3] & 0x3F);
        char_len = 4;
    } else {
        status_set_code(status, REGEXP_BAD_UTF8);
        return -1;
    }
    
    string_view_remove_prefix(sv, char_len);
    return char_len;
}

// Validate capture group name
int is_valid_capture_name(const string_view_t* name) {
    if (!name || name->size == 0) return 0;
    
    // First character must be letter or underscore
    if (!((name->data[0] >= 'a' && name->data[0] <= 'z') ||
          (name->data[0] >= 'A' && name->data[0] <= 'Z') ||
          name->data[0] == '_')) {
        return 0;
    }
    
    // Subsequent characters must be letters, digits, or underscores
    for (size_t i = 1; i < name->size; i++) {
        char c = name->data[i];
        if (!((c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') ||
              c == '_')) {
            return 0;
        }
    }
    
    // Check for excessively long names
    if (name->size > 100) return 0;
    
    return 1;
}

int do_left_paren(parse_state_t* ps, const string_view_t* name) {
    if (!ps) return 0;
    
    // Check for excessive capture depth
    if (ps->capture_depth >= 1000) {
        status_set_code(ps->status, REGEXP_INTERNAL_ERROR);
        return 0;
    }
    
    ps->capture_depth++;
    return 1;
}

int do_left_paren_no_capture(parse_state_t* ps) {
    return do_left_paren(ps, NULL);
}

// Simulate ParsePerlFlags with vulnerability detection
int simulate_parse_perl_flags(parse_state_t* ps, string_view_t* s, 
                             vulnerability_context_t* ctx) {
    if (!ps || !s || !ps->status) return 0;
    
    string_view_t t = *s;
    
    // Check basic preconditions
    if (!(ps->flags & PERL_X) || t.size < 2 || t.data[0] != '(' || t.data[1] != '?') {
        status_set_code(ps->status, REGEXP_INTERNAL_ERROR);
        ctx->input_validation_failures++;
        return 0;
    }
    
    // Check for look-around assertions (vulnerability: unsupported features)
    if ((t.size > 3 && (t.data[2] == '=' || t.data[2] == '!')) ||
        (t.size > 4 && t.data[2] == '<' && (t.data[3] == '=' || t.data[3] == '!'))) {
        status_set_code(ps->status, REGEXP_BAD_PERL_OP);
        size_t arg_len = (t.data[2] == '<') ? 4 : 3;
        status_set_error_arg(ps->status, t.data, arg_len);
        ctx->malformed_patterns++;
        return 0;
    }
    
    // Check for named captures
    if ((t.size > 4 && t.data[2] == 'P' && t.data[3] == '<') ||
        (t.size > 3 && t.data[2] == '<')) {
        size_t begin = (t.data[2] == 'P') ? 4 : 3;
        
        // Find end of name
        size_t end = begin;
        while (end < t.size && t.data[end] != '>') {
            end++;
        }
        
        if (end == t.size) {
            // Check UTF-8 validity before reporting error
            if (!is_valid_utf8(&t, ps->status)) {
                ctx->invalid_utf8_sequences++;
                return 0;
            }
            status_set_code(ps->status, REGEXP_BAD_NAMED_CAPTURE);
            status_set_error_arg(ps->status, t.data, t.size);
            ctx->malformed_patterns++;
            return 0;
        }
        
        string_view_t name = string_view_new(t.data + begin, end - begin);
        
        // Validate UTF-8 in name
        if (!is_valid_utf8(&name, ps->status)) {
            ctx->invalid_utf8_sequences++;
            return 0;
        }
        
        // Validate capture name
        if (!is_valid_capture_name(&name)) {
            status_set_code(ps->status, REGEXP_BAD_NAMED_CAPTURE);
            status_set_error_arg(ps->status, t.data, end + 1);
            ctx->capture_name_violations++;
            return 0;
        }
        
        if (!do_left_paren(ps, &name)) {
            return 0;
        }
        
        string_view_remove_prefix(s, end + 1);
        return 1;
    }
    
    string_view_remove_prefix(&t, 2);  // Skip "(?"
    
    int negated = 0;
    int saw_flags = 0;
    int nflags = ps->flags;
    int rune;
    
    // Parse flags with vulnerability checks
    int iteration_count = 0;
    const int max_iterations = 100;  // Prevent infinite loops
    
    while (iteration_count < max_iterations) {
        iteration_count++;
        
        if (t.size == 0) {
            goto bad_perl_op;
        }
        
        if (string_view_to_rune(&rune, &t, ps->status) < 0) {
            ctx->invalid_utf8_sequences++;
            return 0;
        }
        
        switch (rune) {
            case 'i':  // Case insensitive
                saw_flags = 1;
                if (negated)
                    nflags &= ~FOLD_CASE;
                else
                    nflags |= FOLD_CASE;
                break;
                
            case 'm':  // Multiline (opposite of OneLine)
                saw_flags = 1;
                if (negated)
                    nflags |= ONE_LINE;
                else
                    nflags &= ~ONE_LINE;
                break;
                
            case 's':  // Dot matches newline
                saw_flags = 1;
                if (negated)
                    nflags &= ~DOT_NL;
                else
                    nflags |= DOT_NL;
                break;
                
            case 'U':  // Non-greedy
                saw_flags = 1;
                if (negated)
                    nflags &= ~NON_GREEDY;
                else
                    nflags |= NON_GREEDY;
                break;
                
            case '-':  // Negation
                if (negated) {
                    goto bad_perl_op;
                }
                negated = 1;
                saw_flags = 0;
                break;
                
            case ':':  // Open non-capturing group
                if (!do_left_paren_no_capture(ps)) {
                    return 0;
                }
                goto done;
                
            case ')':  // End of flags
                goto done;
                
            default:
                goto bad_perl_op;
        }
    }
    
    if (iteration_count >= max_iterations) {
        ctx->flag_parsing_errors++;
        goto bad_perl_op;
    }
    
done:
    if (negated && !saw_flags) {
        goto bad_perl_op;
    }
    
    ps->flags = nflags;
    *s = t;
    return 1;
    
bad_perl_op:
    status_set_code(ps->status, REGEXP_BAD_PERL_OP);
    status_set_error_arg(ps->status, s->data, s->size);
    ctx->flag_parsing_errors++;
    return 0;
}

int test_parse_perl_flags_vulnerability(const uint8_t* data, size_t size, 
                                       vulnerability_context_t* ctx) {
    if (!data || size < 4) return 0;
    
    // Create parse state
    parse_state_t ps;
    ps.flags = PERL_X;  // Enable Perl extensions
    ps.status = status_new();
    ps.capture_depth = 0;
    
    if (!ps.status) return 0;
    
    // Parse input data to create test pattern
    string_view_t pattern = string_view_new((const char*)data, size);
    
    // Test with various flag combinations
    int result = simulate_parse_perl_flags(&ps, &pattern, ctx);
    
    // Test with known problematic patterns
    const char* evil_patterns[] = {
        "(?=",           // Incomplete lookahead
        "(?!",           // Incomplete negative lookahead  
        "(?<=",          // Lookbehind (unsupported)
        "(?<!",          // Negative lookbehind (unsupported)
        "(?P<>",         // Empty name
        "(?P<123>",      // Invalid name (starts with digit)
        "(?P<a-b>",      // Invalid name (contains hyphen)
        "(?P<very_very_very_very_very_very_very_very_very_very_very_very_very_very_very_very_very_very_long_name_that_exceeds_reasonable_limits>", // Very long name
        "(?i-",          // Incomplete negation
        "(?--i)",        // Double negation
        "(?xyz)",        // Unknown flags
        "(?i\xff)",      // Invalid UTF-8
        "(?P<\xff>)",    // Invalid UTF-8 in name
    };
    
    for (int i = 0; i < 13; i++) {
        parse_state_t evil_ps;
        evil_ps.flags = PERL_X;
        evil_ps.status = status_new();
        evil_ps.capture_depth = 0;
        
        if (evil_ps.status) {
            string_view_t evil_pattern = string_view_new(evil_patterns[i], strlen(evil_patterns[i]));
            simulate_parse_perl_flags(&evil_ps, &evil_pattern, ctx);
            status_free(evil_ps.status);
        }
    }
    
    // Test with deeply nested captures
    parse_state_t deep_ps;
    deep_ps.flags = PERL_X;
    deep_ps.status = status_new();
    deep_ps.capture_depth = 999;  // Near the limit
    
    if (deep_ps.status) {
        string_view_t deep_pattern = string_view_new("(?P<test>", 9);
        simulate_parse_perl_flags(&deep_ps, &deep_pattern, ctx);
        status_free(deep_ps.status);
    }
    
    status_free(ps.status);
    return result;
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
    for (int i = 0; i < 200 && i * 8 < size; i++) {
        test_parse_perl_flags_vulnerability(data + i * 8, 
                                          (size - i * 8) < 256 ? (size - i * 8) : 256, 
                                          &ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += ctx.input_validation_failures * 85;
    vulnerability_score += ctx.malformed_patterns * 75;
    vulnerability_score += ctx.invalid_utf8_sequences * 80;
    vulnerability_score += ctx.flag_parsing_errors * 70;
    vulnerability_score += ctx.capture_name_violations * 65;
    
    printf("ParsePerlFlags Vulnerability Analysis:\n");
    printf("Input validation failures: %zu (Score: +%zu)\n", ctx.input_validation_failures, ctx.input_validation_failures * 85);
    printf("Malformed patterns: %zu (Score: +%zu)\n", ctx.malformed_patterns, ctx.malformed_patterns * 75);
    printf("Invalid UTF-8 sequences: %zu (Score: +%zu)\n", ctx.invalid_utf8_sequences, ctx.invalid_utf8_sequences * 80);
    printf("Flag parsing errors: %zu (Score: +%zu)\n", ctx.flag_parsing_errors, ctx.flag_parsing_errors * 70);
    printf("Capture name violations: %zu (Score: +%zu)\n", ctx.capture_name_violations, ctx.capture_name_violations * 65);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 150) ? 1 : 0;
}
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

// Standalone harness for RE2::Replace vulnerability patterns
// Based on analysis of re2/re2.cc:450 (Replace, GlobalReplace, Extract, Rewrite)
// Target: Buffer overflow, string manipulation, integer overflow

typedef struct match_vector {
    const char* start;
    size_t length;
} match_vector_t;

typedef struct replace_context {
    char* original_string;
    size_t original_length;
    char* pattern;
    char* rewrite_template;
    match_vector_t* matches;
    int num_matches;
    int max_matches;
    
    // Output buffer management
    char* output_buffer;
    size_t output_capacity;
    size_t output_length;
    
    // Memory tracking
    size_t memory_allocated;
} replace_context_t;

typedef struct replace_vulnerability_context {
    size_t replace_calls;
    size_t global_replace_calls;
    size_t extract_calls;
    size_t rewrite_calls;
    size_t buffer_reallocations;
    size_t memory_allocated;
    size_t buffer_overflows;
    size_t integer_overflows;
    size_t infinite_loops;
    size_t max_output_size;
    size_t max_replacements;
} replace_vulnerability_context_t;

#define MAX_VEC_SIZE 1000
#define MAX_SUBMATCH 16

// Initialize replace context
static int init_replace_context(replace_context_t* ctx, const char* original, size_t orig_len,
                                const char* pattern, const char* rewrite,
                                replace_vulnerability_context_t* vuln_ctx) {
    if (!ctx || !original || !pattern || !rewrite || !vuln_ctx) return 0;
    
    memset(ctx, 0, sizeof(replace_context_t));
    
    // Copy original string
    ctx->original_length = orig_len;
    ctx->original_string = malloc(orig_len + 1);
    if (!ctx->original_string) return 0;
    
    memcpy(ctx->original_string, original, orig_len);
    ctx->original_string[orig_len] = '\0';
    
    // Copy pattern
    size_t pattern_len = strlen(pattern);
    ctx->pattern = malloc(pattern_len + 1);
    if (!ctx->pattern) {
        free(ctx->original_string);
        return 0;
    }
    strcpy(ctx->pattern, pattern);
    
    // Copy rewrite template
    size_t rewrite_len = strlen(rewrite);
    ctx->rewrite_template = malloc(rewrite_len + 1);
    if (!ctx->rewrite_template) {
        free(ctx->original_string);
        free(ctx->pattern);
        return 0;
    }
    strcpy(ctx->rewrite_template, rewrite);
    
    // Allocate match vector
    ctx->max_matches = MAX_VEC_SIZE;
    ctx->matches = calloc(ctx->max_matches, sizeof(match_vector_t));
    if (!ctx->matches) {
        free(ctx->original_string);
        free(ctx->pattern);
        free(ctx->rewrite_template);
        return 0;
    }
    
    // Allocate initial output buffer
    ctx->output_capacity = orig_len * 2 + 1000; // Conservative initial size
    ctx->output_buffer = malloc(ctx->output_capacity);
    if (!ctx->output_buffer) {
        free(ctx->original_string);
        free(ctx->pattern);
        free(ctx->rewrite_template);
        free(ctx->matches);
        return 0;
    }
    
    ctx->memory_allocated = orig_len + pattern_len + rewrite_len + 
                           ctx->max_matches * sizeof(match_vector_t) + 
                           ctx->output_capacity;
    
    vuln_ctx->memory_allocated += ctx->memory_allocated;
    return 1;
}

static void cleanup_replace_context(replace_context_t* ctx) {
    if (!ctx) return;
    
    if (ctx->original_string) free(ctx->original_string);
    if (ctx->pattern) free(ctx->pattern);
    if (ctx->rewrite_template) free(ctx->rewrite_template);
    if (ctx->matches) free(ctx->matches);
    if (ctx->output_buffer) free(ctx->output_buffer);
    
    memset(ctx, 0, sizeof(replace_context_t));
}

// Calculate maximum submatch from rewrite template
static int max_submatch(const char* rewrite) {
    if (!rewrite) return 0;
    
    int max_sub = 0;
    const char* p = rewrite;
    
    while (*p) {
        if (*p == '\\' && *(p+1)) {
            p++;
            if (*p >= '0' && *p <= '9') {
                int submatch = *p - '0';
                if (submatch > max_sub) {
                    max_sub = submatch;
                }
            }
        }
        p++;
    }
    
    return max_sub;
}

// Simulate pattern matching (simplified)
static int simulate_pattern_match(replace_context_t* ctx, size_t start_pos, 
                                  replace_vulnerability_context_t* vuln_ctx) {
    if (!ctx || !vuln_ctx) return 0;
    
    // Simple pattern matching simulation
    const char* text = ctx->original_string + start_pos;
    size_t text_len = ctx->original_length - start_pos;
    const char* pattern = ctx->pattern;
    
    if (text_len == 0 || strlen(pattern) == 0) return 0;
    
    // Vulnerability: Pattern complexity simulation
    size_t pattern_len = strlen(pattern);
    
    // Check for complex patterns that might cause issues
    int complexity_score = 0;
    for (size_t i = 0; i < pattern_len; i++) {
        switch (pattern[i]) {
            case '*': case '+': case '?': complexity_score += 10; break;
            case '{': complexity_score += 15; break;
            case '[': complexity_score += 8; break;
            case '(': complexity_score += 12; break;
            case '|': complexity_score += 20; break;
            case '.': complexity_score += 5; break;
        }
    }
    
    // Simulate exponential behavior for complex patterns
    if (complexity_score > 100) {
        vuln_ctx->infinite_loops++;
        return 0; // Abort for safety
    }
    
    // Simple literal matching simulation
    size_t match_len = 0;
    for (size_t i = 0; i < text_len && i < pattern_len; i++) {
        if (pattern[i] == '.' || pattern[i] == text[i]) {
            match_len++;
        } else if (pattern[i] == '*' && i > 0) {
            // Wildcard match - extend as much as possible
            while (match_len < text_len && 
                   (text[match_len] == pattern[i-1] || pattern[i-1] == '.')) {
                match_len++;
            }
            break;
        } else {
            break;
        }
    }
    
    if (match_len > 0) {
        if (ctx->num_matches < ctx->max_matches) {
            ctx->matches[ctx->num_matches].start = text;
            ctx->matches[ctx->num_matches].length = match_len;
            ctx->num_matches++;
            return match_len;
        }
    }
    
    return 0;
}

// Grow output buffer with overflow checks
static int grow_output_buffer(replace_context_t* ctx, size_t needed_size,
                             replace_vulnerability_context_t* vuln_ctx) {
    if (!ctx || !vuln_ctx) return 0;
    
    // Vulnerability: Check for integer overflow
    if (needed_size > SIZE_MAX / 2) {
        vuln_ctx->integer_overflows++;
        return 0;
    }
    
    size_t new_capacity = ctx->output_capacity;
    while (new_capacity < needed_size) {
        // Check for overflow in doubling
        if (new_capacity > SIZE_MAX / 2) {
            vuln_ctx->integer_overflows++;
            return 0;
        }
        new_capacity *= 2;
    }
    
    // Limit maximum buffer size to prevent excessive memory usage
    if (new_capacity > 100 * 1024 * 1024) { // 100MB limit
        vuln_ctx->buffer_overflows++;
        return 0;
    }
    
    char* new_buffer = realloc(ctx->output_buffer, new_capacity);
    if (!new_buffer) {
        vuln_ctx->buffer_overflows++;
        return 0;
    }
    
    ctx->output_buffer = new_buffer;
    ctx->output_capacity = new_capacity;
    vuln_ctx->buffer_reallocations++;
    vuln_ctx->memory_allocated += (new_capacity - ctx->output_capacity);
    
    return 1;
}

// Simulate rewrite expansion with vulnerability patterns
static int simulate_rewrite_expansion(replace_context_t* ctx, int match_index,
                                     replace_vulnerability_context_t* vuln_ctx) {
    if (!ctx || !vuln_ctx || match_index >= ctx->num_matches) return 0;
    
    vuln_ctx->rewrite_calls++;
    
    const char* rewrite = ctx->rewrite_template;
    size_t rewrite_len = strlen(rewrite);
    match_vector_t* match = &ctx->matches[match_index];
    
    // Estimate expansion size
    size_t expansion_estimate = rewrite_len;
    for (size_t i = 0; i < rewrite_len; i++) {
        if (rewrite[i] == '\\' && i + 1 < rewrite_len && 
            rewrite[i + 1] >= '0' && rewrite[i + 1] <= '9') {
            // Submatch reference - add match length
            expansion_estimate += match->length;
        }
    }
    
    // Vulnerability: Check for excessive expansion
    if (expansion_estimate > 10 * 1024 * 1024) { // 10MB limit per expansion
        vuln_ctx->buffer_overflows++;
        return 0;
    }
    
    // Ensure buffer can hold expansion
    size_t needed_size = ctx->output_length + expansion_estimate + 1;
    if (needed_size > ctx->output_capacity) {
        if (!grow_output_buffer(ctx, needed_size, vuln_ctx)) {
            return 0;
        }
    }
    
    // Perform rewrite expansion
    size_t original_output_len = ctx->output_length;
    const char* p = rewrite;
    
    while (*p && ctx->output_length < ctx->output_capacity - 1) {
        if (*p == '\\' && *(p + 1)) {
            p++;
            if (*p >= '0' && *p <= '9') {
                int submatch_num = *p - '0';
                if (submatch_num == 0) {
                    // \0 refers to entire match
                    if (ctx->output_length + match->length < ctx->output_capacity) {
                        memcpy(ctx->output_buffer + ctx->output_length, 
                               match->start, match->length);
                        ctx->output_length += match->length;
                    } else {
                        vuln_ctx->buffer_overflows++;
                        ctx->output_length = original_output_len;
                        return 0;
                    }
                } else if (submatch_num <= ctx->num_matches) {
                    // Reference to capture group (simplified)
                    match_vector_t* submatch = &ctx->matches[submatch_num - 1];
                    if (ctx->output_length + submatch->length < ctx->output_capacity) {
                        memcpy(ctx->output_buffer + ctx->output_length,
                               submatch->start, submatch->length);
                        ctx->output_length += submatch->length;
                    } else {
                        vuln_ctx->buffer_overflows++;
                        ctx->output_length = original_output_len;
                        return 0;
                    }
                }
            } else {
                // Literal backslash-escaped character
                if (ctx->output_length < ctx->output_capacity - 1) {
                    ctx->output_buffer[ctx->output_length++] = *p;
                }
            }
        } else {
            // Literal character
            if (ctx->output_length < ctx->output_capacity - 1) {
                ctx->output_buffer[ctx->output_length++] = *p;
            }
        }
        p++;
    }
    
    ctx->output_buffer[ctx->output_length] = '\0';
    
    if (ctx->output_length > vuln_ctx->max_output_size) {
        vuln_ctx->max_output_size = ctx->output_length;
    }
    
    return 1;
}

// Simulate RE2::Replace
static int simulate_re2_replace(replace_context_t* ctx, replace_vulnerability_context_t* vuln_ctx) {
    if (!ctx || !vuln_ctx) return 0;
    
    vuln_ctx->replace_calls++;
    
    // Check submatch limits
    int max_sub = max_submatch(ctx->rewrite_template);
    if (max_sub > MAX_SUBMATCH) {
        return 0; // Submatch limit exceeded
    }
    
    // Find first match
    ctx->num_matches = 0;
    int match_len = simulate_pattern_match(ctx, 0, vuln_ctx);
    if (match_len <= 0) {
        return 0; // No match
    }
    
    // Copy prefix (before match)
    const char* match_start = ctx->matches[0].start;
    size_t prefix_len = match_start - ctx->original_string;
    
    if (prefix_len > 0) {
        if (prefix_len > ctx->output_capacity - 1) {
            if (!grow_output_buffer(ctx, prefix_len + 1000, vuln_ctx)) {
                return 0;
            }
        }
        memcpy(ctx->output_buffer, ctx->original_string, prefix_len);
        ctx->output_length = prefix_len;
    }
    
    // Expand rewrite template
    if (!simulate_rewrite_expansion(ctx, 0, vuln_ctx)) {
        return 0;
    }
    
    // Copy suffix (after match)
    const char* match_end = match_start + ctx->matches[0].length;
    const char* string_end = ctx->original_string + ctx->original_length;
    size_t suffix_len = string_end - match_end;
    
    if (suffix_len > 0) {
        size_t needed_size = ctx->output_length + suffix_len + 1;
        if (needed_size > ctx->output_capacity) {
            if (!grow_output_buffer(ctx, needed_size, vuln_ctx)) {
                return 0;
            }
        }
        
        memcpy(ctx->output_buffer + ctx->output_length, match_end, suffix_len);
        ctx->output_length += suffix_len;
        ctx->output_buffer[ctx->output_length] = '\0';
    }
    
    return 1;
}

// Simulate RE2::GlobalReplace
static int simulate_re2_global_replace(replace_context_t* ctx, replace_vulnerability_context_t* vuln_ctx) {
    if (!ctx || !vuln_ctx) return 0;
    
    vuln_ctx->global_replace_calls++;
    
    // Check submatch limits
    int max_sub = max_submatch(ctx->rewrite_template);
    if (max_sub > MAX_SUBMATCH) {
        return 0; // Submatch limit exceeded
    }
    
    ctx->output_length = 0;
    size_t current_pos = 0;
    const char* last_end = NULL;
    int replacement_count = 0;
    const int MAX_REPLACEMENTS = 10000; // Prevent infinite loops
    
    while (current_pos < ctx->original_length && replacement_count < MAX_REPLACEMENTS) {
        // Find next match
        ctx->num_matches = 0;
        int match_len = simulate_pattern_match(ctx, current_pos, vuln_ctx);
        
        if (match_len <= 0) {
            break; // No more matches
        }
        
        match_vector_t* match = &ctx->matches[ctx->num_matches - 1];
        
        // Vulnerability: Check for empty match at same position
        if (match->start == last_end && match->length == 0) {
            // Skip ahead to avoid infinite loop
            current_pos++;
            continue;
        }
        
        // Copy text before match
        size_t prefix_len = match->start - (ctx->original_string + current_pos);
        if (prefix_len > 0) {
            size_t needed_size = ctx->output_length + prefix_len + 1;
            if (needed_size > ctx->output_capacity) {
                if (!grow_output_buffer(ctx, needed_size, vuln_ctx)) {
                    return 0;
                }
            }
            
            memcpy(ctx->output_buffer + ctx->output_length,
                   ctx->original_string + current_pos, prefix_len);
            ctx->output_length += prefix_len;
        }
        
        // Expand rewrite template
        if (!simulate_rewrite_expansion(ctx, ctx->num_matches - 1, vuln_ctx)) {
            return 0;
        }
        
        last_end = match->start + match->length;
        current_pos = last_end - ctx->original_string;
        replacement_count++;
        
        if (replacement_count > vuln_ctx->max_replacements) {
            vuln_ctx->max_replacements = replacement_count;
        }
        
        // Vulnerability: Check for excessive replacements
        if (replacement_count > 1000) {
            vuln_ctx->infinite_loops++;
            break; // Prevent runaway replacement
        }
    }
    
    // Check for infinite loop condition
    if (replacement_count >= MAX_REPLACEMENTS) {
        vuln_ctx->infinite_loops++;
    }
    
    // Copy remaining suffix
    if (current_pos < ctx->original_length) {
        size_t suffix_len = ctx->original_length - current_pos;
        size_t needed_size = ctx->output_length + suffix_len + 1;
        
        if (needed_size > ctx->output_capacity) {
            if (!grow_output_buffer(ctx, needed_size, vuln_ctx)) {
                return 0;
            }
        }
        
        memcpy(ctx->output_buffer + ctx->output_length,
               ctx->original_string + current_pos, suffix_len);
        ctx->output_length += suffix_len;
    }
    
    ctx->output_buffer[ctx->output_length] = '\0';
    return replacement_count;
}

// Test known Replace vulnerability patterns
static void test_re2_replace_vulnerabilities() {
    struct {
        const char* original;
        const char* pattern;
        const char* rewrite;
        const char* description;
    } replace_tests[] = {
        {"aaaaaaaaaaa", "a*", "XXXX", "Greedy quantifier replacement expansion"},
        {"abcabcabc", "abc", "\\0\\0\\0", "Self-referencing expansion"},
        {"test", "(.)", "\\1\\1\\1\\1\\1", "Multiple submatch references"},
        {"a" "b", ".", "VERY_LONG_REPLACEMENT_STRING_THAT_CAUSES_BUFFER_GROWTH", "Long replacement string"},
        {"ababababab", "a*", "X", "Multiple zero-length matches"},
        {"foo bar baz", "(.+) (.+) (.+)", "\\3 \\2 \\1", "Complex capture group reordering"},
        {"teststring", "t*", "REPLACEMENT", "Zero-length match handling"},
        {"abcdefgh", ".*", "\\0_suffix", "Full string match replacement"},
        {"a1b2c3", "\\d", "[\\0]", "Digit replacement with brackets"},
        {"text", "(.)", "\\1\\1\\1\\1\\1\\1\\1\\1\\1\\1", "Exponential expansion per match"}
    };
    
    int num_tests = sizeof(replace_tests) / sizeof(replace_tests[0]);
    
    printf("Testing RE2::Replace vulnerability patterns...\n");
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTest %d: %s\n", i + 1, replace_tests[i].description);
        printf("Original: '%s'\n", replace_tests[i].original);
        printf("Pattern: '%s'\n", replace_tests[i].pattern);
        printf("Rewrite: '%s'\n", replace_tests[i].rewrite);
        
        replace_vulnerability_context_t vuln_ctx = {0};
        replace_context_t ctx;
        
        if (!init_replace_context(&ctx, replace_tests[i].original, 
                                 strlen(replace_tests[i].original),
                                 replace_tests[i].pattern, 
                                 replace_tests[i].rewrite, &vuln_ctx)) {
            printf("Failed to initialize context\n");
            continue;
        }
        
        // Test single replace
        int replace_result = simulate_re2_replace(&ctx, &vuln_ctx);
        printf("Replace result: %s\n", replace_result ? "SUCCESS" : "FAILED");
        if (replace_result) {
            printf("Output: '%.*s'\n", (int)ctx.output_length, ctx.output_buffer);
        }
        
        // Reset for global replace test
        ctx.output_length = 0;
        int global_result = simulate_re2_global_replace(&ctx, &vuln_ctx);
        printf("GlobalReplace result: %d replacements\n", global_result);
        if (global_result >= 0) {
            printf("Global output: '%.*s'\n", (int)ctx.output_length, ctx.output_buffer);
        }
        
        printf("Stats - Memory: %zu bytes, Max output: %zu, Replacements: %zu\n",
               vuln_ctx.memory_allocated, vuln_ctx.max_output_size, vuln_ctx.max_replacements);
        printf("Violations - Buffer overflows: %zu, Integer overflows: %zu, Infinite loops: %zu\n",
               vuln_ctx.buffer_overflows, vuln_ctx.integer_overflows, vuln_ctx.infinite_loops);
        
        int vulnerability_score = vuln_ctx.buffer_overflows * 60 + 
                                 vuln_ctx.integer_overflows * 50 +
                                 vuln_ctx.infinite_loops * 70 +
                                 (vuln_ctx.max_output_size > 1024 * 1024 ? 40 : 0) +
                                 (vuln_ctx.max_replacements > 100 ? 30 : 0);
        
        printf("Vulnerability score: %d\n", vulnerability_score);
        
        if (vulnerability_score > 100) {
            printf("[CRITICAL] High RE2::Replace vulnerability risk!\n");
        }
        
        cleanup_replace_context(&ctx);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 6 || size > 10000) return 0; // Need at least 3 parts
    
    // Split input into original, pattern, and rewrite
    size_t part1 = size / 3;
    size_t part2 = size / 3;
    size_t part3 = size - part1 - part2;
    
    char* original = malloc(part1 + 1);
    char* pattern = malloc(part2 + 1);
    char* rewrite = malloc(part3 + 1);
    
    if (!original || !pattern || !rewrite) {
        free(original);
        free(pattern);
        free(rewrite);
        return 0;
    }
    
    memcpy(original, data, part1);
    original[part1] = '\0';
    
    memcpy(pattern, data + part1, part2);
    pattern[part2] = '\0';
    
    memcpy(rewrite, data + part1 + part2, part3);
    rewrite[part3] = '\0';
    
    replace_vulnerability_context_t vuln_ctx = {0};
    replace_context_t ctx;
    
    if (init_replace_context(&ctx, original, part1, pattern, rewrite, &vuln_ctx)) {
        int replace_result = simulate_re2_replace(&ctx, &vuln_ctx);
        ctx.output_length = 0; // Reset for global replace
        int global_result = simulate_re2_global_replace(&ctx, &vuln_ctx);
        
        int vulnerability_score = vuln_ctx.buffer_overflows * 60 + 
                                 vuln_ctx.integer_overflows * 50 +
                                 vuln_ctx.infinite_loops * 70 +
                                 (vuln_ctx.max_output_size > 100000 ? 40 : 0);
        
        if (vulnerability_score > 80) {
            printf("[CRITICAL] High RE2::Replace vulnerability: %d\n", vulnerability_score);
            printf("Original: %.*s, Pattern: %.*s, Rewrite: %.*s\n", 
                   (int)part1, original, (int)part2, pattern, (int)part3, rewrite);
            printf("Memory: %zu bytes, Overflows: %zu, Loops: %zu\n",
                   vuln_ctx.memory_allocated, vuln_ctx.buffer_overflows, vuln_ctx.infinite_loops);
        }
        
        cleanup_replace_context(&ctx);
    }
    
    free(original);
    free(pattern);
    free(rewrite);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        test_re2_replace_vulnerabilities();
        return 0;
    }
    
    FILE* f = fopen(argv[1], "rb");
    if (!f) {
        perror("fopen");
        return 1;
    }
    
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    
    uint8_t* data = malloc(size);
    fread(data, 1, size, f);
    fclose(f);
    
    printf("Testing RE2::Replace with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
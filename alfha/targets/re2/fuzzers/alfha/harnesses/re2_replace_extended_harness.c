#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

// RE2::Replace vulnerability context
typedef struct {
    size_t buffer_overflow_attempts;
    size_t integer_overflow_attempts;
    size_t replacement_injection_attacks;
    size_t memory_exhaustion_attempts;
    size_t malformed_pattern_injections;
    size_t excessive_replacement_expansions;
    size_t backreference_injection_attempts;
    size_t format_string_injection_attempts;
} replace_vuln_context_t;

// Simulated match structure
typedef struct {
    int start;
    int end;
    char* submatch;
} match_t;

// Simulated replacement context
typedef struct {
    char* input_text;
    size_t input_len;
    char* pattern;
    size_t pattern_len;
    char* replacement;
    size_t replacement_len;
    char* output_buffer;
    size_t output_capacity;
    size_t output_len;
    match_t matches[32];  // Support up to 32 capture groups
    int match_count;
} replace_context_t;

// Create replacement context with bounds checking
replace_context_t* create_replace_context(const char* input, size_t input_len,
                                        const char* pattern, size_t pattern_len,
                                        const char* replacement, size_t replacement_len,
                                        replace_vuln_context_t* vuln_ctx) {
    if (!input || !pattern || !replacement) {
        vuln_ctx->malformed_pattern_injections++;
        return NULL;
    }
    
    replace_context_t* ctx = calloc(1, sizeof(replace_context_t));
    if (!ctx) {
        vuln_ctx->memory_exhaustion_attempts++;
        return NULL;
    }
    
    // Copy input with bounds checking
    ctx->input_text = malloc(input_len + 1);
    if (!ctx->input_text) {
        vuln_ctx->memory_exhaustion_attempts++;
        free(ctx);
        return NULL;
    }
    memcpy(ctx->input_text, input, input_len);
    ctx->input_text[input_len] = '\0';
    ctx->input_len = input_len;
    
    // Copy pattern
    ctx->pattern = malloc(pattern_len + 1);
    if (!ctx->pattern) {
        vuln_ctx->memory_exhaustion_attempts++;
        free(ctx->input_text);
        free(ctx);
        return NULL;
    }
    memcpy(ctx->pattern, pattern, pattern_len);
    ctx->pattern[pattern_len] = '\0';
    ctx->pattern_len = pattern_len;
    
    // Copy replacement
    ctx->replacement = malloc(replacement_len + 1);
    if (!ctx->replacement) {
        vuln_ctx->memory_exhaustion_attempts++;
        free(ctx->input_text);
        free(ctx->pattern);
        free(ctx);
        return NULL;
    }
    memcpy(ctx->replacement, replacement, replacement_len);
    ctx->replacement[replacement_len] = '\0';
    ctx->replacement_len = replacement_len;
    
    // Estimate output buffer size - this is where vulnerabilities can occur
    size_t estimated_size = input_len + (replacement_len * 10);  // Conservative estimate
    
    // Check for potential integer overflow
    if (estimated_size < input_len || estimated_size < replacement_len) {
        vuln_ctx->integer_overflow_attempts++;
        estimated_size = 65536;  // Fallback size
    }
    
    // Detect excessive buffer allocations
    if (estimated_size > 100 * 1024 * 1024) {  // 100MB threshold
        vuln_ctx->excessive_replacement_expansions++;
        estimated_size = 100 * 1024 * 1024;
    }
    
    ctx->output_buffer = malloc(estimated_size);
    if (!ctx->output_buffer) {
        vuln_ctx->memory_exhaustion_attempts++;
        free(ctx->input_text);
        free(ctx->pattern);
        free(ctx->replacement);
        free(ctx);
        return NULL;
    }
    
    ctx->output_capacity = estimated_size;
    ctx->output_len = 0;
    ctx->match_count = 0;
    
    return ctx;
}

// Simulate pattern matching with vulnerability detection
int simulate_pattern_match(replace_context_t* ctx, replace_vuln_context_t* vuln_ctx) {
    if (!ctx || !ctx->input_text || !ctx->pattern) {
        vuln_ctx->malformed_pattern_injections++;
        return 0;
    }
    
    // Simple pattern matching simulation
    const char* input = ctx->input_text;
    const char* pattern = ctx->pattern;
    int matches_found = 0;
    
    // Check for dangerous pattern constructs
    if (strstr(pattern, ".*.*") || strstr(pattern, ".+.+")) {
        vuln_ctx->malformed_pattern_injections++;
    }
    
    // Simulate finding matches in the input text
    for (size_t i = 0; i < ctx->input_len && matches_found < 32; i++) {
        // Simple substring match for simulation
        if (strncmp(input + i, pattern, ctx->pattern_len) == 0) {
            if (matches_found < 32) {
                ctx->matches[matches_found].start = i;
                ctx->matches[matches_found].end = i + ctx->pattern_len;
                ctx->matches[matches_found].submatch = malloc(ctx->pattern_len + 1);
                
                if (ctx->matches[matches_found].submatch) {
                    memcpy(ctx->matches[matches_found].submatch, input + i, ctx->pattern_len);
                    ctx->matches[matches_found].submatch[ctx->pattern_len] = '\0';
                }
                
                matches_found++;
            }
        }
        
        // Simulate capture group matches (simplified)
        if (pattern[0] == '(' && matches_found < 31) {
            // Find potential capture groups
            for (size_t j = 1; j < ctx->pattern_len - 1; j++) {
                if (pattern[j] == ')') {
                    if (i + j <= ctx->input_len) {
                        ctx->matches[matches_found].start = i;
                        ctx->matches[matches_found].end = i + j;
                        ctx->matches[matches_found].submatch = malloc(j + 1);
                        
                        if (ctx->matches[matches_found].submatch) {
                            memcpy(ctx->matches[matches_found].submatch, input + i, j);
                            ctx->matches[matches_found].submatch[j] = '\0';
                        }
                        
                        matches_found++;
                    }
                    break;
                }
            }
        }
    }
    
    ctx->match_count = matches_found;
    return matches_found;
}

// Simulate replacement processing with vulnerability detection
int process_replacement_string(replace_context_t* ctx, replace_vuln_context_t* vuln_ctx) {
    if (!ctx || !ctx->replacement || !ctx->output_buffer) {
        vuln_ctx->malformed_pattern_injections++;
        return -1;
    }
    
    const char* replacement = ctx->replacement;
    char* output = ctx->output_buffer;
    size_t output_pos = 0;
    
    for (size_t i = 0; i < ctx->replacement_len; i++) {
        // Check for buffer overflow before writing
        if (output_pos >= ctx->output_capacity - 1) {
            vuln_ctx->buffer_overflow_attempts++;
            break;
        }
        
        if (replacement[i] == '\\' && i + 1 < ctx->replacement_len) {
            char next_char = replacement[i + 1];
            
            switch (next_char) {
                case '0': case '1': case '2': case '3': case '4':
                case '5': case '6': case '7': case '8': case '9': {
                    // Backreference injection
                    int group_num = next_char - '0';
                    
                    if (group_num >= ctx->match_count) {
                        vuln_ctx->backreference_injection_attempts++;
                    } else if (group_num >= 0 && group_num < 32 && ctx->matches[group_num].submatch) {
                        // Copy the backreference
                        char* submatch = ctx->matches[group_num].submatch;
                        size_t submatch_len = strlen(submatch);
                        
                        // Check for buffer overflow
                        if (output_pos + submatch_len >= ctx->output_capacity) {
                            vuln_ctx->buffer_overflow_attempts++;
                            submatch_len = ctx->output_capacity - output_pos - 1;
                        }
                        
                        // Check for excessive expansion
                        if (submatch_len > 10000) {
                            vuln_ctx->excessive_replacement_expansions++;
                            submatch_len = 10000;
                        }
                        
                        memcpy(output + output_pos, submatch, submatch_len);
                        output_pos += submatch_len;
                    }
                    
                    i++;  // Skip the digit
                    break;
                }
                
                case 'n':
                    if (output_pos < ctx->output_capacity - 1) {
                        output[output_pos++] = '\n';
                    }
                    i++;
                    break;
                    
                case 't':
                    if (output_pos < ctx->output_capacity - 1) {
                        output[output_pos++] = '\t';
                    }
                    i++;
                    break;
                    
                case 'r':
                    if (output_pos < ctx->output_capacity - 1) {
                        output[output_pos++] = '\r';
                    }
                    i++;
                    break;
                    
                case '\\':
                    if (output_pos < ctx->output_capacity - 1) {
                        output[output_pos++] = '\\';
                    }
                    i++;
                    break;
                    
                default:
                    // Unknown escape sequence
                    if (output_pos < ctx->output_capacity - 1) {
                        output[output_pos++] = replacement[i];
                    }
                    break;
            }
        } else if (replacement[i] == '$' && i + 1 < ctx->replacement_len) {
            // Dollar-style backreferences
            char next_char = replacement[i + 1];
            
            if (next_char >= '0' && next_char <= '9') {
                int group_num = next_char - '0';
                vuln_ctx->backreference_injection_attempts++;
                
                if (group_num < ctx->match_count && group_num >= 0 && group_num < 32 && ctx->matches[group_num].submatch) {
                    char* submatch = ctx->matches[group_num].submatch;
                    size_t submatch_len = strlen(submatch);
                    
                    if (output_pos + submatch_len >= ctx->output_capacity) {
                        vuln_ctx->buffer_overflow_attempts++;
                        submatch_len = ctx->output_capacity - output_pos - 1;
                    }
                    
                    memcpy(output + output_pos, submatch, submatch_len);
                    output_pos += submatch_len;
                }
                
                i++;  // Skip the digit
            } else if (next_char == '&') {
                // $& represents the whole match
                if (ctx->match_count > 0 && ctx->matches[0].submatch) {
                    char* submatch = ctx->matches[0].submatch;
                    size_t submatch_len = strlen(submatch);
                    
                    if (output_pos + submatch_len >= ctx->output_capacity) {
                        vuln_ctx->buffer_overflow_attempts++;
                        submatch_len = ctx->output_capacity - output_pos - 1;
                    }
                    
                    memcpy(output + output_pos, submatch, submatch_len);
                    output_pos += submatch_len;
                }
                i++;
            } else {
                // Just copy the dollar sign
                if (output_pos < ctx->output_capacity - 1) {
                    output[output_pos++] = '$';
                }
            }
        } else if (replacement[i] == '%' && i + 1 < ctx->replacement_len) {
            // Format string injection detection
            char next_char = replacement[i + 1];
            if (next_char == 's' || next_char == 'd' || next_char == 'x' || next_char == 'p') {
                vuln_ctx->format_string_injection_attempts++;
            }
            
            // Copy both characters
            if (output_pos < ctx->output_capacity - 2) {
                output[output_pos++] = replacement[i];
                output[output_pos++] = next_char;
            }
            i++;
        } else {
            // Regular character
            if (output_pos < ctx->output_capacity - 1) {
                output[output_pos++] = replacement[i];
            }
        }
    }
    
    if (output_pos < ctx->output_capacity) {
        output[output_pos] = '\0';
    }
    
    ctx->output_len = output_pos;
    return 0;
}

// Simulate full replacement operation
int simulate_re2_replace(const char* input, size_t input_len,
                        const char* pattern, size_t pattern_len,
                        const char* replacement, size_t replacement_len,
                        replace_vuln_context_t* vuln_ctx) {
    replace_context_t* ctx = create_replace_context(input, input_len, pattern, pattern_len, replacement, replacement_len, vuln_ctx);
    if (!ctx) {
        return -1;
    }
    
    // Find matches
    int matches = simulate_pattern_match(ctx, vuln_ctx);
    
    if (matches > 0) {
        // Process replacement string
        process_replacement_string(ctx, vuln_ctx);
        
        // Check for suspicious expansion ratios
        if (ctx->output_len > ctx->input_len * 100) {
            vuln_ctx->excessive_replacement_expansions++;
        }
    }
    
    // Cleanup
    for (int i = 0; i < ctx->match_count; i++) {
        if (ctx->matches[i].submatch) {
            free(ctx->matches[i].submatch);
        }
    }
    
    free(ctx->input_text);
    free(ctx->pattern);
    free(ctx->replacement);
    free(ctx->output_buffer);
    free(ctx);
    
    return matches;
}

// Test replacement vulnerabilities with various patterns
int test_replacement_vulnerabilities(const uint8_t* data, size_t size, replace_vuln_context_t* vuln_ctx) {
    if (!data || size < 6) return 0;
    
    int tests_run = 0;
    
    // Test 1: Dangerous replacement patterns
    const char* evil_replacements[] = {
        "\\0\\1\\2\\3\\4\\5\\6\\7\\8\\9",  // Excessive backreferences
        "$0$1$2$3$4$5$6$7$8$9",          // Dollar backreferences
        "\\1\\1\\1\\1\\1\\1\\1\\1\\1\\1",   // Repeated backreferences
        "%s%s%s%s%s",                     // Format string injection
        "\\n\\n\\n\\n\\n\\n\\n\\n",        // Many newlines
        "AAAA",                           // Simple replacement (control)
        "\\1AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", // Backreference + long string
        "$&$&$&$&$&$&$&$&$&$&",            // Repeated full match
    };
    
    const char* test_patterns[] = {
        "(.*)",
        "(.+)",
        "(a+)",
        "(.*)(.*)",
        "([a-z]+)",
        "a",
        "(a)(b)(c)",
        "\\w+"
    };
    
    // Use input data as text
    char* test_input = malloc(size + 1);
    if (!test_input) return 0;
    
    // Make input printable for testing
    for (size_t i = 0; i < size; i++) {
        test_input[i] = (data[i] % 94) + 33;  // Printable ASCII
        if (test_input[i] == '"' || test_input[i] == '\\') {
            test_input[i] = 'a';  // Avoid escape issues
        }
    }
    test_input[size] = '\0';
    
    // Test with evil replacement patterns
    for (size_t i = 0; i < sizeof(evil_replacements)/sizeof(char*); i++) {
        for (size_t j = 0; j < sizeof(test_patterns)/sizeof(char*); j++) {
            simulate_re2_replace(test_input, size,
                                test_patterns[j], strlen(test_patterns[j]),
                                evil_replacements[i], strlen(evil_replacements[i]),
                                vuln_ctx);
            tests_run++;
        }
    }
    
    free(test_input);
    
    // Test 2: Use input data as replacement pattern
    if (size > 10) {
        char* data_replacement = malloc(size + 1);
        if (data_replacement) {
            memcpy(data_replacement, data, size);
            data_replacement[size] = '\0';
            
            // Test with simple pattern
            simulate_re2_replace("test string", 11,
                                "(test)", 6,
                                data_replacement, size,
                                vuln_ctx);
            
            free(data_replacement);
            tests_run++;
        }
    }
    
    // Test 3: Construct replacement with many backreferences from data
    if (size > 5) {
        char constructed_replacement[1000];
        strcpy(constructed_replacement, "");
        
        for (size_t i = 0; i < size && i < 50; i++) {
            char backref[10];
            int ref_num = data[i] % 10;
            snprintf(backref, sizeof(backref), "\\%d", ref_num);
            if (strlen(constructed_replacement) + strlen(backref) < 990) {
                strcat(constructed_replacement, backref);
            }
        }
        
        simulate_re2_replace("abcdefghij", 10,
                            "(.)(.)(.)(.)(.)(.)(.)(.)(.)(.)", 30,
                            constructed_replacement, strlen(constructed_replacement),
                            vuln_ctx);
        tests_run++;
    }
    
    return tests_run;
}

// Test edge cases that could trigger buffer overflows
int test_replacement_edge_cases(replace_vuln_context_t* vuln_ctx) {
    int tests_run = 0;
    
    // Test 1: Empty strings
    simulate_re2_replace("", 0, "", 0, "", 0, vuln_ctx);
    tests_run++;
    
    // Test 2: Very long replacement string
    char* long_replacement = malloc(100000);
    if (long_replacement) {
        memset(long_replacement, 'A', 99999);
        long_replacement[99999] = '\0';
        
        simulate_re2_replace("test", 4, "test", 4, long_replacement, 99999, vuln_ctx);
        
        free(long_replacement);
    }
    tests_run++;
    
    // Test 3: Replacement with invalid backreferences
    simulate_re2_replace("test", 4, "(test)", 6, "\\99\\88\\77", 9, vuln_ctx);
    tests_run++;
    
    // Test 4: Nested replacement patterns
    simulate_re2_replace("test", 4, "(.)", 3, "\\1\\1\\1\\1\\1", 10, vuln_ctx);
    tests_run++;
    
    return tests_run;
}

// Main test function
int test_re2_replace_vulnerability(const uint8_t* data, size_t size, replace_vuln_context_t* vuln_ctx) {
    if (!data || size < 1) return 0;
    
    int total_tests = 0;
    
    // Test replacement vulnerabilities
    total_tests += test_replacement_vulnerabilities(data, size, vuln_ctx);
    
    // Test edge cases
    total_tests += test_replacement_edge_cases(vuln_ctx);
    
    return total_tests;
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
    
    replace_vuln_context_t vuln_ctx = {0};
    
    // Run tests with different data slices
    for (int i = 0; i < 15 && i * 64 < size; i++) {
        test_re2_replace_vulnerability(data + i * 64, 
                                     (size - i * 64) < 512 ? (size - i * 64) : 512, 
                                     &vuln_ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += vuln_ctx.buffer_overflow_attempts * 100;
    vulnerability_score += vuln_ctx.integer_overflow_attempts * 95;
    vulnerability_score += vuln_ctx.replacement_injection_attacks * 90;
    vulnerability_score += vuln_ctx.memory_exhaustion_attempts * 85;
    vulnerability_score += vuln_ctx.malformed_pattern_injections * 75;
    vulnerability_score += vuln_ctx.excessive_replacement_expansions * 80;
    vulnerability_score += vuln_ctx.backreference_injection_attempts * 85;
    vulnerability_score += vuln_ctx.format_string_injection_attempts * 95;
    
    printf("RE2 Replace Vulnerability Analysis:\n");
    printf("Buffer overflow attempts: %zu (Score: +%zu)\n", vuln_ctx.buffer_overflow_attempts, vuln_ctx.buffer_overflow_attempts * 100);
    printf("Integer overflow attempts: %zu (Score: +%zu)\n", vuln_ctx.integer_overflow_attempts, vuln_ctx.integer_overflow_attempts * 95);
    printf("Replacement injection attacks: %zu (Score: +%zu)\n", vuln_ctx.replacement_injection_attacks, vuln_ctx.replacement_injection_attacks * 90);
    printf("Memory exhaustion attempts: %zu (Score: +%zu)\n", vuln_ctx.memory_exhaustion_attempts, vuln_ctx.memory_exhaustion_attempts * 85);
    printf("Malformed pattern injections: %zu (Score: +%zu)\n", vuln_ctx.malformed_pattern_injections, vuln_ctx.malformed_pattern_injections * 75);
    printf("Excessive replacement expansions: %zu (Score: +%zu)\n", vuln_ctx.excessive_replacement_expansions, vuln_ctx.excessive_replacement_expansions * 80);
    printf("Backreference injection attempts: %zu (Score: +%zu)\n", vuln_ctx.backreference_injection_attempts, vuln_ctx.backreference_injection_attempts * 85);
    printf("Format string injection attempts: %zu (Score: +%zu)\n", vuln_ctx.format_string_injection_attempts, vuln_ctx.format_string_injection_attempts * 95);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 300) ? 1 : 0;
}
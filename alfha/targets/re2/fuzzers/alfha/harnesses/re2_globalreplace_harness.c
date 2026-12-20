#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

typedef struct {
    char* data;
    size_t size;
    size_t capacity;
    int ref_count;
} string_t;

typedef struct {
    char* pattern;
    char* replacement;
    size_t max_matches;
    size_t text_len;
    int encoding;
} global_replace_params_t;

typedef struct {
    size_t buffer_overflows;
    size_t integer_overflows;
    size_t infinite_loops;
    size_t memory_exhaustion;
    size_t excessive_allocations;
} vulnerability_context_t;

string_t* string_new(size_t capacity) {
    string_t* s = malloc(sizeof(string_t));
    if (!s) return NULL;
    
    s->capacity = capacity;
    s->size = 0;
    s->ref_count = 1;
    s->data = malloc(capacity + 1);
    if (!s->data) {
        free(s);
        return NULL;
    }
    s->data[0] = '\0';
    return s;
}

void string_free(string_t* s) {
    if (s && --s->ref_count == 0) {
        free(s->data);
        free(s);
    }
}

int string_append(string_t* s, const char* data, size_t len, vulnerability_context_t* ctx) {
    if (!s || !data) return 0;
    
    // Check for integer overflow
    if (s->size > SIZE_MAX - len) {
        ctx->integer_overflows++;
        return 0;
    }
    
    size_t new_size = s->size + len;
    
    // Check for excessive size (potential DoS)
    if (new_size > 100 * 1024 * 1024) {  // 100MB limit
        ctx->memory_exhaustion++;
        return 0;
    }
    
    if (new_size >= s->capacity) {
        // Check for capacity overflow
        size_t new_capacity = s->capacity * 2;
        if (new_capacity < new_size) new_capacity = new_size + 1;
        
        if (new_capacity > SIZE_MAX / 2) {
            ctx->buffer_overflows++;
            return 0;
        }
        
        char* new_data = realloc(s->data, new_capacity + 1);
        if (!new_data) {
            ctx->excessive_allocations++;
            return 0;
        }
        
        s->data = new_data;
        s->capacity = new_capacity;
    }
    
    memcpy(s->data + s->size, data, len);
    s->size = new_size;
    s->data[s->size] = '\0';
    return 1;
}

// Simulate UTF-8 character decoding for boundary detection
int decode_utf8_char(const char* p, const char* end, int* char_len) {
    if (p >= end) return 0;
    
    unsigned char c = *p;
    if (c < 0x80) {
        *char_len = 1;
        return c;
    } else if ((c & 0xE0) == 0xC0) {
        *char_len = 2;
        return c;
    } else if ((c & 0xF0) == 0xE0) {
        *char_len = 3;
        return c;
    } else if ((c & 0xF8) == 0xF0) {
        *char_len = 4;
        return c;
    }
    
    *char_len = 1;  // Invalid UTF-8, treat as single byte
    return 0xFFFD;  // Unicode replacement character
}

// Simulated regex matching that finds patterns
typedef struct {
    size_t start;
    size_t end;
    char* groups[16];  // Captured groups
    size_t group_count;
} match_result_t;

int find_pattern_match(const char* text, size_t text_len, size_t start_pos, 
                      const char* pattern, match_result_t* match, 
                      vulnerability_context_t* ctx) {
    if (!text || !pattern || !match || start_pos >= text_len) return 0;
    
    // Simulate various pattern matching scenarios
    size_t pattern_len = strlen(pattern);
    
    // Look for the pattern starting from start_pos
    for (size_t i = start_pos; i <= text_len - pattern_len; i++) {
        if (strncmp(text + i, pattern, pattern_len) == 0) {
            match->start = i;
            match->end = i + pattern_len;
            match->group_count = 0;
            return 1;
        }
    }
    
    // Simulate complex patterns that might cause issues
    if (strstr(pattern, "*") || strstr(pattern, "+") || strstr(pattern, "?")) {
        // Greedy quantifiers - simulate potential for catastrophic backtracking
        if (strlen(pattern) > 50) {
            ctx->infinite_loops++;
            return 0;
        }
        
        // Simulate finding an empty match (edge case)
        if (strstr(pattern, "*") && start_pos < text_len) {
            match->start = start_pos;
            match->end = start_pos;  // Empty match
            match->group_count = 0;
            return 1;
        }
    }
    
    return 0;
}

int expand_replacement(const char* replacement, match_result_t* match, 
                      const char* text, string_t* result, 
                      vulnerability_context_t* ctx) {
    if (!replacement || !result) return 0;
    
    size_t repl_len = strlen(replacement);
    const char* p = replacement;
    const char* end = p + repl_len;
    
    while (p < end) {
        if (*p == '\\' && p + 1 < end) {
            char next = *(p + 1);
            if (next >= '0' && next <= '9') {
                // Backreference
                int group_num = next - '0';
                if (group_num < match->group_count && match->groups[group_num]) {
                    size_t group_len = strlen(match->groups[group_num]);
                    
                    // Check for expansion bomb
                    if (group_len > 1024 * 1024) {  // 1MB group
                        ctx->buffer_overflows++;
                        return 0;
                    }
                    
                    if (!string_append(result, match->groups[group_num], group_len, ctx)) {
                        return 0;
                    }
                } else {
                    // Invalid backreference - append literally
                    if (!string_append(result, p, 2, ctx)) return 0;
                }
                p += 2;
            } else {
                // Escaped character
                if (!string_append(result, p + 1, 1, ctx)) return 0;
                p += 2;
            }
        } else {
            // Regular character
            if (!string_append(result, p, 1, ctx)) return 0;
            p++;
        }
    }
    
    return 1;
}

int simulate_global_replace(const char* text, size_t text_len, const char* pattern,
                           const char* replacement, string_t* result, 
                           int max_global_replace_count, 
                           vulnerability_context_t* ctx) {
    if (!text || !pattern || !replacement || !result) return 0;
    
    size_t pos = 0;
    size_t last_match_end = 0;
    int match_count = 0;
    int iteration_count = 0;
    const int max_iterations = 100000;  // Prevent infinite loops
    
    while (pos <= text_len && iteration_count < max_iterations) {
        iteration_count++;
        
        // Check global replace count limit
        if (max_global_replace_count != -1 && match_count >= max_global_replace_count) {
            break;
        }
        
        match_result_t match;
        if (!find_pattern_match(text, text_len, pos, pattern, &match, ctx)) {
            break;
        }
        
        // Copy text before match
        if (match.start > pos) {
            if (!string_append(result, text + pos, match.start - pos, ctx)) {
                return 0;
            }
        }
        
        // Handle empty match at same position as last match
        if (match.start == last_match_end && match.start == match.end) {
            // Skip ahead to avoid infinite loop on empty matches
            if (pos < text_len) {
                int char_len;
                decode_utf8_char(text + pos, text + text_len, &char_len);
                if (!string_append(result, text + pos, char_len, ctx)) {
                    return 0;
                }
                pos += char_len;
            } else {
                pos++;
            }
            continue;
        }
        
        // Expand replacement
        if (!expand_replacement(replacement, &match, text, result, ctx)) {
            return 0;
        }
        
        pos = match.end;
        last_match_end = match.end;
        match_count++;
        
        // Detect potential infinite loop
        if (match.start == match.end && pos == match.start) {
            if (pos < text_len) {
                pos++;
            } else {
                break;
            }
        }
    }
    
    if (iteration_count >= max_iterations) {
        ctx->infinite_loops++;
        return 0;
    }
    
    // Copy remaining text
    if (pos < text_len) {
        if (!string_append(result, text + pos, text_len - pos, ctx)) {
            return 0;
        }
    }
    
    return match_count;
}

int test_global_replace_vulnerability(const uint8_t* data, size_t size, 
                                     vulnerability_context_t* ctx) {
    if (!data || size < 10) return 0;
    
    // Parse input
    size_t text_len = data[0];
    size_t pattern_len = data[1] % 32 + 1;  // 1-32 chars
    size_t replacement_len = data[2] % 32 + 1;  // 1-32 chars
    int max_replace_count = (int8_t)data[3];  // Can be negative for unlimited
    
    if (size < 4 + text_len + pattern_len + replacement_len) {
        return 0;
    }
    
    // Extract components
    char* text = malloc(text_len + 1);
    char* pattern = malloc(pattern_len + 1);
    char* replacement = malloc(replacement_len + 1);
    
    if (!text || !pattern || !replacement) {
        free(text);
        free(pattern);
        free(replacement);
        return 0;
    }
    
    memcpy(text, data + 4, text_len);
    text[text_len] = '\0';
    
    memcpy(pattern, data + 4 + text_len, pattern_len);
    pattern[pattern_len] = '\0';
    
    memcpy(replacement, data + 4 + text_len + pattern_len, replacement_len);
    replacement[replacement_len] = '\0';
    
    // Create result string
    string_t* result = string_new(text_len * 2 + 256);
    if (!result) {
        free(text);
        free(pattern);
        free(replacement);
        return 0;
    }
    
    // Test global replacement
    int replace_count = simulate_global_replace(text, text_len, pattern, 
                                               replacement, result, 
                                               max_replace_count, ctx);
    
    // Cleanup
    string_free(result);
    free(text);
    free(pattern);
    free(replacement);
    
    return replace_count >= 0;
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
        test_global_replace_vulnerability(data + i * 16, 
                                        (size - i * 16) < 1024 ? (size - i * 16) : 1024, 
                                        &ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += ctx.buffer_overflows * 90;
    vulnerability_score += ctx.integer_overflows * 80;
    vulnerability_score += ctx.infinite_loops * 70;
    vulnerability_score += ctx.memory_exhaustion * 85;
    vulnerability_score += ctx.excessive_allocations * 60;
    
    printf("GlobalReplace Vulnerability Analysis:\n");
    printf("Buffer overflows: %zu (Score: +%zu)\n", ctx.buffer_overflows, ctx.buffer_overflows * 90);
    printf("Integer overflows: %zu (Score: +%zu)\n", ctx.integer_overflows, ctx.integer_overflows * 80);
    printf("Infinite loops: %zu (Score: +%zu)\n", ctx.infinite_loops, ctx.infinite_loops * 70);
    printf("Memory exhaustion: %zu (Score: +%zu)\n", ctx.memory_exhaustion, ctx.memory_exhaustion * 85);
    printf("Excessive allocations: %zu (Score: +%zu)\n", ctx.excessive_allocations, ctx.excessive_allocations * 60);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 200) ? 1 : 0;
}
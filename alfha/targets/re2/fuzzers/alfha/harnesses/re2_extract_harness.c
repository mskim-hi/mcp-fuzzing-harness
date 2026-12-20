#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

typedef struct {
    const char* data;
    size_t size;
} string_view_t;

typedef struct {
    char* data;
    size_t size;
    size_t capacity;
} string_t;

typedef struct {
    size_t buffer_overflows;
    size_t integer_overflows;
    size_t invalid_backreferences;
    size_t extraction_failures;
    size_t memory_exhaustion;
} vulnerability_context_t;

string_t* string_new(size_t capacity) {
    string_t* s = malloc(sizeof(string_t));
    if (!s) return NULL;
    
    s->capacity = capacity;
    s->size = 0;
    s->data = malloc(capacity + 1);
    if (!s->data) {
        free(s);
        return NULL;
    }
    s->data[0] = '\0';
    return s;
}

void string_free(string_t* s) {
    if (s) {
        free(s->data);
        free(s);
    }
}

void string_clear(string_t* s) {
    if (s) {
        s->size = 0;
        if (s->data) s->data[0] = '\0';
    }
}

int string_push_back(string_t* s, char c, vulnerability_context_t* ctx) {
    if (!s) return 0;
    
    // Check for overflow
    if (s->size >= s->capacity) {
        size_t new_capacity = s->capacity * 2 + 1;
        
        // Check for capacity overflow
        if (new_capacity < s->capacity || new_capacity > 10 * 1024 * 1024) {
            ctx->memory_exhaustion++;
            return 0;
        }
        
        char* new_data = realloc(s->data, new_capacity + 1);
        if (!new_data) {
            ctx->memory_exhaustion++;
            return 0;
        }
        
        s->data = new_data;
        s->capacity = new_capacity;
    }
    
    s->data[s->size] = c;
    s->size++;
    s->data[s->size] = '\0';
    return 1;
}

int string_append(string_t* s, const char* data, size_t len, vulnerability_context_t* ctx) {
    if (!s || !data) return 0;
    
    // Check for integer overflow
    if (s->size > SIZE_MAX - len) {
        ctx->integer_overflows++;
        return 0;
    }
    
    size_t new_size = s->size + len;
    
    // Check for excessive size
    if (new_size > 10 * 1024 * 1024) {  // 10MB limit
        ctx->memory_exhaustion++;
        return 0;
    }
    
    if (new_size >= s->capacity) {
        size_t new_capacity = s->capacity;
        while (new_capacity <= new_size) {
            if (new_capacity > SIZE_MAX / 2) {
                ctx->buffer_overflows++;
                return 0;
            }
            new_capacity *= 2;
        }
        
        char* new_data = realloc(s->data, new_capacity + 1);
        if (!new_data) {
            ctx->memory_exhaustion++;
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

// Simulate finding the maximum submatch number in rewrite pattern
int max_submatch(const char* rewrite, size_t len) {
    int max_num = -1;
    
    for (size_t i = 0; i < len; i++) {
        if (rewrite[i] == '\\' && i + 1 < len) {
            char next = rewrite[i + 1];
            if (next >= '0' && next <= '9') {
                int num = next - '0';
                if (num > max_num) max_num = num;
            }
        }
    }
    
    return max_num;
}

// Simulate regex matching to extract capture groups
typedef struct {
    string_view_t groups[32];  // Support up to 32 capture groups
    int group_count;
} match_result_t;

int simulate_match(const char* text, size_t text_len, const char* pattern,
                   match_result_t* result, vulnerability_context_t* ctx) {
    if (!text || !pattern || !result) return 0;
    
    // Initialize result
    memset(result, 0, sizeof(match_result_t));
    
    size_t pattern_len = strlen(pattern);
    
    // Simulate simple pattern matching
    for (size_t i = 0; i <= text_len - pattern_len; i++) {
        if (strncmp(text + i, pattern, pattern_len) == 0) {
            // Full match found
            result->groups[0].data = text + i;
            result->groups[0].size = pattern_len;
            result->group_count = 1;
            
            // Simulate capturing groups (parentheses)
            const char* p = pattern;
            int group_idx = 1;
            int paren_count = 0;
            
            while (*p && group_idx < 32) {
                if (*p == '(' && (p == pattern || *(p-1) != '\\')) {
                    paren_count++;
                    // Simple simulation: each group captures 1-3 characters
                    size_t group_start = i + (p - pattern);
                    size_t group_len = 1 + (paren_count % 3);
                    
                    if (group_start + group_len <= text_len) {
                        result->groups[group_idx].data = text + group_start;
                        result->groups[group_idx].size = group_len;
                        result->group_count = group_idx + 1;
                        group_idx++;
                    }
                }
                p++;
            }
            
            return 1;
        }
    }
    
    return 0;
}

int simulate_rewrite(string_t* out, const char* rewrite, size_t rewrite_len,
                    const match_result_t* match_result, int veclen,
                    vulnerability_context_t* ctx) {
    if (!out || !rewrite || !match_result) return 0;
    
    const char* s = rewrite;
    const char* end = s + rewrite_len;
    
    while (s < end) {
        if (*s != '\\') {
            if (!string_push_back(out, *s, ctx)) {
                return 0;
            }
            s++;
            continue;
        }
        
        s++;
        int c = (s < end) ? *s : -1;
        
        if (c >= '0' && c <= '9') {
            int n = (c - '0');
            
            // Check for invalid backreference
            if (n >= veclen || n >= match_result->group_count) {
                ctx->invalid_backreferences++;
                return 0;
            }
            
            // Check for valid group
            if (n < match_result->group_count && match_result->groups[n].data) {
                string_view_t group = match_result->groups[n];
                
                // Check for excessive group size
                if (group.size > 1024 * 1024) {  // 1MB group limit
                    ctx->buffer_overflows++;
                    return 0;
                }
                
                if (!string_append(out, group.data, group.size, ctx)) {
                    return 0;
                }
            }
            s++;
        } else if (c == '\\') {
            if (!string_push_back(out, '\\', ctx)) {
                return 0;
            }
            s++;
        } else {
            // Invalid escape sequence
            ctx->invalid_backreferences++;
            return 0;
        }
    }
    
    return 1;
}

int simulate_extract(const char* text, size_t text_len, const char* pattern,
                    const char* rewrite, string_t* out, vulnerability_context_t* ctx) {
    if (!text || !pattern || !rewrite || !out) return 0;
    
    // Calculate required vector length
    size_t rewrite_len = strlen(rewrite);
    int nvec = 1 + max_submatch(rewrite, rewrite_len);
    
    // Simulate number of capturing groups check
    int capturing_groups = 0;
    const char* p = pattern;
    while (*p) {
        if (*p == '(' && (p == pattern || *(p-1) != '\\')) {
            capturing_groups++;
        }
        p++;
    }
    
    if (nvec > 1 + capturing_groups) {
        ctx->invalid_backreferences++;
        return 0;
    }
    
    if (nvec > 32) {  // Simulate kVecSize limit
        ctx->buffer_overflows++;
        return 0;
    }
    
    // Perform pattern matching
    match_result_t match_result;
    if (!simulate_match(text, text_len, pattern, &match_result, ctx)) {
        ctx->extraction_failures++;
        return 0;
    }
    
    // Clear output string
    string_clear(out);
    
    // Perform rewrite
    return simulate_rewrite(out, rewrite, rewrite_len, &match_result, nvec, ctx);
}

int test_extract_vulnerability(const uint8_t* data, size_t size, 
                              vulnerability_context_t* ctx) {
    if (!data || size < 8) return 0;
    
    // Parse input
    size_t text_len = data[0];
    size_t pattern_len = data[1] % 32 + 1;  // 1-32 chars
    size_t rewrite_len = data[2] % 64 + 1;  // 1-64 chars
    
    if (size < 3 + text_len + pattern_len + rewrite_len) {
        return 0;
    }
    
    // Extract components
    char* text = malloc(text_len + 1);
    char* pattern = malloc(pattern_len + 1);
    char* rewrite = malloc(rewrite_len + 1);
    
    if (!text || !pattern || !rewrite) {
        free(text);
        free(pattern);
        free(rewrite);
        return 0;
    }
    
    memcpy(text, data + 3, text_len);
    text[text_len] = '\0';
    
    memcpy(pattern, data + 3 + text_len, pattern_len);
    pattern[pattern_len] = '\0';
    
    memcpy(rewrite, data + 3 + text_len + pattern_len, rewrite_len);
    rewrite[rewrite_len] = '\0';
    
    // Create output string
    string_t* out = string_new(256);
    if (!out) {
        free(text);
        free(pattern);
        free(rewrite);
        return 0;
    }
    
    // Test extraction
    int result = simulate_extract(text, text_len, pattern, rewrite, out, ctx);
    
    // Test edge cases
    if (result) {
        // Test with very large backreference numbers
        char bad_rewrite[] = "\\99999";
        string_clear(out);
        simulate_extract(text, text_len, pattern, bad_rewrite, out, ctx);
        
        // Test with nested escape sequences
        char nested_rewrite[] = "\\\\1\\\\2\\\\3";
        string_clear(out);
        simulate_extract(text, text_len, pattern, nested_rewrite, out, ctx);
        
        // Test with malformed escape sequences
        char malformed_rewrite[] = "\\a\\b\\c";
        string_clear(out);
        simulate_extract(text, text_len, pattern, malformed_rewrite, out, ctx);
    }
    
    // Cleanup
    string_free(out);
    free(text);
    free(pattern);
    free(rewrite);
    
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
        test_extract_vulnerability(data + i * 8, 
                                  (size - i * 8) < 512 ? (size - i * 8) : 512, 
                                  &ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += ctx.buffer_overflows * 90;
    vulnerability_score += ctx.integer_overflows * 80;
    vulnerability_score += ctx.invalid_backreferences * 70;
    vulnerability_score += ctx.extraction_failures * 30;
    vulnerability_score += ctx.memory_exhaustion * 85;
    
    printf("Extract Vulnerability Analysis:\n");
    printf("Buffer overflows: %zu (Score: +%zu)\n", ctx.buffer_overflows, ctx.buffer_overflows * 90);
    printf("Integer overflows: %zu (Score: +%zu)\n", ctx.integer_overflows, ctx.integer_overflows * 80);
    printf("Invalid backreferences: %zu (Score: +%zu)\n", ctx.invalid_backreferences, ctx.invalid_backreferences * 70);
    printf("Extraction failures: %zu (Score: +%zu)\n", ctx.extraction_failures, ctx.extraction_failures * 30);
    printf("Memory exhaustion: %zu (Score: +%zu)\n", ctx.memory_exhaustion, ctx.memory_exhaustion * 85);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 200) ? 1 : 0;
}
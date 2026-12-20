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
    size_t invalid_substitutions;
    size_t memory_exhaustion;
    size_t expansion_attacks;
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

int string_push_back(string_t* s, char c, vulnerability_context_t* ctx) {
    if (!s) return 0;
    
    // Check for overflow
    if (s->size >= s->capacity) {
        size_t new_capacity = s->capacity * 2 + 1;
        
        // Check for capacity overflow and DoS
        if (new_capacity < s->capacity || new_capacity > 50 * 1024 * 1024) {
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
    
    // Check for excessive size (expansion attack detection)
    if (new_size > 20 * 1024 * 1024) {  // 20MB limit
        ctx->expansion_attacks++;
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

// Simulate character classification
int ascii_isdigit(int c) {
    return (c >= '0' && c <= '9');
}

// Simulate RE2::Rewrite functionality
int simulate_rewrite(string_t* out, const char* rewrite, size_t rewrite_len,
                    const string_view_t* vec, int veclen, int log_errors,
                    vulnerability_context_t* ctx) {
    if (!out || !rewrite || !vec) return 0;
    
    const char* s = rewrite;
    const char* end = s + rewrite_len;
    size_t initial_size = out->size;
    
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
        
        if (ascii_isdigit(c)) {
            int n = (c - '0');
            
            // Check for invalid substitution
            if (n >= veclen) {
                if (log_errors) {
                    ctx->invalid_substitutions++;
                }
                return 0;
            }
            
            string_view_t snip = vec[n];
            
            // Check for valid capture group
            if (snip.data && snip.size > 0) {
                // Check for potential expansion bomb
                if (snip.size > 5 * 1024 * 1024) {  // 5MB single group limit
                    ctx->expansion_attacks++;
                    return 0;
                }
                
                // Detect repetitive expansion pattern (potential DoS)
                size_t expansion_ratio = (out->size - initial_size + snip.size) / (s - rewrite + 1);
                if (expansion_ratio > 10000) {  // 10,000x expansion
                    ctx->expansion_attacks++;
                    return 0;
                }
                
                if (!string_append(out, snip.data, snip.size, ctx)) {
                    return 0;
                }
            }
        } else if (c == '\\') {
            if (!string_push_back(out, '\\', ctx)) {
                return 0;
            }
        } else {
            // Invalid rewrite pattern
            if (log_errors) {
                ctx->invalid_substitutions++;
            }
            return 0;
        }
        s++;
    }
    
    return 1;
}

// Create test capture groups with various sizes
void create_test_capture_groups(string_view_t* vec, int veclen, const uint8_t* data, 
                               size_t data_size, vulnerability_context_t* ctx) {
    if (!vec || !data) return;
    
    // Initialize with empty groups
    for (int i = 0; i < veclen; i++) {
        vec[i].data = NULL;
        vec[i].size = 0;
    }
    
    if (data_size < veclen) return;
    
    // Create groups of varying sizes based on input data
    for (int i = 0; i < veclen && i < data_size; i++) {
        size_t group_size = data[i] % 256;  // 0-255 bytes per group
        
        if (i * 256 + group_size < data_size) {
            vec[i].data = (const char*)(data + i * 256);
            vec[i].size = group_size;
            
            // Create some potentially large groups for testing
            if (data[i] > 240) {  // ~6% chance
                vec[i].size = (data[i] % 32) * 1024;  // Up to 31KB
                if (vec[i].size > data_size - i * 256) {
                    vec[i].size = data_size - i * 256;
                }
            }
        }
    }
}

int test_rewrite_vulnerability(const uint8_t* data, size_t size, 
                              vulnerability_context_t* ctx) {
    if (!data || size < 4) return 0;
    
    // Parse input
    size_t rewrite_len = data[0] % 128 + 1;  // 1-128 chars
    int veclen = (data[1] % 16) + 1;  // 1-16 capture groups
    int log_errors = data[2] % 2;
    
    if (size < 3 + rewrite_len) {
        return 0;
    }
    
    // Extract rewrite pattern
    char* rewrite = malloc(rewrite_len + 1);
    if (!rewrite) return 0;
    
    memcpy(rewrite, data + 3, rewrite_len);
    rewrite[rewrite_len] = '\0';
    
    // Create capture groups vector
    string_view_t* vec = malloc(veclen * sizeof(string_view_t));
    if (!vec) {
        free(rewrite);
        return 0;
    }
    
    create_test_capture_groups(vec, veclen, data + 3 + rewrite_len, 
                              size - 3 - rewrite_len, ctx);
    
    // Create output string
    string_t* out = string_new(512);
    if (!out) {
        free(vec);
        free(rewrite);
        return 0;
    }
    
    // Test rewrite operation
    int result = simulate_rewrite(out, rewrite, rewrite_len, vec, veclen, log_errors, ctx);
    
    // Test edge cases
    if (result) {
        // Test with invalid backreferences
        char bad_rewrite1[] = "\\9\\8\\7";
        string_t* out2 = string_new(256);
        if (out2) {
            simulate_rewrite(out2, bad_rewrite1, strlen(bad_rewrite1), vec, veclen, 1, ctx);
            string_free(out2);
        }
        
        // Test with nested escapes
        char bad_rewrite2[] = "\\\\\\1\\\\\\2";
        string_t* out3 = string_new(256);
        if (out3) {
            simulate_rewrite(out3, bad_rewrite2, strlen(bad_rewrite2), vec, veclen, 1, ctx);
            string_free(out3);
        }
        
        // Test with invalid escape sequences
        char bad_rewrite3[] = "\\a\\b\\c\\x";
        string_t* out4 = string_new(256);
        if (out4) {
            simulate_rewrite(out4, bad_rewrite3, strlen(bad_rewrite3), vec, veclen, 1, ctx);
            string_free(out4);
        }
        
        // Test with high backreference numbers
        char bad_rewrite4[] = "\\0\\1\\2\\3\\4\\5\\6\\7\\8\\9";
        string_t* out5 = string_new(256);
        if (out5) {
            simulate_rewrite(out5, bad_rewrite4, strlen(bad_rewrite4), vec, veclen, 1, ctx);
            string_free(out5);
        }
    }
    
    // Cleanup
    string_free(out);
    free(vec);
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
    for (int i = 0; i < 150 && i * 16 < size; i++) {
        test_rewrite_vulnerability(data + i * 16, 
                                  (size - i * 16) < 1024 ? (size - i * 16) : 1024, 
                                  &ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += ctx.buffer_overflows * 95;
    vulnerability_score += ctx.integer_overflows * 80;
    vulnerability_score += ctx.invalid_substitutions * 60;
    vulnerability_score += ctx.memory_exhaustion * 85;
    vulnerability_score += ctx.expansion_attacks * 90;
    
    printf("Rewrite Vulnerability Analysis:\n");
    printf("Buffer overflows: %zu (Score: +%zu)\n", ctx.buffer_overflows, ctx.buffer_overflows * 95);
    printf("Integer overflows: %zu (Score: +%zu)\n", ctx.integer_overflows, ctx.integer_overflows * 80);
    printf("Invalid substitutions: %zu (Score: +%zu)\n", ctx.invalid_substitutions, ctx.invalid_substitutions * 60);
    printf("Memory exhaustion: %zu (Score: +%zu)\n", ctx.memory_exhaustion, ctx.memory_exhaustion * 85);
    printf("Expansion attacks: %zu (Score: +%zu)\n", ctx.expansion_attacks, ctx.expansion_attacks * 90);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 200) ? 1 : 0;
}
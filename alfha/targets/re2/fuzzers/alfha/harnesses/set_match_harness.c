#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

typedef struct {
    char** patterns;
    int pattern_count;
    int* pattern_indices;
    int size;
    int compiled;
    int max_patterns;
} set_t;

typedef struct {
    int* data;
    size_t size;
    size_t capacity;
} sparse_set_t;

typedef struct {
    int* data;
    size_t size;
    size_t capacity;
} vector_int_t;

typedef struct {
    size_t algorithmic_complexity;
    size_t memory_exhaustion;
    size_t dfa_failures;
    size_t compilation_failures;
    size_t excessive_matches;
} vulnerability_context_t;

set_t* set_new(int max_patterns) {
    set_t* s = malloc(sizeof(set_t));
    if (!s) return NULL;
    
    s->max_patterns = max_patterns;
    s->patterns = malloc(max_patterns * sizeof(char*));
    s->pattern_indices = malloc(max_patterns * sizeof(int));
    
    if (!s->patterns || !s->pattern_indices) {
        free(s->patterns);
        free(s->pattern_indices);
        free(s);
        return NULL;
    }
    
    s->pattern_count = 0;
    s->size = 0;
    s->compiled = 0;
    
    for (int i = 0; i < max_patterns; i++) {
        s->patterns[i] = NULL;
        s->pattern_indices[i] = -1;
    }
    
    return s;
}

void set_free(set_t* s) {
    if (s) {
        for (int i = 0; i < s->pattern_count; i++) {
            free(s->patterns[i]);
        }
        free(s->patterns);
        free(s->pattern_indices);
        free(s);
    }
}

vector_int_t* vector_new(size_t capacity) {
    vector_int_t* v = malloc(sizeof(vector_int_t));
    if (!v) return NULL;
    
    v->data = malloc(capacity * sizeof(int));
    if (!v->data) {
        free(v);
        return NULL;
    }
    
    v->size = 0;
    v->capacity = capacity;
    return v;
}

void vector_free(vector_int_t* v) {
    if (v) {
        free(v->data);
        free(v);
    }
}

void vector_clear(vector_int_t* v) {
    if (v) {
        v->size = 0;
    }
}

int vector_push_back(vector_int_t* v, int value, vulnerability_context_t* ctx) {
    if (!v) return 0;
    
    if (v->size >= v->capacity) {
        size_t new_capacity = v->capacity * 2;
        if (new_capacity > 100000) {  // Prevent excessive memory usage
            ctx->memory_exhaustion++;
            return 0;
        }
        
        int* new_data = realloc(v->data, new_capacity * sizeof(int));
        if (!new_data) {
            ctx->memory_exhaustion++;
            return 0;
        }
        
        v->data = new_data;
        v->capacity = new_capacity;
    }
    
    v->data[v->size] = value;
    v->size++;
    return 1;
}

sparse_set_t* sparse_set_new(int size, vulnerability_context_t* ctx) {
    if (size > 10000) {  // Prevent excessive allocation
        ctx->memory_exhaustion++;
        return NULL;
    }
    
    sparse_set_t* s = malloc(sizeof(sparse_set_t));
    if (!s) return NULL;
    
    s->data = malloc(size * sizeof(int));
    if (!s->data) {
        free(s);
        ctx->memory_exhaustion++;
        return NULL;
    }
    
    s->size = 0;
    s->capacity = size;
    return s;
}

void sparse_set_free(sparse_set_t* s) {
    if (s) {
        free(s->data);
        free(s);
    }
}

int sparse_set_add(sparse_set_t* s, int value, vulnerability_context_t* ctx) {
    if (!s || s->size >= s->capacity) {
        ctx->memory_exhaustion++;
        return 0;
    }
    
    s->data[s->size] = value;
    s->size++;
    return 1;
}

// Analyze pattern complexity
int analyze_pattern_complexity(const char* pattern) {
    int complexity = 0;
    size_t len = strlen(pattern);
    
    for (size_t i = 0; i < len; i++) {
        switch (pattern[i]) {
            case '*':
            case '+':
            case '?':
                complexity += 10;  // Quantifiers increase complexity
                break;
            case '{':
                complexity += 15;  // Repetition ranges
                break;
            case '(':
                complexity += 5;   // Groups
                break;
            case '|':
                complexity += 20;  // Alternation
                break;
            case '[':
                complexity += 8;   // Character classes
                break;
            case '.':
                complexity += 3;   // Wildcards
                break;
        }
    }
    
    return complexity;
}

int set_add(set_t* s, const char* pattern, vulnerability_context_t* ctx) {
    if (!s || !pattern || s->compiled) return -1;
    
    if (s->pattern_count >= s->max_patterns) {
        ctx->compilation_failures++;
        return -1;
    }
    
    // Check pattern complexity
    int complexity = analyze_pattern_complexity(pattern);
    if (complexity > 500) {  // Very complex pattern
        ctx->algorithmic_complexity++;
        return -1;
    }
    
    // Check for pathological patterns
    size_t len = strlen(pattern);
    if (len > 1000) {  // Extremely long pattern
        ctx->algorithmic_complexity++;
        return -1;
    }
    
    // Count nested structures (potential for exponential behavior)
    int nesting_depth = 0;
    int max_nesting = 0;
    for (size_t i = 0; i < len; i++) {
        if (pattern[i] == '(' || pattern[i] == '[') {
            nesting_depth++;
            if (nesting_depth > max_nesting) max_nesting = nesting_depth;
        } else if (pattern[i] == ')' || pattern[i] == ']') {
            nesting_depth--;
        }
    }
    
    if (max_nesting > 20) {  // Deep nesting
        ctx->algorithmic_complexity++;
        return -1;
    }
    
    // Store the pattern
    char* pattern_copy = malloc(len + 1);
    if (!pattern_copy) {
        ctx->memory_exhaustion++;
        return -1;
    }
    strcpy(pattern_copy, pattern);
    
    int index = s->pattern_count;
    s->patterns[index] = pattern_copy;
    s->pattern_indices[index] = index;
    s->pattern_count++;
    s->size++;
    
    return index;
}

int set_compile(set_t* s, vulnerability_context_t* ctx) {
    if (!s || s->compiled) return 0;
    
    // Simulate compilation complexity analysis
    int total_complexity = 0;
    for (int i = 0; i < s->pattern_count; i++) {
        total_complexity += analyze_pattern_complexity(s->patterns[i]);
    }
    
    // Check for compilation complexity explosion
    if (total_complexity > s->pattern_count * 100) {
        ctx->algorithmic_complexity++;
        return 0;
    }
    
    // Simulate DFA construction memory requirements
    size_t estimated_dfa_size = s->pattern_count * s->pattern_count * 64;  // Rough estimate
    if (estimated_dfa_size > 10 * 1024 * 1024) {  // 10MB limit
        ctx->compilation_failures++;
        return 0;
    }
    
    s->compiled = 1;
    return 1;
}

// Simulate simple pattern matching
int simple_match(const char* text, const char* pattern) {
    size_t text_len = strlen(text);
    size_t pattern_len = strlen(pattern);
    
    // Very basic pattern matching simulation
    for (size_t i = 0; i <= text_len - pattern_len; i++) {
        if (strncmp(text + i, pattern, pattern_len) == 0) {
            return 1;
        }
    }
    
    // Handle some special cases
    if (strchr(pattern, '*')) {
        // Simulate wildcard matching (simplified)
        return (text_len > 0);  // Any text matches a wildcard pattern
    }
    
    if (strchr(pattern, '.')) {
        // Simulate dot matching
        return (pattern_len <= text_len);
    }
    
    return 0;
}

// Simulate DFA search with complexity analysis
int simulate_dfa_search(const char* text, set_t* s, sparse_set_t* matches, 
                       vulnerability_context_t* ctx) {
    if (!text || !s || !matches) return 0;
    
    size_t text_len = strlen(text);
    int match_count = 0;
    int iterations = 0;
    const int max_iterations = 100000;  // Prevent infinite loops
    
    // Simulate DFA execution
    for (int pattern_idx = 0; pattern_idx < s->pattern_count && iterations < max_iterations; pattern_idx++) {
        iterations++;
        
        const char* pattern = s->patterns[pattern_idx];
        int pattern_complexity = analyze_pattern_complexity(pattern);
        
        // Simulate complexity-based execution time
        int execution_cost = pattern_complexity * text_len;
        if (execution_cost > 1000000) {  // Exponential behavior detected
            ctx->algorithmic_complexity++;
            continue;
        }
        
        // Check for potential ReDoS patterns
        if (strstr(pattern, ".*.*") || strstr(pattern, ".+.+") || 
            strstr(pattern, "(.*)\\1") || strstr(pattern, "(.*)+")) {
            // Potential catastrophic backtracking patterns
            ctx->algorithmic_complexity++;
            if (text_len > 50) {  // Long text with ReDoS pattern
                return 0;  // Simulate DFA failure
            }
        }
        
        if (simple_match(text, pattern)) {
            if (!sparse_set_add(matches, pattern_idx, ctx)) {
                return 0;
            }
            match_count++;
            
            // Check for excessive matches (potential DoS)
            if (match_count > s->pattern_count / 2 && s->pattern_count > 100) {
                ctx->excessive_matches++;
            }
        }
    }
    
    if (iterations >= max_iterations) {
        ctx->algorithmic_complexity++;
        return 0;
    }
    
    return 1;
}

int set_match(set_t* s, const char* text, vector_int_t* matches, vulnerability_context_t* ctx) {
    if (!s || !text) return 0;
    
    if (!s->compiled) {
        ctx->compilation_failures++;
        return 0;
    }
    
    // Clear previous matches
    if (matches) {
        vector_clear(matches);
    }
    
    // Create sparse set for DFA matching
    sparse_set_t* sparse_matches = sparse_set_new(s->size, ctx);
    if (!sparse_matches) {
        return 0;
    }
    
    // Simulate DFA search
    int dfa_success = simulate_dfa_search(text, s, sparse_matches, ctx);
    
    if (!dfa_success) {
        ctx->dfa_failures++;
        sparse_set_free(sparse_matches);
        return 0;
    }
    
    // Copy results to output vector
    if (matches) {
        for (size_t i = 0; i < sparse_matches->size; i++) {
            if (!vector_push_back(matches, sparse_matches->data[i], ctx)) {
                sparse_set_free(sparse_matches);
                return 0;
            }
        }
    }
    
    int has_matches = (sparse_matches->size > 0);
    sparse_set_free(sparse_matches);
    
    return has_matches;
}

int test_set_match_vulnerability(const uint8_t* data, size_t size, vulnerability_context_t* ctx) {
    if (!data || size < 6) return 0;
    
    // Parse input
    int num_patterns = (data[0] % 20) + 1;  // 1-20 patterns
    size_t text_len = data[1] % 128 + 1;    // 1-128 chars
    
    if (size < 2 + text_len) return 0;
    
    // Extract text
    char* text = malloc(text_len + 1);
    if (!text) return 0;
    
    memcpy(text, data + 2, text_len);
    text[text_len] = '\0';
    
    // Create set
    set_t* s = set_new(num_patterns + 10);
    if (!s) {
        free(text);
        return 0;
    }
    
    // Add patterns from remaining data
    size_t offset = 2 + text_len;
    for (int i = 0; i < num_patterns && offset < size; i++) {
        size_t pattern_len = (data[offset] % 32) + 1;  // 1-32 chars
        offset++;
        
        if (offset + pattern_len > size) break;
        
        char* pattern = malloc(pattern_len + 1);
        if (!pattern) break;
        
        memcpy(pattern, data + offset, pattern_len);
        pattern[pattern_len] = '\0';
        
        set_add(s, pattern, ctx);
        
        free(pattern);
        offset += pattern_len;
    }
    
    // Compile the set
    if (set_compile(s, ctx)) {
        // Create output vector
        vector_int_t* matches = vector_new(num_patterns);
        if (matches) {
            // Perform matching
            set_match(s, text, matches, ctx);
            vector_free(matches);
        }
    }
    
    // Test with pathological inputs
    char* evil_patterns[] = {
        "(a+)+b",           // Nested quantifiers
        "a*a*a*a*a*a*a*",   // Multiple quantifiers
        "(.*)\\1(.*)\\2",   // Backreferences
        "(a|b)*aba(a|b)*",  // Complex alternation
        "a{1,100}b{1,100}c{1,100}",  // Large repetition
    };
    
    for (int i = 0; i < 5; i++) {
        set_t* evil_set = set_new(10);
        if (evil_set) {
            set_add(evil_set, evil_patterns[i], ctx);
            if (set_compile(evil_set, ctx)) {
                vector_int_t* evil_matches = vector_new(10);
                if (evil_matches) {
                    set_match(evil_set, text, evil_matches, ctx);
                    vector_free(evil_matches);
                }
            }
            set_free(evil_set);
        }
    }
    
    // Cleanup
    set_free(s);
    free(text);
    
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
    for (int i = 0; i < 50 && i * 32 < size; i++) {
        test_set_match_vulnerability(data + i * 32, 
                                   (size - i * 32) < 1024 ? (size - i * 32) : 1024, 
                                   &ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += ctx.algorithmic_complexity * 95;
    vulnerability_score += ctx.memory_exhaustion * 80;
    vulnerability_score += ctx.dfa_failures * 75;
    vulnerability_score += ctx.compilation_failures * 60;
    vulnerability_score += ctx.excessive_matches * 70;
    
    printf("Set Match Vulnerability Analysis:\n");
    printf("Algorithmic complexity: %zu (Score: +%zu)\n", ctx.algorithmic_complexity, ctx.algorithmic_complexity * 95);
    printf("Memory exhaustion: %zu (Score: +%zu)\n", ctx.memory_exhaustion, ctx.memory_exhaustion * 80);
    printf("DFA failures: %zu (Score: +%zu)\n", ctx.dfa_failures, ctx.dfa_failures * 75);
    printf("Compilation failures: %zu (Score: +%zu)\n", ctx.compilation_failures, ctx.compilation_failures * 60);
    printf("Excessive matches: %zu (Score: +%zu)\n", ctx.excessive_matches, ctx.excessive_matches * 70);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 200) ? 1 : 0;
}
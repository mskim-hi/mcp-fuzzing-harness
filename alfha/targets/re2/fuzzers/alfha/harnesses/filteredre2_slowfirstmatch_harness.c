#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

typedef struct {
    char* pattern;
    int id;
    int complexity;
} regex_entry_t;

typedef struct {
    regex_entry_t* regexps;
    size_t regexp_count;
    size_t regexp_capacity;
    int compiled;
    int min_atom_len;
} filtered_re2_t;

typedef struct {
    size_t algorithmic_complexity;
    size_t memory_exhaustion;
    size_t linear_search_abuse;
    size_t pattern_explosion;
    size_t timeout_attacks;
} vulnerability_context_t;

filtered_re2_t* filtered_re2_new(int min_atom_len) {
    filtered_re2_t* fre2 = malloc(sizeof(filtered_re2_t));
    if (!fre2) return NULL;
    
    fre2->regexp_capacity = 16;
    fre2->regexps = malloc(fre2->regexp_capacity * sizeof(regex_entry_t));
    if (!fre2->regexps) {
        free(fre2);
        return NULL;
    }
    
    fre2->regexp_count = 0;
    fre2->compiled = 0;
    fre2->min_atom_len = min_atom_len;
    
    return fre2;
}

void filtered_re2_free(filtered_re2_t* fre2) {
    if (fre2) {
        for (size_t i = 0; i < fre2->regexp_count; i++) {
            free(fre2->regexps[i].pattern);
        }
        free(fre2->regexps);
        free(fre2);
    }
}

// Calculate pattern complexity for filtering purposes
int calculate_pattern_complexity(const char* pattern) {
    if (!pattern) return 0;
    
    int complexity = 0;
    size_t len = strlen(pattern);
    
    for (size_t i = 0; i < len; i++) {
        switch (pattern[i]) {
            case '*':
            case '+':
            case '?':
                complexity += 15;  // Quantifiers
                break;
            case '{':
                complexity += 20;  // Repetition ranges
                break;
            case '(':
                complexity += 10;  // Groups
                break;
            case '|':
                complexity += 25;  // Alternation (expensive)
                break;
            case '[':
                complexity += 12;  // Character classes
                break;
            case '.':
                complexity += 8;   // Wildcards
                break;
            case '\\':
                complexity += 5;   // Escapes
                i++;  // Skip next character
                break;
        }
    }
    
    // Penalty for very long patterns
    if (len > 100) {
        complexity += (len - 100) * 2;
    }
    
    return complexity;
}

// Detect pathological patterns that could cause exponential behavior
int detect_pathological_pattern(const char* pattern) {
    if (!pattern) return 0;
    
    size_t len = strlen(pattern);
    int danger_score = 0;
    
    // Look for nested quantifiers
    for (size_t i = 0; i < len - 1; i++) {
        if ((pattern[i] == '*' || pattern[i] == '+' || pattern[i] == '?') &&
            (pattern[i+1] == '*' || pattern[i+1] == '+' || pattern[i+1] == '?')) {
            danger_score += 100;  // Very dangerous
        }
    }
    
    // Look for alternation with quantifiers
    const char* alt_pos = strchr(pattern, '|');
    if (alt_pos) {
        if (strchr(pattern, '*') || strchr(pattern, '+')) {
            danger_score += 50;
        }
    }
    
    // Look for potential catastrophic backtracking patterns
    if (strstr(pattern, ".*.*") || strstr(pattern, ".+.+") ||
        strstr(pattern, "(.*)\\1") || strstr(pattern, "(.*)+")) {
        danger_score += 80;
    }
    
    // Count alternation branches
    int alt_count = 0;
    for (size_t i = 0; i < len; i++) {
        if (pattern[i] == '|') alt_count++;
    }
    if (alt_count > 10) {
        danger_score += alt_count * 5;
    }
    
    return danger_score;
}

int filtered_re2_add(filtered_re2_t* fre2, const char* pattern, int* id, 
                    vulnerability_context_t* ctx) {
    if (!fre2 || !pattern || fre2->compiled) return 0;
    
    // Check pattern complexity
    int complexity = calculate_pattern_complexity(pattern);
    int danger = detect_pathological_pattern(pattern);
    
    if (complexity > 500) {
        ctx->algorithmic_complexity++;
        return 0;
    }
    
    if (danger > 100) {
        ctx->algorithmic_complexity++;
        return 0;
    }
    
    // Check for pattern explosion (too many patterns)
    if (fre2->regexp_count >= fre2->regexp_capacity) {
        size_t new_capacity = fre2->regexp_capacity * 2;
        
        // Prevent excessive growth
        if (new_capacity > 10000) {
            ctx->pattern_explosion++;
            return 0;
        }
        
        regex_entry_t* new_regexps = realloc(fre2->regexps, 
                                           new_capacity * sizeof(regex_entry_t));
        if (!new_regexps) {
            ctx->memory_exhaustion++;
            return 0;
        }
        
        fre2->regexps = new_regexps;
        fre2->regexp_capacity = new_capacity;
    }
    
    // Store pattern
    char* pattern_copy = malloc(strlen(pattern) + 1);
    if (!pattern_copy) {
        ctx->memory_exhaustion++;
        return 0;
    }
    strcpy(pattern_copy, pattern);
    
    int entry_id = fre2->regexp_count;
    fre2->regexps[entry_id].pattern = pattern_copy;
    fre2->regexps[entry_id].id = entry_id;
    fre2->regexps[entry_id].complexity = complexity;
    fre2->regexp_count++;
    
    if (id) *id = entry_id;
    return 1;
}

// Simulate simple pattern matching
int simple_partial_match(const char* text, const char* pattern) {
    if (!text || !pattern) return 0;
    
    size_t text_len = strlen(text);
    size_t pattern_len = strlen(pattern);
    
    // Simple substring search
    for (size_t i = 0; i <= text_len - pattern_len; i++) {
        if (strncmp(text + i, pattern, pattern_len) == 0) {
            return 1;
        }
    }
    
    // Handle some basic pattern matching
    if (strchr(pattern, '*')) {
        // Simplified wildcard matching
        return 1;  // Assume wildcard matches something
    }
    
    if (strchr(pattern, '.')) {
        // Dot matches any character
        if (pattern_len <= text_len) {
            return 1;
        }
    }
    
    return 0;
}

// Simulate SlowFirstMatch with complexity analysis
int filtered_re2_slow_first_match(filtered_re2_t* fre2, const char* text, 
                                 vulnerability_context_t* ctx) {
    if (!fre2 || !text) return -1;
    
    size_t text_len = strlen(text);
    int total_complexity = 0;
    int iterations = 0;
    const int max_iterations = 100000;  // Prevent infinite loops
    
    // Linear search through all patterns (hence "Slow")
    for (size_t i = 0; i < fre2->regexp_count && iterations < max_iterations; i++) {
        iterations++;
        
        const char* pattern = fre2->regexps[i].pattern;
        int pattern_complexity = fre2->regexps[i].complexity;
        
        // Calculate execution cost
        int execution_cost = pattern_complexity * text_len;
        total_complexity += execution_cost;
        
        // Check for excessive computation (potential DoS)
        if (execution_cost > 1000000) {
            ctx->algorithmic_complexity++;
            continue;  // Skip this pattern
        }
        
        // Detect potential timeout attacks
        if (total_complexity > 10000000) {  // 10M complexity units
            ctx->timeout_attacks++;
            return -1;
        }
        
        // Check for patterns that could cause ReDoS with this text
        const char* pattern_str = pattern;
        if ((strstr(pattern_str, ".*.*") || strstr(pattern_str, ".+.+")) && text_len > 50) {
            ctx->algorithmic_complexity++;
            continue;
        }
        
        // Simulate the actual matching
        if (simple_partial_match(text, pattern)) {
            return i;
        }
    }
    
    // Check for linear search abuse
    if (fre2->regexp_count > 1000) {
        ctx->linear_search_abuse++;
    }
    
    if (iterations >= max_iterations) {
        ctx->timeout_attacks++;
    }
    
    return -1;  // No match found
}

int test_slow_first_match_vulnerability(const uint8_t* data, size_t size, 
                                       vulnerability_context_t* ctx) {
    if (!data || size < 8) return 0;
    
    // Parse input
    int num_patterns = (data[0] % 50) + 1;  // 1-50 patterns
    size_t text_len = data[1] % 128 + 1;    // 1-128 chars
    int min_atom_len = data[2] % 5 + 1;     // 1-5 min atom length
    
    if (size < 3 + text_len) return 0;
    
    // Extract text
    char* text = malloc(text_len + 1);
    if (!text) return 0;
    
    memcpy(text, data + 3, text_len);
    text[text_len] = '\0';
    
    // Create filtered RE2
    filtered_re2_t* fre2 = filtered_re2_new(min_atom_len);
    if (!fre2) {
        free(text);
        return 0;
    }
    
    // Add patterns from remaining data
    size_t offset = 3 + text_len;
    int patterns_added = 0;
    
    for (int i = 0; i < num_patterns && offset < size && patterns_added < num_patterns; i++) {
        if (offset >= size) break;
        
        size_t pattern_len = (data[offset] % 32) + 1;  // 1-32 chars
        offset++;
        
        if (offset + pattern_len > size) break;
        
        char* pattern = malloc(pattern_len + 1);
        if (!pattern) break;
        
        memcpy(pattern, data + offset, pattern_len);
        pattern[pattern_len] = '\0';
        
        int id;
        if (filtered_re2_add(fre2, pattern, &id, ctx)) {
            patterns_added++;
        }
        
        free(pattern);
        offset += pattern_len;
    }
    
    // Test SlowFirstMatch
    int match_result = filtered_re2_slow_first_match(fre2, text, ctx);
    
    // Test with known problematic patterns
    filtered_re2_t* evil_fre2 = filtered_re2_new(1);
    if (evil_fre2) {
        // Test patterns known to cause problems
        const char* evil_patterns[] = {
            "(a+)+b",
            "a*a*a*a*a*",
            "(.*)\\1(.*)\\2",
            "(a|b)*aba(a|b)*",
            ".*.*.*.*",
            "(.+)+$",
            "(a*)*",
            "((a+)+)+",
        };
        
        for (int i = 0; i < 8; i++) {
            int evil_id;
            filtered_re2_add(evil_fre2, evil_patterns[i], &evil_id, ctx);
        }
        
        // Test with various text lengths to trigger complexity
        char* long_text = malloc(101);
        if (long_text) {
            memset(long_text, 'a', 100);
            long_text[100] = '\0';
            
            filtered_re2_slow_first_match(evil_fre2, long_text, ctx);
            free(long_text);
        }
        
        filtered_re2_free(evil_fre2);
    }
    
    // Test with many patterns for linear search abuse
    filtered_re2_t* many_pattern_fre2 = filtered_re2_new(1);
    if (many_pattern_fre2) {
        for (int i = 0; i < 2000; i++) {
            char simple_pattern[32];
            snprintf(simple_pattern, sizeof(simple_pattern), "pattern_%d", i);
            int many_id;
            if (!filtered_re2_add(many_pattern_fre2, simple_pattern, &many_id, ctx)) {
                break;  // Stop if we hit limits
            }
        }
        
        filtered_re2_slow_first_match(many_pattern_fre2, text, ctx);
        filtered_re2_free(many_pattern_fre2);
    }
    
    // Cleanup
    filtered_re2_free(fre2);
    free(text);
    
    return (match_result >= 0) ? 1 : 0;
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
    for (int i = 0; i < 100 && i * 64 < size; i++) {
        test_slow_first_match_vulnerability(data + i * 64, 
                                          (size - i * 64) < 1024 ? (size - i * 64) : 1024, 
                                          &ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += ctx.algorithmic_complexity * 95;
    vulnerability_score += ctx.memory_exhaustion * 80;
    vulnerability_score += ctx.linear_search_abuse * 70;
    vulnerability_score += ctx.pattern_explosion * 75;
    vulnerability_score += ctx.timeout_attacks * 90;
    
    printf("FilteredRE2 SlowFirstMatch Vulnerability Analysis:\n");
    printf("Algorithmic complexity: %zu (Score: +%zu)\n", ctx.algorithmic_complexity, ctx.algorithmic_complexity * 95);
    printf("Memory exhaustion: %zu (Score: +%zu)\n", ctx.memory_exhaustion, ctx.memory_exhaustion * 80);
    printf("Linear search abuse: %zu (Score: +%zu)\n", ctx.linear_search_abuse, ctx.linear_search_abuse * 70);
    printf("Pattern explosion: %zu (Score: +%zu)\n", ctx.pattern_explosion, ctx.pattern_explosion * 75);
    printf("Timeout attacks: %zu (Score: +%zu)\n", ctx.timeout_attacks, ctx.timeout_attacks * 90);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 200) ? 1 : 0;
}
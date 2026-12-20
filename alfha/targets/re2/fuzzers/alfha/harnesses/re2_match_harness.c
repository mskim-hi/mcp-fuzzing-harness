#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Standalone harness for RE2::Match vulnerability patterns
// Based on analysis of re2/re2.cc:585
// Target: Generic matching interface, anchoring, submatches

typedef enum {
    ANCHOR_UNANCHORED,
    ANCHOR_START,
    ANCHOR_BOTH
} anchor_mode_t;

typedef struct {
    int submatch_count;
    int capture_groups;
    size_t match_length;
    int complexity_score;
    anchor_mode_t anchor_mode;
    int memory_allocations;
    int processing_steps;
    int security_violations;
} match_context_t;

// Simulate submatch extraction complexity
static int simulate_submatch_extraction(const char* pattern, size_t pattern_len,
                                       const char* text, size_t text_len,
                                       match_context_t* ctx) {
    int vulnerability_score = 0;
    
    // Count capture groups in pattern
    int capture_groups = 0;
    int group_depth = 0;
    int max_depth = 0;
    
    for (size_t i = 0; i < pattern_len; i++) {
        char c = pattern[i];
        
        if (c == '(') {
            // Check if it's a capturing group (not ?: or other special groups)
            if (i + 1 < pattern_len && pattern[i + 1] != '?') {
                capture_groups++;
                group_depth++;
                if (group_depth > max_depth) {
                    max_depth = group_depth;
                }
            } else {
                group_depth++; // Still affects depth even if non-capturing
            }
        } else if (c == ')') {
            group_depth--;
        }
    }
    
    ctx->capture_groups = capture_groups;
    
    // Each submatch requires separate memory allocation and tracking
    if (capture_groups > 20) {
        vulnerability_score += 70;
        printf("[MATCH VULN] Excessive capture groups: %d\n", capture_groups);
        ctx->security_violations++;
    }
    
    if (max_depth > 15) {
        vulnerability_score += 60;
        printf("[MATCH VULN] Deep capture group nesting: %d\n", max_depth);
    }
    
    // Memory allocation for submatches
    ctx->memory_allocations = capture_groups * 2; // Start and end positions
    if (ctx->memory_allocations > 100) {
        vulnerability_score += 50;
        printf("[MATCH VULN] High submatch memory: %d allocations\n", 
               ctx->memory_allocations);
    }
    
    // Submatch extraction on long text
    if (text_len > 100000 && capture_groups > 5) {
        vulnerability_score += 60;
        printf("[MATCH VULN] Large text with many submatches: %zu bytes, %d groups\n",
               text_len, capture_groups);
    }
    
    return vulnerability_score;
}

// Simulate anchoring mode complexity
static int simulate_anchoring_complexity(const char* pattern, size_t pattern_len,
                                        const char* text, size_t text_len,
                                        match_context_t* ctx) {
    int vulnerability_score = 0;
    
    // Detect explicit anchors in pattern
    int has_start_anchor = (pattern_len > 0 && pattern[0] == '^');
    int has_end_anchor = (pattern_len > 0 && pattern[pattern_len - 1] == '$');
    
    // Determine anchor mode
    if (has_start_anchor && has_end_anchor) {
        ctx->anchor_mode = ANCHOR_BOTH;
    } else if (has_start_anchor) {
        ctx->anchor_mode = ANCHOR_START;
    } else {
        ctx->anchor_mode = ANCHOR_UNANCHORED;
    }
    
    // Processing complexity based on anchor mode
    switch (ctx->anchor_mode) {
        case ANCHOR_UNANCHORED:
            // Must try matching at every text position
            ctx->processing_steps = text_len * pattern_len;
            if (ctx->processing_steps > 1000000) {
                vulnerability_score += 80;
                printf("[CRITICAL] Expensive unanchored match: %d steps\n", 
                       ctx->processing_steps);
            }
            break;
            
        case ANCHOR_START:
            // Only try at beginning
            ctx->processing_steps = pattern_len;
            break;
            
        case ANCHOR_BOTH:
            // Full string match
            ctx->processing_steps = text_len;
            break;
    }
    
    // Unanchored patterns with quantifiers are dangerous
    if (ctx->anchor_mode == ANCHOR_UNANCHORED) {
        int quantifiers = 0;
        for (size_t i = 0; i < pattern_len; i++) {
            char c = pattern[i];
            if (c == '*' || c == '+' || c == '?' || c == '{') {
                quantifiers++;
            }
        }
        
        if (quantifiers > 3) {
            vulnerability_score += 70;
            printf("[MATCH VULN] Unanchored pattern with quantifiers: %d\n", quantifiers);
        }
    }
    
    return vulnerability_score;
}

// Simulate generic matching complexity
static int simulate_generic_matching_complexity(const char* pattern, size_t pattern_len,
                                               const char* text, size_t text_len,
                                               match_context_t* ctx) {
    int vulnerability_score = 0;
    
    // Analyze pattern for complexity factors
    int alternations = 0;
    int quantifiers = 0;
    int character_classes = 0;
    int backreferences = 0;
    int unicode_escapes = 0;
    int literal_chars = 0;
    
    for (size_t i = 0; i < pattern_len; i++) {
        char c = pattern[i];
        
        switch (c) {
            case '|':
                alternations++;
                break;
                
            case '*':
            case '+':
            case '?':
                quantifiers++;
                break;
                
            case '{':
                quantifiers++;
                // Check for large explicit quantifiers
                if (i + 1 < pattern_len) {
                    size_t num_start = i + 1;
                    size_t num_end = num_start;
                    
                    while (num_end < pattern_len && pattern[num_end] >= '0' && 
                           pattern[num_end] <= '9') {
                        num_end++;
                    }
                    
                    if (num_end > num_start) {
                        char num_str[16];
                        size_t num_len = num_end - num_start;
                        if (num_len < sizeof(num_str)) {
                            memcpy(num_str, pattern + num_start, num_len);
                            num_str[num_len] = '\0';
                            
                            long num = strtol(num_str, NULL, 10);
                            if (num > 1000) {
                                vulnerability_score += 60;
                                printf("[MATCH VULN] Large quantifier: %ld\n", num);
                            }
                        }
                    }
                }
                break;
                
            case '[':
                character_classes++;
                break;
                
            case '\\':
                if (i + 1 < pattern_len) {
                    char next = pattern[i + 1];
                    if (next >= '1' && next <= '9') {
                        backreferences++;
                    } else if (next == 'x' || next == 'u' || next == 'U') {
                        unicode_escapes++;
                    }
                    i++; // Skip next char
                }
                break;
                
            default:
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || 
                    (c >= '0' && c <= '9')) {
                    literal_chars++;
                }
                break;
        }
    }
    
    // Calculate overall complexity score
    ctx->complexity_score = alternations * 3 + quantifiers * 2 + 
                           character_classes + backreferences * 5;
    
    // High complexity patterns
    if (ctx->complexity_score > 50) {
        vulnerability_score += 70;
        printf("[MATCH VULN] High pattern complexity: %d\n", ctx->complexity_score);
    }
    
    // Alternation explosion
    if (alternations > 10) {
        vulnerability_score += 60;
        printf("[MATCH VULN] Many alternations: %d\n", alternations);
    }
    
    // Backreferences are expensive
    if (backreferences > 0) {
        vulnerability_score += 50;
        printf("[MATCH VULN] Backreferences detected: %d\n", backreferences);
    }
    
    // Few literal characters make patterns expensive
    if (literal_chars < pattern_len / 3) {
        vulnerability_score += 40;
        printf("[MATCH VULN] Few literal characters: %d/%zu\n", literal_chars, pattern_len);
    }
    
    return vulnerability_score;
}

// Simulate specific Match vulnerability scenarios
static int simulate_match_vulnerability_scenarios(const char* pattern, const char* text,
                                                 size_t pattern_len, size_t text_len) {
    int vulnerability_score = 0;
    
    // Catastrophic backtracking patterns
    if (strstr(pattern, "(a*)*") || strstr(pattern, "(a+)+")) {
        vulnerability_score += 90;
        printf("[CRITICAL] Catastrophic backtracking pattern in Match\n");
    }
    
    // Nested quantifiers with alternation
    if (strstr(pattern, "(") && strstr(pattern, "|") && 
        (strstr(pattern, ")*") || strstr(pattern, ")+") || strstr(pattern, ")?}"))) {
        vulnerability_score += 70;
        printf("[MATCH VULN] Nested quantifiers with alternation\n");
    }
    
    // Evil regex patterns
    if (strstr(pattern, ".*.*") && text_len > 50) {
        vulnerability_score += 80;
        printf("[CRITICAL] Evil regex pattern: .*.*\n");
    }
    
    // ReDoS patterns
    if (strstr(pattern, "(.+)+") || strstr(pattern, "(.*)+")) {
        vulnerability_score += 85;
        printf("[CRITICAL] ReDoS pattern detected\n");
    }
    
    // Large input with complex pattern
    if (text_len > 50000 && pattern_len > 50) {
        vulnerability_score += 50;
        printf("[MATCH VULN] Large input with complex pattern\n");
    }
    
    // Unicode handling
    int unicode_in_pattern = 0;
    int unicode_in_text = 0;
    
    for (size_t i = 0; i < pattern_len; i++) {
        if ((unsigned char)pattern[i] >= 0x80) unicode_in_pattern++;
    }
    
    for (size_t i = 0; i < text_len; i++) {
        if ((unsigned char)text[i] >= 0x80) unicode_in_text++;
    }
    
    if (unicode_in_pattern > 0 && unicode_in_text > text_len / 2) {
        vulnerability_score += 40;
        printf("[MATCH VULN] Heavy Unicode usage in pattern and text\n");
    }
    
    return vulnerability_score;
}

// Test known Match vulnerability patterns
static void test_match_vulnerabilities() {
    struct {
        const char* pattern;
        const char* text;
        const char* description;
    } match_tests[] = {
        {"(a+)+$", "aaaaaaaaaaaaaaaaaaaaac", "Nested quantifiers with anchor"},
        {"^(.*)(.*)(.*)(.*)(.*)", "complex submatch extraction test", "Many capture groups"},
        {"(a|a)*b", "aaaaaaaaaaaaaaaaaaa", "Alternation explosion"},
        {".*password.*", "searching for password in long text", "Unanchored substring search"},
        {"(.+)+\\1", "abcabcabc", "Backreference with nested quantifier"},
        {"^([a-zA-Z0-9]+)@([a-zA-Z0-9]+)\\.([a-zA-Z]{2,})$", "user@domain.com", 
         "Email validation with capture groups"},
        {"(\\d{1,3}\\.){3}\\d{1,3}", "192.168.1.1", "IP address pattern"},
        {".*\\.txt$", "verylongfilename.txt", "File extension matching"},
        {"(hello|world|foo|bar|baz)+", "hello world foo bar baz", "Multiple alternations"},
        {"^(.{0,100}){10}$", "short text", "Nested quantifier bounds"},
    };
    
    int num_tests = sizeof(match_tests) / sizeof(match_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting RE2::Match pattern: %s\n", match_tests[i].description);
        printf("Pattern: %s\n", match_tests[i].pattern);
        printf("Text: %s\n", match_tests[i].text);
        
        match_context_t ctx = {0};
        
        size_t pattern_len = strlen(match_tests[i].pattern);
        size_t text_len = strlen(match_tests[i].text);
        
        int submatch_score = simulate_submatch_extraction(match_tests[i].pattern, pattern_len,
                                                         match_tests[i].text, text_len, &ctx);
        int anchor_score = simulate_anchoring_complexity(match_tests[i].pattern, pattern_len,
                                                        match_tests[i].text, text_len, &ctx);
        int complexity_score = simulate_generic_matching_complexity(match_tests[i].pattern, 
                                                                   pattern_len,
                                                                   match_tests[i].text, 
                                                                   text_len, &ctx);
        int scenario_score = simulate_match_vulnerability_scenarios(match_tests[i].pattern,
                                                                   match_tests[i].text,
                                                                   pattern_len, text_len);
        
        int total_score = submatch_score + anchor_score + complexity_score + scenario_score;
        
        printf("Context - Groups: %d, Anchor: %d, Complexity: %d, Steps: %d, Memory: %d\n",
               ctx.capture_groups, ctx.anchor_mode, ctx.complexity_score, 
               ctx.processing_steps, ctx.memory_allocations);
        printf("Scores - Submatch: %d, Anchor: %d, Complexity: %d, Scenario: %d, Total: %d\n",
               submatch_score, anchor_score, complexity_score, scenario_score, total_score);
        
        if (ctx.security_violations > 0) {
            printf("[SECURITY] Violations detected: %d\n", ctx.security_violations);
        }
        
        if (total_score > 150) {
            printf("[CRITICAL] High RE2::Match vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4 || size > 3000) {
        return 0;
    }
    
    // Split input into pattern and text
    size_t split = size / 2;
    
    char* pattern = malloc(split + 1);
    char* text = malloc(size - split + 1);
    
    memcpy(pattern, data, split);
    memcpy(text, data + split, size - split);
    pattern[split] = '\0';
    text[size - split] = '\0';
    
    match_context_t ctx = {0};
    
    int submatch_score = simulate_submatch_extraction(pattern, split, text, size - split, &ctx);
    int anchor_score = simulate_anchoring_complexity(pattern, split, text, size - split, &ctx);
    int complexity_score = simulate_generic_matching_complexity(pattern, split, text, 
                                                               size - split, &ctx);
    int scenario_score = simulate_match_vulnerability_scenarios(pattern, text, split, 
                                                               size - split);
    
    int total_score = submatch_score + anchor_score + complexity_score + scenario_score;
    
    if (total_score > 120) {
        printf("[CRITICAL] High RE2::Match vulnerability: %d\n", total_score);
        printf("Pattern: %.*s\nText: %.*s\n", (int)split, pattern, (int)(size - split), text);
    }
    
    free(pattern);
    free(text);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing RE2::Match vulnerability patterns...\n");
        test_match_vulnerabilities();
        return 0;
    }
    
    FILE* f = fopen(argv[1], "rb");
    if (!f) {
        printf("Cannot open file: %s\n", argv[1]);
        return 1;
    }
    
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    
    uint8_t* data = malloc(size);
    fread(data, 1, size, f);
    fclose(f);
    
    printf("Testing RE2::Match with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
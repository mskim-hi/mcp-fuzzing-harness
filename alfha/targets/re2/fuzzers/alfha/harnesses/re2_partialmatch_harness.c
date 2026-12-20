#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Standalone harness for RE2::PartialMatch vulnerability patterns
// Based on analysis of re2/re2.cc:427
// Target: Input validation, partial string matching, pattern and text validation

typedef struct {
    int pattern_complexity;
    int text_length;
    int match_attempts;
    int memory_usage;
    int search_positions;
    int validation_failures;
    int security_violations;
} partialmatch_context_t;

// Simulate partial match search complexity
static int simulate_partial_search_complexity(const char* pattern, size_t pattern_len,
                                             const char* text, size_t text_len,
                                             partialmatch_context_t* ctx) {
    int vulnerability_score = 0;
    
    // PartialMatch searches for the pattern anywhere in the text
    // This is potentially more expensive than FullMatch
    
    ctx->search_positions = text_len; // Worst case: try every position
    
    // Estimate match attempts based on pattern type
    int wildcards = 0;
    int anchors = 0;
    int quantifiers = 0;
    
    for (size_t i = 0; i < pattern_len; i++) {
        char c = pattern[i];
        switch (c) {
            case '.':
                wildcards++;
                break;
            case '^':
            case '$':
                anchors++;
                break;
            case '*':
            case '+':
            case '?':
                quantifiers++;
                break;
        }
    }
    
    // Unanchored patterns in PartialMatch can be expensive
    if (anchors == 0) {
        ctx->match_attempts = text_len * pattern_len; // O(nm) worst case
        if (ctx->match_attempts > 1000000) {
            vulnerability_score += 80;
            printf("[CRITICAL] Excessive partial match attempts: %d\n", ctx->match_attempts);
        }
    } else {
        ctx->match_attempts = text_len; // Anchored patterns are cheaper
    }
    
    // Wildcard patterns force character-by-character comparison
    if (wildcards > 0) {
        int wildcard_cost = wildcards * text_len;
        if (wildcard_cost > 100000) {
            vulnerability_score += 60;
            printf("[PARTIALMATCH VULN] High wildcard cost: %d\n", wildcard_cost);
        }
    }
    
    // Quantifiers in unanchored context
    if (quantifiers > 0 && anchors == 0) {
        vulnerability_score += 50;
        printf("[PARTIALMATCH VULN] Unanchored quantifiers: %d\n", quantifiers);
    }
    
    return vulnerability_score;
}

// Simulate pattern analysis for PartialMatch
static int simulate_partialmatch_pattern_analysis(const char* pattern, size_t pattern_len,
                                                 partialmatch_context_t* ctx) {
    int vulnerability_score = 0;
    
    // Analyze pattern characteristics specific to partial matching
    int alternations = 0;
    int nested_groups = 0;
    int character_classes = 0;
    int escape_sequences = 0;
    int group_depth = 0;
    int max_depth = 0;
    
    for (size_t i = 0; i < pattern_len; i++) {
        char c = pattern[i];
        
        switch (c) {
            case '|':
                alternations++;
                break;
                
            case '(':
                nested_groups++;
                group_depth++;
                if (group_depth > max_depth) {
                    max_depth = group_depth;
                }
                break;
                
            case ')':
                group_depth--;
                break;
                
            case '[':
                character_classes++;
                // Find end of character class
                size_t class_end = i + 1;
                while (class_end < pattern_len && pattern[class_end] != ']') {
                    class_end++;
                }
                if (class_end - i > 50) {
                    vulnerability_score += 40;
                    printf("[PARTIALMATCH VULN] Large character class: %zu chars\n", 
                           class_end - i);
                }
                i = class_end; // Skip to end of class
                break;
                
            case '\\':
                escape_sequences++;
                if (i + 1 < pattern_len) {
                    i++; // Skip escaped character
                }
                break;
                
            case '\0':
                vulnerability_score += 70;
                printf("[CRITICAL] Null byte in PartialMatch pattern\n");
                ctx->security_violations++;
                break;
        }
    }
    
    ctx->pattern_complexity = alternations * 2 + nested_groups + character_classes;
    
    // PartialMatch with many alternations can be expensive
    if (alternations > 10) {
        vulnerability_score += 60;
        printf("[PARTIALMATCH VULN] Many alternations: %d\n", alternations);
    }
    
    // Deep nesting in partial match context
    if (max_depth > 20) {
        vulnerability_score += 70;
        printf("[PARTIALMATCH VULN] Deep nesting: %d levels\n", max_depth);
    }
    
    // Many character classes increase alphabet size
    if (character_classes > 5) {
        vulnerability_score += 50;
        printf("[PARTIALMATCH VULN] Many character classes: %d\n", character_classes);
    }
    
    return vulnerability_score;
}

// Simulate text processing for PartialMatch
static int simulate_partialmatch_text_processing(const char* text, size_t text_len,
                                                partialmatch_context_t* ctx) {
    int vulnerability_score = 0;
    
    ctx->text_length = text_len;
    
    // PartialMatch must potentially scan the entire text
    if (text_len > 1000000) { // 1MB
        vulnerability_score += 90;
        printf("[CRITICAL] Very long text for PartialMatch: %zu bytes\n", text_len);
        ctx->security_violations++;
    }
    
    // Analyze text for problematic patterns
    int line_count = 1;
    int binary_bytes = 0;
    int unicode_chars = 0;
    int control_chars = 0;
    size_t longest_line = 0;
    size_t current_line = 0;
    
    for (size_t i = 0; i < text_len; i++) {
        unsigned char c = (unsigned char)text[i];
        current_line++;
        
        if (c == '\n') {
            line_count++;
            if (current_line > longest_line) {
                longest_line = current_line;
            }
            current_line = 0;
        } else if (c == 0) {
            binary_bytes++;
        } else if (c < 32 && c != '\t') {
            control_chars++;
        } else if (c >= 128) {
            unicode_chars++;
        }
    }
    
    // Long lines can be problematic for some patterns
    if (longest_line > 10000) {
        vulnerability_score += 50;
        printf("[PARTIALMATCH VULN] Very long line: %zu chars\n", longest_line);
    }
    
    // Binary data in text
    if (binary_bytes > 0) {
        vulnerability_score += 40;
        printf("[PARTIALMATCH VULN] Binary data: %d null bytes\n", binary_bytes);
    }
    
    // High Unicode density
    if (unicode_chars > text_len / 3) {
        vulnerability_score += 30;
        printf("[PARTIALMATCH VULN] High Unicode density: %d chars\n", unicode_chars);
    }
    
    // Many lines could affect line-oriented patterns
    if (line_count > 10000) {
        vulnerability_score += 40;
        printf("[PARTIALMATCH VULN] Many lines: %d\n", line_count);
    }
    
    return vulnerability_score;
}

// Simulate specific PartialMatch vulnerability scenarios
static int simulate_partialmatch_scenarios(const char* pattern, const char* text,
                                          size_t pattern_len, size_t text_len) {
    int vulnerability_score = 0;
    
    // Catastrophic backtracking in partial match
    if (strstr(pattern, ".*.*") && text_len > 100) {
        vulnerability_score += 80;
        printf("[CRITICAL] Potential catastrophic backtracking in PartialMatch\n");
    }
    
    // Alternation explosion
    if (strstr(pattern, "(") && strstr(pattern, "|") && strstr(pattern, ")*")) {
        vulnerability_score += 70;
        printf("[PARTIALMATCH VULN] Alternation with quantifier\n");
    }
    
    // Unanchored complex patterns
    if (pattern[0] != '^' && pattern_len > 0 && pattern[pattern_len-1] != '$') {
        if (strstr(pattern, "+") || strstr(pattern, "*")) {
            vulnerability_score += 50;
            printf("[PARTIALMATCH VULN] Unanchored complex pattern\n");
        }
    }
    
    // Pattern that could match at many positions
    int simple_chars = 0;
    for (size_t i = 0; i < pattern_len; i++) {
        char c = pattern[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
            simple_chars++;
        }
    }
    
    if (simple_chars < pattern_len / 2) {
        vulnerability_score += 30;
        printf("[PARTIALMATCH VULN] Pattern with few literal chars\n");
    }
    
    // Text with many potential match positions
    if (text_len > 1000 && pattern_len < 10) {
        vulnerability_score += 40;
        printf("[PARTIALMATCH VULN] Short pattern, long text\n");
    }
    
    return vulnerability_score;
}

// Test known PartialMatch vulnerability patterns
static void test_partialmatch_vulnerabilities() {
    struct {
        const char* pattern;
        const char* text;
        const char* description;
    } partialmatch_tests[] = {
        {".*password.*", "This text contains password somewhere in the middle", 
         "Wildcard search for substring"},
        {"(a+)+b", "aaaaaaaaaaaaaaaaaaaaac", "Nested quantifiers"},
        {"(x|x)*y", "xxxxxxxxxxxxxxxxxxxxxx", "Alternation explosion"},
        {"a.*b.*c", "a very long text with b somewhere and c at the end", 
         "Multiple wildcards"},
        {"[a-zA-Z0-9]*", "Mixed123Text456Here", "Character class matching"},
        {"\\d{3}-\\d{3}-\\d{4}", "Call me at 555-123-4567 or email", "Phone number pattern"},
        {"(hello|world)+", "hello world hello world", "Alternation with quantifier"},
        {".*\\.(jpg|gif|png)", "image.jpg file.txt photo.gif", "File extension matching"},
        {"a+", "This has many aaaaaaaaaaaaaaaaaa letters", "Simple quantifier"},
        {"(\\w+\\s+){5,}", "This is a sentence with many words in it", "Word repetition"},
    };
    
    int num_tests = sizeof(partialmatch_tests) / sizeof(partialmatch_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting RE2::PartialMatch pattern: %s\n", partialmatch_tests[i].description);
        printf("Pattern: %s\n", partialmatch_tests[i].pattern);
        printf("Text: %s\n", partialmatch_tests[i].text);
        
        partialmatch_context_t ctx = {0};
        
        size_t pattern_len = strlen(partialmatch_tests[i].pattern);
        size_t text_len = strlen(partialmatch_tests[i].text);
        
        int pattern_score = simulate_partialmatch_pattern_analysis(partialmatch_tests[i].pattern, 
                                                                  pattern_len, &ctx);
        int text_score = simulate_partialmatch_text_processing(partialmatch_tests[i].text, 
                                                              text_len, &ctx);
        int search_score = simulate_partial_search_complexity(partialmatch_tests[i].pattern,
                                                             pattern_len,
                                                             partialmatch_tests[i].text,
                                                             text_len, &ctx);
        int scenario_score = simulate_partialmatch_scenarios(partialmatch_tests[i].pattern,
                                                            partialmatch_tests[i].text,
                                                            pattern_len, text_len);
        
        int total_score = pattern_score + text_score + search_score + scenario_score;
        
        printf("Context - Complexity: %d, Text len: %d, Match attempts: %d, Positions: %d\n",
               ctx.pattern_complexity, ctx.text_length, ctx.match_attempts, ctx.search_positions);
        printf("Scores - Pattern: %d, Text: %d, Search: %d, Scenario: %d, Total: %d\n",
               pattern_score, text_score, search_score, scenario_score, total_score);
        
        if (ctx.security_violations > 0) {
            printf("[SECURITY] Violations detected: %d\n", ctx.security_violations);
        }
        
        if (total_score > 150) {
            printf("[CRITICAL] High RE2::PartialMatch vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4 || size > 4000) {
        return 0;
    }
    
    // Split input into pattern and text
    size_t split = size / 3;
    
    char* pattern = malloc(split + 1);
    char* text = malloc(size - split + 1);
    
    memcpy(pattern, data, split);
    memcpy(text, data + split, size - split);
    pattern[split] = '\0';
    text[size - split] = '\0';
    
    partialmatch_context_t ctx = {0};
    
    int pattern_score = simulate_partialmatch_pattern_analysis(pattern, split, &ctx);
    int text_score = simulate_partialmatch_text_processing(text, size - split, &ctx);
    int search_score = simulate_partial_search_complexity(pattern, split, text, 
                                                         size - split, &ctx);
    int scenario_score = simulate_partialmatch_scenarios(pattern, text, split, size - split);
    
    int total_score = pattern_score + text_score + search_score + scenario_score;
    
    if (total_score > 120) {
        printf("[CRITICAL] High RE2::PartialMatch vulnerability: %d\n", total_score);
        printf("Pattern: %.*s\nText: %.*s\n", (int)split, pattern, (int)(size - split), text);
    }
    
    free(pattern);
    free(text);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing RE2::PartialMatch vulnerability patterns...\n");
        test_partialmatch_vulnerabilities();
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
    
    printf("Testing RE2::PartialMatch with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
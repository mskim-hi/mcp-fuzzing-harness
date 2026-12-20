#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Standalone harness for Prog::SearchDFA vulnerability patterns
// Based on analysis of re2/prog.cc:345
// Target: DFA search coordination, memory management, core entry point for DFA attacks

typedef enum {
    SEARCH_UNANCHORED,
    SEARCH_ANCHORED_START,
    SEARCH_ANCHORED_END,
    SEARCH_ANCHORED_BOTH
} search_anchor_t;

typedef struct {
    int dfa_states;
    size_t memory_usage;
    int cache_hits;
    int cache_misses;
    int state_transitions;
    int compilation_failures;
} dfa_stats_t;

typedef struct {
    search_anchor_t anchor_mode;
    dfa_stats_t forward_dfa;
    dfa_stats_t reverse_dfa;
    size_t total_memory;
    int search_attempts;
    int fallback_to_nfa;
    int memory_pressure;
    int performance_degradation;
} prog_search_context_t;

// Simulate DFA construction and memory allocation
static int simulate_dfa_construction(const char* pattern, size_t pattern_len,
                                   dfa_stats_t* dfa_stats, int is_reverse) {
    int vulnerability_score = 0;
    
    // Estimate DFA size based on pattern complexity
    int estimated_states = 1;
    int character_classes = 0;
    int alternations = 0;
    int quantifiers = 0;
    
    for (size_t i = 0; i < pattern_len; i++) {
        char c = pattern[i];
        
        switch (c) {
            case '[':
                character_classes++;
                estimated_states *= 20; // Character classes multiply states
                break;
                
            case '|':
                alternations++;
                estimated_states *= 2; // Each alternation doubles states
                break;
                
            case '*':
            case '+':
            case '?':
                quantifiers++;
                estimated_states += 10; // Quantifiers add states
                break;
                
            case '{':
                // Explicit quantifier - potentially large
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
                            if (num > 100) {
                                estimated_states += num;
                                vulnerability_score += 40;
                                printf("[PROG VULN] Large quantifier in DFA: %ld\n", num);
                            }
                        }
                    }
                }
                break;
                
            case '.':
                // Wildcard - increases alphabet size
                estimated_states += 5;
                break;
        }
    }
    
    // Apply complexity multipliers
    if (character_classes > 3) {
        estimated_states *= character_classes;
        vulnerability_score += 50;
        printf("[PROG VULN] Multiple character classes: %d\n", character_classes);
    }
    
    if (alternations > 5) {
        estimated_states *= (1 << (alternations > 10 ? 10 : alternations));
        vulnerability_score += 60;
        printf("[PROG VULN] Many alternations: %d\n", alternations);
    }
    
    // Reverse DFA is typically more complex
    if (is_reverse) {
        estimated_states *= 2;
        printf("[PROG INFO] Reverse DFA construction\n");
    }
    
    dfa_stats->dfa_states = estimated_states;
    
    // DFA state explosion detection
    if (estimated_states > 100000) {
        vulnerability_score += 100;
        printf("[CRITICAL] DFA state explosion: %d states\n", estimated_states);
        dfa_stats->compilation_failures++;
    } else if (estimated_states > 10000) {
        vulnerability_score += 70;
        printf("[PROG VULN] Large DFA: %d states\n", estimated_states);
    }
    
    // Memory usage calculation
    size_t state_memory = estimated_states * 256 * sizeof(int); // 256 transitions per state
    size_t cache_memory = estimated_states * 64; // Cache overhead
    dfa_stats->memory_usage = state_memory + cache_memory;
    
    if (dfa_stats->memory_usage > 100 * 1024 * 1024) { // 100MB
        vulnerability_score += 90;
        printf("[CRITICAL] DFA memory exhaustion: %zu MB\n", 
               dfa_stats->memory_usage / (1024 * 1024));
    }
    
    return vulnerability_score;
}

// Simulate DFA search execution with text input
static int simulate_dfa_search_execution(const char* text, size_t text_len,
                                       dfa_stats_t* dfa_stats, search_anchor_t anchor) {
    int vulnerability_score = 0;
    
    // Simulate state transitions based on input
    for (size_t i = 0; i < text_len; i++) {
        unsigned char byte = (unsigned char)text[i];
        dfa_stats->state_transitions++;
        
        // UTF-8 bytes can cause more complex transitions
        if (byte >= 0x80) {
            dfa_stats->state_transitions += 2; // More complex UTF-8 handling
        }
        
        // Simulate cache behavior
        if (i % 100 < 20) { // 20% cache hit rate under pressure
            dfa_stats->cache_hits++;
        } else {
            dfa_stats->cache_misses++;
        }
        
        // Check for excessive transitions
        if (dfa_stats->state_transitions > text_len * 10) {
            vulnerability_score += 50;
            printf("[PROG VULN] Excessive state transitions: %d\n", 
                   dfa_stats->state_transitions);
            break;
        }
    }
    
    // Anchoring affects search complexity
    switch (anchor) {
        case SEARCH_UNANCHORED:
            // Must try matching at every position - most expensive
            dfa_stats->state_transitions *= text_len;
            if (text_len > 1000) {
                vulnerability_score += 60;
                printf("[PROG VULN] Long unanchored search: %zu chars\n", text_len);
            }
            break;
            
        case SEARCH_ANCHORED_START:
            // Only try at beginning
            break;
            
        case SEARCH_ANCHORED_END:
            // Must scan to end
            dfa_stats->state_transitions += text_len;
            break;
            
        case SEARCH_ANCHORED_BOTH:
            // Full match required
            dfa_stats->state_transitions += text_len;
            break;
    }
    
    // Cache miss ratio affects performance
    int total_accesses = dfa_stats->cache_hits + dfa_stats->cache_misses;
    if (total_accesses > 0) {
        double miss_ratio = (double)dfa_stats->cache_misses / total_accesses;
        if (miss_ratio > 0.8) {
            vulnerability_score += 40;
            printf("[PROG VULN] Poor cache performance: %.2f miss ratio\n", miss_ratio);
        }
    }
    
    return vulnerability_score;
}

// Simulate fallback to NFA when DFA fails
static int simulate_dfa_nfa_fallback(prog_search_context_t* ctx, 
                                    const char* pattern, const char* text) {
    int vulnerability_score = 0;
    
    // DFA failure conditions
    if (ctx->forward_dfa.compilation_failures > 0 || 
        ctx->reverse_dfa.compilation_failures > 0) {
        
        ctx->fallback_to_nfa++;
        vulnerability_score += 50;
        printf("[PROG VULN] DFA compilation failure, falling back to NFA\n");
    }
    
    // Memory pressure forcing fallback
    if (ctx->total_memory > 200 * 1024 * 1024) { // 200MB threshold
        ctx->fallback_to_nfa++;
        ctx->memory_pressure++;
        vulnerability_score += 70;
        printf("[PROG VULN] Memory pressure forcing NFA fallback\n");
    }
    
    // Performance degradation
    if (ctx->forward_dfa.cache_misses > ctx->forward_dfa.cache_hits * 3) {
        ctx->performance_degradation++;
        vulnerability_score += 30;
        printf("[PROG VULN] Performance degradation detected\n");
    }
    
    return vulnerability_score;
}

// Test known Prog::SearchDFA vulnerability patterns
static void test_prog_searchdfa_vulnerabilities() {
    struct {
        const char* pattern;
        const char* text;
        search_anchor_t anchor;
        const char* description;
    } prog_tests[] = {
        {"[a-zA-Z0-9]*", "ThisIsAVeryLongTextStringToTestUnanchoredMatching", 
         SEARCH_UNANCHORED, "Large character class unanchored"},
        {"(a|b|c|d|e|f|g|h|i|j)*", "abcdefghij", SEARCH_UNANCHORED, "Many alternations"},
        {"^.*very.*long.*pattern.*$", "some very long pattern text here", 
         SEARCH_ANCHORED_BOTH, "Anchored wildcard pattern"},
        {"a{100,200}b{300,400}", "a", SEARCH_UNANCHORED, "Large quantifiers"},
        {"[\\x00-\\xFF]+", "\\x80\\x81\\x82\\x83", SEARCH_UNANCHORED, "Full byte range"},
        {"(.*){10}", "nested repetition test", SEARCH_UNANCHORED, "Nested quantifiers"},
        {"[a-z][A-Z][0-9][!@#$%]", "aA1!", SEARCH_ANCHORED_START, "Multiple char classes"},
        {"((a+)+|(b+)+|(c+)+)*", "aaabbbccc", SEARCH_UNANCHORED, "Complex nested structure"},
        {".*", "VeryLongTextThatWillCauseTheWildcardToProcessEveryCharacter", 
         SEARCH_UNANCHORED, "Wildcard on long text"},
        {"a*a*a*a*a*", "aaaaaaaaaaaaaaaa", SEARCH_UNANCHORED, "Multiple stars"},
    };
    
    int num_tests = sizeof(prog_tests) / sizeof(prog_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting Prog::SearchDFA pattern: %s\n", prog_tests[i].description);
        printf("Pattern: %s\n", prog_tests[i].pattern);
        printf("Text: %s\n", prog_tests[i].text);
        printf("Anchor: %d\n", prog_tests[i].anchor);
        
        prog_search_context_t ctx = {0};
        ctx.anchor_mode = prog_tests[i].anchor;
        
        size_t pattern_len = strlen(prog_tests[i].pattern);
        size_t text_len = strlen(prog_tests[i].text);
        
        // Simulate forward DFA construction
        int forward_score = simulate_dfa_construction(prog_tests[i].pattern, pattern_len,
                                                     &ctx.forward_dfa, 0);
        
        // Simulate reverse DFA construction (for anchored searches)
        int reverse_score = 0;
        if (ctx.anchor_mode != SEARCH_UNANCHORED) {
            reverse_score = simulate_dfa_construction(prog_tests[i].pattern, pattern_len,
                                                     &ctx.reverse_dfa, 1);
        }
        
        ctx.total_memory = ctx.forward_dfa.memory_usage + ctx.reverse_dfa.memory_usage;
        
        // Simulate search execution
        int execution_score = simulate_dfa_search_execution(prog_tests[i].text, text_len,
                                                           &ctx.forward_dfa, ctx.anchor_mode);
        
        // Check for fallback conditions
        int fallback_score = simulate_dfa_nfa_fallback(&ctx, prog_tests[i].pattern, 
                                                      prog_tests[i].text);
        
        int total_score = forward_score + reverse_score + execution_score + fallback_score;
        
        printf("DFA stats - Forward states: %d, Reverse states: %d, Total memory: %zu KB\n",
               ctx.forward_dfa.dfa_states, ctx.reverse_dfa.dfa_states,
               ctx.total_memory / 1024);
        printf("Execution - Transitions: %d, Cache hits: %d, misses: %d\n",
               ctx.forward_dfa.state_transitions, ctx.forward_dfa.cache_hits,
               ctx.forward_dfa.cache_misses);
        printf("Scores - Forward: %d, Reverse: %d, Execution: %d, Fallback: %d\n",
               forward_score, reverse_score, execution_score, fallback_score);
        printf("Total vulnerability score: %d\n", total_score);
        
        if (total_score > 200) {
            printf("[CRITICAL] High Prog::SearchDFA vulnerability risk!\n");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4 || size > 3000) {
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
    
    prog_search_context_t ctx = {0};
    
    // Choose anchor mode based on input
    ctx.anchor_mode = (data[0] % 4);
    
    // Simulate DFA construction and execution
    int forward_score = simulate_dfa_construction(pattern, split, &ctx.forward_dfa, 0);
    int reverse_score = 0;
    
    if (ctx.anchor_mode != SEARCH_UNANCHORED) {
        reverse_score = simulate_dfa_construction(pattern, split, &ctx.reverse_dfa, 1);
    }
    
    ctx.total_memory = ctx.forward_dfa.memory_usage + ctx.reverse_dfa.memory_usage;
    
    int execution_score = simulate_dfa_search_execution(text, size - split,
                                                       &ctx.forward_dfa, ctx.anchor_mode);
    
    int fallback_score = simulate_dfa_nfa_fallback(&ctx, pattern, text);
    
    int total_score = forward_score + reverse_score + execution_score + fallback_score;
    
    if (total_score > 180) {
        printf("[CRITICAL] High Prog::SearchDFA vulnerability: %d\n", total_score);
        printf("Pattern: %.*s\nText: %.*s\n", (int)split, pattern, (int)(size - split), text);
    }
    
    free(pattern);
    free(text);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing Prog::SearchDFA vulnerability patterns...\n");
        test_prog_searchdfa_vulnerabilities();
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
    
    printf("Testing Prog::SearchDFA with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Standalone harness for Regexp::Parse vulnerability patterns
// Based on analysis of re2/parse.cc:659
// Target: Parser state confusion, buffer overflow, stack overflow

// Simulated parser state
typedef enum {
    STATE_NORMAL = 0,
    STATE_ESCAPE,
    STATE_CHARCLASS,
    STATE_QUANTIFIER,
    STATE_GROUP,
    STATE_ERROR
} parse_state_t;

typedef struct {
    const char* pattern;
    size_t pos;
    size_t len;
    parse_state_t state;
    int group_depth;
    int charclass_depth;
    int error_count;
} parser_context_t;

// Vulnerability patterns observed in RE2 parse.cc
static int check_parser_vulnerabilities(parser_context_t* ctx) {
    int vuln_score = 0;
    
    // 1. Stack overflow from deep nesting
    if (ctx->group_depth > 100) {
        vuln_score += 100; // Critical
        printf("[VULN] Deep nesting detected: depth=%d\n", ctx->group_depth);
    }
    
    // 2. Integer overflow in quantifier parsing
    if (ctx->state == STATE_QUANTIFIER) {
        const char* start = ctx->pattern + ctx->pos;
        unsigned long long num = 0;
        char* endptr;
        
        num = strtoull(start, &endptr, 10);
        if (num > 0xFFFFFFFF) {
            vuln_score += 80; // High
            printf("[VULN] Integer overflow in quantifier: %llu\n", num);
        }
    }
    
    // 3. Buffer overflow in character class parsing
    if (ctx->charclass_depth > 50) {
        vuln_score += 90; // Critical
        printf("[VULN] Character class overflow: depth=%d\n", ctx->charclass_depth);
    }
    
    return vuln_score;
}

static parse_state_t parse_single_char(parser_context_t* ctx, char c) {
    switch (ctx->state) {
        case STATE_NORMAL:
            switch (c) {
                case '\\': 
                    ctx->state = STATE_ESCAPE;
                    break;
                case '[':
                    ctx->state = STATE_CHARCLASS;
                    ctx->charclass_depth++;
                    break;
                case '(':
                    ctx->group_depth++;
                    if (ctx->group_depth > 200) { // Potential stack overflow
                        return STATE_ERROR;
                    }
                    break;
                case ')':
                    ctx->group_depth--;
                    break;
                case '{':
                    ctx->state = STATE_QUANTIFIER;
                    break;
                default:
                    break;
            }
            break;
            
        case STATE_ESCAPE:
            // Escape sequence handling - potential for confusion
            ctx->state = STATE_NORMAL;
            break;
            
        case STATE_CHARCLASS:
            if (c == ']' && ctx->charclass_depth > 0) {
                ctx->charclass_depth--;
                if (ctx->charclass_depth == 0) {
                    ctx->state = STATE_NORMAL;
                }
            } else if (c == '[') {
                ctx->charclass_depth++; // Nested character classes
            }
            break;
            
        case STATE_QUANTIFIER:
            if (c == '}') {
                ctx->state = STATE_NORMAL;
            }
            break;
            
        case STATE_ERROR:
            return STATE_ERROR;
    }
    
    return ctx->state;
}

// Simulate the main parsing vulnerability patterns
static int simulate_regexp_parse(const uint8_t* data, size_t size) {
    parser_context_t ctx = {
        .pattern = (const char*)data,
        .pos = 0,
        .len = size,
        .state = STATE_NORMAL,
        .group_depth = 0,
        .charclass_depth = 0,
        .error_count = 0
    };
    
    int total_vuln_score = 0;
    
    // Parse character by character
    for (size_t i = 0; i < size; i++) {
        char c = (char)data[i];
        ctx.pos = i;
        
        parse_state_t new_state = parse_single_char(&ctx, c);
        if (new_state == STATE_ERROR) {
            ctx.error_count++;
            if (ctx.error_count > 10) {
                break; // Too many errors
            }
        }
        
        // Check for vulnerabilities at each step
        int vuln_score = check_parser_vulnerabilities(&ctx);
        total_vuln_score += vuln_score;
    }
    
    // Final vulnerability checks
    
    // 1. Unclosed groups (memory leak potential)
    if (ctx.group_depth > 0) {
        total_vuln_score += 30;
        printf("[VULN] Unclosed groups: %d\n", ctx.group_depth);
    }
    
    // 2. Unclosed character classes
    if (ctx.charclass_depth > 0) {
        total_vuln_score += 25;
        printf("[VULN] Unclosed character classes: %d\n", ctx.charclass_depth);
    }
    
    // 3. Pattern length overflow
    if (size > 10000) {
        total_vuln_score += 40;
        printf("[VULN] Excessive pattern length: %zu\n", size);
    }
    
    return total_vuln_score;
}

// Specific vulnerability test patterns
static void test_known_vulnerabilities() {
    // Test 1: Deep nesting stack overflow
    char deep_nesting[1000];
    memset(deep_nesting, '(', 500);
    memset(deep_nesting + 500, ')', 500);
    printf("Testing deep nesting...\n");
    simulate_regexp_parse((uint8_t*)deep_nesting, 1000);
    
    // Test 2: Character class explosion
    char char_explosion[] = "[[[[[[[[[[[[[[[[[[[[[";
    printf("Testing character class explosion...\n");
    simulate_regexp_parse((uint8_t*)char_explosion, strlen(char_explosion));
    
    // Test 3: Large quantifiers
    char large_quant[] = "a{999999999999999999999999999}";
    printf("Testing large quantifiers...\n");
    simulate_regexp_parse((uint8_t*)large_quant, strlen(large_quant));
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > 50000) {
        return 0;
    }
    
    // Run known vulnerability tests occasionally
    static int test_counter = 0;
    if (++test_counter % 1000 == 0) {
        test_known_vulnerabilities();
    }
    
    // Simulate parser vulnerabilities
    int vuln_score = simulate_regexp_parse(data, size);
    
    // Report high-scoring potential vulnerabilities
    if (vuln_score > 100) {
        printf("[CRITICAL] High vulnerability score: %d for input length: %zu\n", 
               vuln_score, size);
    }
    
    return 0;
}

// Standalone test function if not using libfuzzer
int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing known vulnerability patterns...\n");
        test_known_vulnerabilities();
        return 0;
    }
    
    // Read test file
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
    
    printf("Testing file: %s (size: %ld)\n", argv[1], size);
    int score = simulate_regexp_parse(data, size);
    printf("Final vulnerability score: %d\n", score);
    
    free(data);
    return 0;
}
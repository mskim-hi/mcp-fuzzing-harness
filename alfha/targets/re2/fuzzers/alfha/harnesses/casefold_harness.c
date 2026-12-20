#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

typedef uint32_t Rune;

// Special delta values for case folding
enum {
    EvenOdd = 1,
    OddEven = -1,
    EvenOddSkip = 1<<30,
    OddEvenSkip = (1<<30) + 1
};

typedef struct {
    Rune lo;
    Rune hi;
    int32_t delta;
} CaseFold;

typedef struct {
    size_t algorithmic_complexity_explosions;
    size_t binary_search_failures;
    size_t infinite_loop_detections;
    size_t integer_overflow_attempts;
    size_t malformed_unicode_injections;
    size_t recursive_folding_overflows;
    size_t table_corruption_attempts;
    size_t delta_computation_overflows;
} vulnerability_context_t;

// Simulated Unicode case folding table (subset for testing)
static const CaseFold test_unicode_casefold[] = {
    { 65, 90, 32 },          // A-Z -> a-z
    { 97, 122, -32 },        // a-z -> A-Z
    { 181, 181, 743 },       // µ -> Μ
    { 192, 214, 32 },        // À-Ö -> à-ö
    { 216, 222, 32 },        // Ø-Þ -> ø-þ
    { 224, 246, -32 },       // à-ö -> À-Ö
    { 248, 254, -32 },       // ø-þ -> Ø-Þ
    { 256, 303, EvenOdd },   // Even-odd pairs
    { 313, 328, OddEven },   // Odd-even pairs
    { 330, 375, EvenOdd },   // Even-odd pairs
    { 384, 384, 195 },       // Specific mapping
    { 385, 385, 210 },       // Specific mapping
    { 570, 570, 10795 },     // Large delta
    { 574, 574, 10792 },     // Large delta
    { 575, 576, 10815 },     // Large delta range
    { 8544, 8559, 16 },      // Roman numerals Ⅰ-Ⅿ
    { 8560, 8575, -16 },     // Roman numerals ⅰ-ⅿ
    { 65313, 65338, 32 },    // Fullwidth A-Z
    { 65345, 65370, -32 },   // Fullwidth a-z
};

static const int test_num_unicode_casefold = sizeof(test_unicode_casefold) / sizeof(CaseFold);

// Simulate LookupCaseFold with vulnerability detection
const CaseFold* lookup_casefold_vulnerable(const CaseFold* f, int n, Rune r, 
                                          vulnerability_context_t* ctx) {
    if (!f || n <= 0) {
        ctx->table_corruption_attempts++;
        return NULL;
    }
    
    // Check for malformed Unicode input
    if (r > 0x10FFFF) {  // Maximum valid Unicode code point
        ctx->malformed_unicode_injections++;
        return NULL;
    }
    
    const CaseFold* ef = f + n;
    
    // Prevent infinite loop with iteration counter
    int iterations = 0;
    const int max_iterations = n * 2;  // Should never exceed this
    
    // Binary search implementation
    while (n > 0) {
        iterations++;
        
        // Detect potential infinite loop
        if (iterations > max_iterations) {
            ctx->infinite_loop_detections++;
            break;
        }
        
        // Check for arithmetic overflow in midpoint calculation
        int m = n / 2;
        if (m < 0 || m >= n) {
            ctx->binary_search_failures++;
            break;
        }
        
        // Check array bounds
        if (f + m >= ef) {
            ctx->binary_search_failures++;
            break;
        }
        
        const CaseFold* fm = &f[m];
        
        // Check for corrupted table entry
        if (fm->lo > fm->hi) {
            ctx->table_corruption_attempts++;
            continue;
        }
        
        // Check if r is in the current range
        if (fm->lo <= r && r <= fm->hi) {
            return fm;
        }
        
        if (r < fm->lo) {
            n = m;
        } else {
            // Check for potential overflow in pointer arithmetic
            if (f > ef - (m + 1)) {
                ctx->binary_search_failures++;
                break;
            }
            f += m + 1;
            n -= m + 1;
        }
        
        // Additional safety check
        if (n < 0) {
            ctx->binary_search_failures++;
            break;
        }
    }
    
    // Find first entry after r
    while (f < ef) {
        if (f->lo > r) {
            return f;
        }
        f++;
    }
    
    return NULL;
}

// Simulate ApplyFold with vulnerability detection
Rune apply_fold_vulnerable(const CaseFold* f, Rune r, vulnerability_context_t* ctx) {
    if (!f) {
        ctx->table_corruption_attempts++;
        return r;
    }
    
    // Validate that r is in the fold range
    if (r < f->lo || r > f->hi) {
        ctx->table_corruption_attempts++;
        return r;
    }
    
    switch (f->delta) {
        default: {
            // Check for integer overflow in addition
            if (f->delta > 0 && r > UINT32_MAX - (Rune)f->delta) {
                ctx->integer_overflow_attempts++;
                return r;  // Overflow would occur
            }
            if (f->delta < 0 && r < (Rune)(-f->delta)) {
                ctx->integer_overflow_attempts++;
                return r;  // Underflow would occur
            }
            
            Rune result = r + f->delta;
            
            // Validate result is still a valid Unicode code point
            if (result > 0x10FFFF) {
                ctx->malformed_unicode_injections++;
                return r;
            }
            
            return result;
        }
        
        case EvenOddSkip: {
            // Check for potential overflow in modulo calculation
            if (r < f->lo) {
                ctx->delta_computation_overflows++;
                return r;
            }
            
            Rune offset = r - f->lo;
            if (offset % 2) {
                return r;  // Skip odd positions
            }
            // Fall through to EvenOdd
        }
        [[fallthrough]];
        case EvenOdd:
            if (r % 2 == 0) {
                if (r == UINT32_MAX) {
                    ctx->integer_overflow_attempts++;
                    return r;
                }
                return r + 1;
            } else {
                if (r == 0) {
                    ctx->integer_overflow_attempts++;
                    return r;
                }
                return r - 1;
            }
            
        case OddEvenSkip: {
            // Check for potential overflow in modulo calculation
            if (r < f->lo) {
                ctx->delta_computation_overflows++;
                return r;
            }
            
            Rune offset = r - f->lo;
            if (offset % 2) {
                return r;  // Skip odd positions
            }
            // Fall through to OddEven
        }
        [[fallthrough]];
        case OddEven:
            if (r % 2 == 1) {
                if (r == UINT32_MAX) {
                    ctx->integer_overflow_attempts++;
                    return r;
                }
                return r + 1;
            } else {
                if (r == 0) {
                    ctx->integer_overflow_attempts++;
                    return r;
                }
                return r - 1;
            }
    }
}

// Simulate cycle folding with recursion depth tracking
Rune cycle_fold_rune_vulnerable(Rune r, vulnerability_context_t* ctx, int depth) {
    // Prevent infinite recursion
    if (depth > 100) {
        ctx->recursive_folding_overflows++;
        return r;
    }
    
    const CaseFold* f = lookup_casefold_vulnerable(test_unicode_casefold, 
                                                  test_num_unicode_casefold, r, ctx);
    if (f == NULL || r < f->lo) {
        return r;
    }
    
    Rune folded = apply_fold_vulnerable(f, r, ctx);
    
    // Check for cycles that could cause infinite loops
    if (folded == r) {
        return r;  // Fixed point
    }
    
    // Detect potential exponential behavior
    static int cycle_count = 0;
    cycle_count++;
    if (cycle_count > 10000) {
        ctx->algorithmic_complexity_explosions++;
        cycle_count = 0;
        return r;
    }
    
    return folded;
}

// Test complex Unicode folding patterns
int test_complex_folding_patterns(const uint8_t* data, size_t size, 
                                 vulnerability_context_t* ctx) {
    if (!data || size < 4) return 0;
    
    int tests_run = 0;
    
    // Test 1: Sequential character folding
    for (size_t i = 0; i + 4 <= size; i += 4) {
        Rune r = ((Rune)data[i] << 24) | ((Rune)data[i+1] << 16) | 
                 ((Rune)data[i+2] << 8) | data[i+3];
        
        // Limit to valid Unicode range for most tests
        r = r % 0x110000;
        
        Rune result = cycle_fold_rune_vulnerable(r, ctx, 0);
        tests_run++;
        
        // Test folding the result again (cycle detection)
        Rune double_fold = cycle_fold_rune_vulnerable(result, ctx, 0);
        tests_run++;
        
        if (tests_run > 1000) break;  // Limit to prevent excessive testing
    }
    
    return tests_run;
}

// Test edge case Unicode values
int test_unicode_edge_cases(vulnerability_context_t* ctx) {
    int tests_run = 0;
    
    // Edge case values
    Rune edge_cases[] = {
        0x0000,          // NULL character
        0x007F,          // DEL character
        0x0080,          // First non-ASCII
        0xFFFF,          // End of BMP
        0x10000,         // First supplementary
        0x10FFFF,        // Maximum valid Unicode
        0x110000,        // Invalid (too large)
        0xFFFFFFFF,      // Maximum uint32
        // Specific problematic values
        0xD800,          // High surrogate start
        0xDFFF,          // Low surrogate end
        0xFFFE,          // Non-character
        0xFFFF,          // Non-character
    };
    
    size_t num_edge_cases = sizeof(edge_cases) / sizeof(Rune);
    
    for (size_t i = 0; i < num_edge_cases; i++) {
        Rune r = edge_cases[i];
        
        // Test lookup
        const CaseFold* f = lookup_casefold_vulnerable(test_unicode_casefold, 
                                                      test_num_unicode_casefold, r, ctx);
        
        if (f) {
            // Test folding
            Rune result = apply_fold_vulnerable(f, r, ctx);
            tests_run++;
            
            // Test multiple iterations
            for (int j = 0; j < 10; j++) {
                result = cycle_fold_rune_vulnerable(result, ctx, j);
                tests_run++;
            }
        }
    }
    
    return tests_run;
}

// Test corrupted table scenarios
int test_corrupted_tables(vulnerability_context_t* ctx) {
    int tests_run = 0;
    
    // Create corrupted table
    CaseFold corrupted_table[] = {
        { 100, 50, 32 },         // Invalid: lo > hi
        { 0, UINT32_MAX, 1 },    // Huge range
        { 65, 90, INT32_MAX },   // Maximum delta
        { 97, 122, INT32_MIN },  // Minimum delta
        { UINT32_MAX, UINT32_MAX, 0 },  // Maximum rune
    };
    
    int corrupted_size = sizeof(corrupted_table) / sizeof(CaseFold);
    
    for (Rune r = 0; r < 1000; r++) {
        const CaseFold* f = lookup_casefold_vulnerable(corrupted_table, corrupted_size, r, ctx);
        if (f) {
            apply_fold_vulnerable(f, r, ctx);
        }
        tests_run++;
    }
    
    return tests_run;
}

// Main test function
int test_casefold_vulnerability(const uint8_t* data, size_t size, vulnerability_context_t* ctx) {
    if (!data || size < 4) return 0;
    
    int total_tests = 0;
    
    // Test complex folding patterns
    total_tests += test_complex_folding_patterns(data, size, ctx);
    
    // Test Unicode edge cases
    total_tests += test_unicode_edge_cases(ctx);
    
    // Test corrupted tables
    total_tests += test_corrupted_tables(ctx);
    
    // Test binary search edge cases
    for (size_t i = 0; i + 4 <= size && i < 100; i += 4) {
        Rune r = ((Rune)data[i] << 24) | ((Rune)data[i+1] << 16) | 
                 ((Rune)data[i+2] << 8) | data[i+3];
        
        // Test with empty table
        lookup_casefold_vulnerable(NULL, 0, r, ctx);
        
        // Test with negative size
        lookup_casefold_vulnerable(test_unicode_casefold, -1, r, ctx);
        
        // Test with table size mismatch
        lookup_casefold_vulnerable(test_unicode_casefold, 999999, r, ctx);
        
        total_tests += 3;
    }
    
    // Test algorithmic complexity with pattern designed to cause worst-case behavior
    for (int i = 0; i < 10000; i++) {
        // Test binary search worst case (always miss)
        Rune r = 1000000 + i;  // Values not in table
        lookup_casefold_vulnerable(test_unicode_casefold, test_num_unicode_casefold, r, ctx);
        
        total_tests++;
        
        if (total_tests > 50000) break;  // Prevent excessive computation
    }
    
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
    
    vulnerability_context_t ctx = {0};
    
    // Run multiple test patterns
    for (int i = 0; i < 40 && i * 256 < size; i++) {
        test_casefold_vulnerability(data + i * 256, 
                                  (size - i * 256) < 2048 ? (size - i * 256) : 2048, 
                                  &ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += ctx.algorithmic_complexity_explosions * 95;
    vulnerability_score += ctx.binary_search_failures * 85;
    vulnerability_score += ctx.infinite_loop_detections * 100;
    vulnerability_score += ctx.integer_overflow_attempts * 90;
    vulnerability_score += ctx.malformed_unicode_injections * 80;
    vulnerability_score += ctx.recursive_folding_overflows * 85;
    vulnerability_score += ctx.table_corruption_attempts * 75;
    vulnerability_score += ctx.delta_computation_overflows * 80;
    
    printf("CaseFold Vulnerability Analysis:\n");
    printf("Algorithmic complexity explosions: %zu (Score: +%zu)\n", ctx.algorithmic_complexity_explosions, ctx.algorithmic_complexity_explosions * 95);
    printf("Binary search failures: %zu (Score: +%zu)\n", ctx.binary_search_failures, ctx.binary_search_failures * 85);
    printf("Infinite loop detections: %zu (Score: +%zu)\n", ctx.infinite_loop_detections, ctx.infinite_loop_detections * 100);
    printf("Integer overflow attempts: %zu (Score: +%zu)\n", ctx.integer_overflow_attempts, ctx.integer_overflow_attempts * 90);
    printf("Malformed Unicode injections: %zu (Score: +%zu)\n", ctx.malformed_unicode_injections, ctx.malformed_unicode_injections * 80);
    printf("Recursive folding overflows: %zu (Score: +%zu)\n", ctx.recursive_folding_overflows, ctx.recursive_folding_overflows * 85);
    printf("Table corruption attempts: %zu (Score: +%zu)\n", ctx.table_corruption_attempts, ctx.table_corruption_attempts * 75);
    printf("Delta computation overflows: %zu (Score: +%zu)\n", ctx.delta_computation_overflows, ctx.delta_computation_overflows * 80);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 300) ? 1 : 0;
}
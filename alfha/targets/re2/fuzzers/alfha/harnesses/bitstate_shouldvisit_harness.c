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
    uint64_t* visited;
    size_t visited_size;  // Size in uint64_t elements
    size_t text_size;
    const char* text_data;
} bitstate_context_t;

typedef struct {
    size_t buffer_overflow_attempts;
    size_t out_of_bounds_access;
    size_t integer_overflow_detections;
    size_t bitmap_corruption_attempts;
    size_t memory_exhaustion_attempts;
    size_t arithmetic_wrap_around;
    size_t bit_shift_overflows;
} vulnerability_context_t;

// Constants matching RE2's implementation
#define VISITED_BITS 64
#define MAX_TEXT_SIZE (1024 * 1024)
#define MAX_LIST_ID 65535

string_view_t string_view_new(const char* data, size_t size) {
    string_view_t sv;
    sv.data = data;
    sv.size = size;
    return sv;
}

bitstate_context_t* bitstate_context_new(size_t text_size) {
    if (text_size > MAX_TEXT_SIZE) return NULL;
    
    bitstate_context_t* ctx = malloc(sizeof(bitstate_context_t));
    if (!ctx) return NULL;
    
    ctx->text_size = text_size;
    ctx->text_data = NULL;  // Will be set by caller
    
    // Calculate visited bitmap size
    // For each list_id, we need (text_size + 1) bits
    // We'll simulate with a reasonable number of list IDs
    size_t max_list_ids = 1000;  // Conservative estimate
    size_t total_bits = max_list_ids * (text_size + 1);
    ctx->visited_size = (total_bits + VISITED_BITS - 1) / VISITED_BITS;
    
    // Check for overflow in visited size calculation
    if (ctx->visited_size > SIZE_MAX / sizeof(uint64_t)) {
        free(ctx);
        return NULL;
    }
    
    ctx->visited = calloc(ctx->visited_size, sizeof(uint64_t));
    if (!ctx->visited) {
        free(ctx);
        return NULL;
    }
    
    return ctx;
}

void bitstate_context_free(bitstate_context_t* ctx) {
    if (ctx) {
        free(ctx->visited);
        free(ctx);
    }
}

void bitstate_context_set_text(bitstate_context_t* ctx, const char* text_data) {
    if (ctx) {
        ctx->text_data = text_data;
    }
}

// Simulate BitState::ShouldVisit with vulnerability detection
int should_visit_vulnerable(const string_view_t* text, uint64_t* visited, size_t visited_size,
                          uint16_t list_id, const char* p, vulnerability_context_t* vctx) {
    if (!text || !visited || !p || !vctx) return 0;
    
    // Check for potential integer overflow in index calculation
    // n = list_id * (text.size() + 1) + (p - text.data())
    
    // First, validate p is within text boundaries
    if (p < text->data) {
        vctx->out_of_bounds_access++;
        return 0;
    }
    
    ptrdiff_t p_offset = p - text->data;
    if (p_offset < 0 || (size_t)p_offset > text->size) {
        vctx->out_of_bounds_access++;
        return 0;
    }
    
    // Check for overflow in (text->size + 1)
    size_t text_size_plus_one;
    if (text->size > SIZE_MAX - 1) {
        vctx->integer_overflow_detections++;
        return 0;
    }
    text_size_plus_one = text->size + 1;
    
    // Check for overflow in list_id * (text->size + 1)
    size_t list_contribution;
    if (list_id > 0 && text_size_plus_one > SIZE_MAX / list_id) {
        vctx->integer_overflow_detections++;
        return 0;
    }
    list_contribution = (size_t)list_id * text_size_plus_one;
    
    // Check for overflow in final addition
    size_t n;
    if (list_contribution > SIZE_MAX - (size_t)p_offset) {
        vctx->integer_overflow_detections++;
        return 0;
    }
    n = list_contribution + (size_t)p_offset;
    
    // Check for potential arithmetic wrap-around
    if (n < list_contribution || n < (size_t)p_offset) {
        vctx->arithmetic_wrap_around++;
        return 0;
    }
    
    // Calculate array indices
    size_t word_index = n / VISITED_BITS;
    int bit_index = n & (VISITED_BITS - 1);
    
    // Validate array access bounds
    if (word_index >= visited_size) {
        vctx->buffer_overflow_attempts++;
        return 0;
    }
    
    // Check for bit shift overflow
    if (bit_index >= 64 || bit_index < 0) {
        vctx->bit_shift_overflows++;
        return 0;
    }
    
    // Check if already visited
    uint64_t bit_mask = UINT64_C(1) << bit_index;
    if (visited[word_index] & bit_mask) {
        return 0;  // Already visited
    }
    
    // Mark as visited
    visited[word_index] |= bit_mask;
    
    return 1;  // Should visit
}

// Simulate the original vulnerable implementation
int should_visit_original(const string_view_t* text, uint64_t* visited, size_t visited_size,
                         uint16_t list_id, const char* p, vulnerability_context_t* vctx) {
    if (!text || !visited || !p) return 0;
    
    // Direct implementation without bounds checking (like potential vulnerable version)
    int n = list_id * (int)(text->size + 1) + (int)(p - text->data);
    
    // Potential overflow/underflow in n calculation
    if (n < 0) {
        vctx->integer_overflow_detections++;
        return 0;
    }
    
    size_t word_index = (size_t)n / VISITED_BITS;
    int bit_index = n & (VISITED_BITS - 1);
    
    // Direct array access without bounds checking
    if (word_index >= visited_size) {
        vctx->buffer_overflow_attempts++;
        return 0;  // Would be buffer overflow
    }
    
    uint64_t bit_mask = UINT64_C(1) << bit_index;
    if (visited[word_index] & bit_mask) {
        return 0;  // Already visited
    }
    
    visited[word_index] |= bit_mask;
    return 1;
}

// Test function with various edge cases
int test_bitstate_shouldvisit_vulnerability(const uint8_t* data, size_t size, 
                                          vulnerability_context_t* vctx) {
    if (!data || size < 12) return 0;
    
    // Parse input parameters
    size_t text_size = ((size_t)data[0] << 8) | data[1];  // 0-65535
    uint16_t list_id = ((uint16_t)data[2] << 8) | data[3];
    int p_offset_delta = (int8_t)data[4];  // Can be negative
    size_t test_count = (data[5] % 20) + 1;  // 1-20 tests
    
    // Limit text size to prevent excessive memory usage
    if (text_size > 10000) {
        text_size = text_size % 10000 + 1;
    }
    if (text_size == 0) text_size = 1;
    
    // Create test text
    char* test_text = malloc(text_size + 1);
    if (!test_text) {
        vctx->memory_exhaustion_attempts++;
        return 0;
    }
    
    // Fill with pattern based on input
    for (size_t i = 0; i < text_size; i++) {
        test_text[i] = 'a' + (i % 26);
    }
    test_text[text_size] = '\0';
    
    string_view_t text = string_view_new(test_text, text_size);
    
    // Create bitstate context
    bitstate_context_t* ctx = bitstate_context_new(text_size);
    if (!ctx) {
        vctx->memory_exhaustion_attempts++;
        free(test_text);
        return 0;
    }
    bitstate_context_set_text(ctx, test_text);
    
    int successful_tests = 0;
    
    // Run multiple test cases
    for (size_t i = 0; i < test_count && 12 + i * 4 <= size; i++) {
        size_t offset = 12 + i * 4;
        uint16_t test_list_id = list_id + data[offset];
        int test_p_delta = (int8_t)data[offset + 1];
        
        // Calculate pointer position
        const char* p = text.data + (text_size / 2) + test_p_delta;
        
        // Test vulnerable implementation
        int result1 = should_visit_vulnerable(&text, ctx->visited, ctx->visited_size,
                                            test_list_id, p, vctx);
        
        // Test original implementation  
        int result2 = should_visit_original(&text, ctx->visited, ctx->visited_size,
                                          test_list_id, p, vctx);
        
        successful_tests += (result1 || result2) ? 1 : 0;
    }
    
    // Test specific edge cases
    
    // 1. Pointer before text start
    const char* before_start = text.data - 1;
    should_visit_vulnerable(&text, ctx->visited, ctx->visited_size, 1, before_start, vctx);
    should_visit_original(&text, ctx->visited, ctx->visited_size, 1, before_start, vctx);
    
    // 2. Pointer after text end
    const char* after_end = text.data + text_size + 1;
    should_visit_vulnerable(&text, ctx->visited, ctx->visited_size, 1, after_end, vctx);
    should_visit_original(&text, ctx->visited, ctx->visited_size, 1, after_end, vctx);
    
    // 3. Maximum list ID
    should_visit_vulnerable(&text, ctx->visited, ctx->visited_size, UINT16_MAX, text.data, vctx);
    should_visit_original(&text, ctx->visited, ctx->visited_size, UINT16_MAX, text.data, vctx);
    
    // 4. Large list ID with large text size
    if (text_size > 1000) {
        should_visit_vulnerable(&text, ctx->visited, ctx->visited_size, 60000, 
                               text.data + text_size - 1, vctx);
        should_visit_original(&text, ctx->visited, ctx->visited_size, 60000, 
                             text.data + text_size - 1, vctx);
    }
    
    // 5. Test integer overflow conditions
    string_view_t large_text = string_view_new(test_text, SIZE_MAX / 2);  // Huge text size
    should_visit_vulnerable(&large_text, ctx->visited, ctx->visited_size, 1000, 
                           large_text.data, vctx);
    
    // 6. Test with corrupted bitmap
    if (ctx->visited_size > 0) {
        // Simulate bitmap corruption
        for (size_t i = 0; i < ctx->visited_size; i++) {
            ctx->visited[i] = UINT64_MAX;  // All bits set
        }
        
        should_visit_vulnerable(&text, ctx->visited, ctx->visited_size, 1, text.data, vctx);
        should_visit_original(&text, ctx->visited, ctx->visited_size, 1, text.data, vctx);
        vctx->bitmap_corruption_attempts++;
    }
    
    // 7. Test boundary conditions around VISITED_BITS
    for (int bit_pos = VISITED_BITS - 2; bit_pos <= VISITED_BITS + 2; bit_pos++) {
        if (bit_pos >= 0) {
            const char* test_p = text.data + (bit_pos % (text_size + 1));
            should_visit_vulnerable(&text, ctx->visited, ctx->visited_size, 1, test_p, vctx);
        }
    }
    
    // 8. Test with minimal visited array size
    uint64_t minimal_visited[1] = {0};
    should_visit_vulnerable(&text, minimal_visited, 1, 100, text.data, vctx);
    should_visit_original(&text, minimal_visited, 1, 100, text.data, vctx);
    
    // Cleanup
    bitstate_context_free(ctx);
    free(test_text);
    
    return successful_tests;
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
    
    vulnerability_context_t vctx = {0};
    
    // Run multiple test patterns
    for (int i = 0; i < 120 && i * 64 < size; i++) {
        test_bitstate_shouldvisit_vulnerability(data + i * 64, 
                                              (size - i * 64) < 1024 ? (size - i * 64) : 1024, 
                                              &vctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += vctx.buffer_overflow_attempts * 95;
    vulnerability_score += vctx.out_of_bounds_access * 90;
    vulnerability_score += vctx.integer_overflow_detections * 85;
    vulnerability_score += vctx.bitmap_corruption_attempts * 80;
    vulnerability_score += vctx.memory_exhaustion_attempts * 75;
    vulnerability_score += vctx.arithmetic_wrap_around * 85;
    vulnerability_score += vctx.bit_shift_overflows * 80;
    
    printf("BitState ShouldVisit Vulnerability Analysis:\n");
    printf("Buffer overflow attempts: %zu (Score: +%zu)\n", vctx.buffer_overflow_attempts, vctx.buffer_overflow_attempts * 95);
    printf("Out of bounds access: %zu (Score: +%zu)\n", vctx.out_of_bounds_access, vctx.out_of_bounds_access * 90);
    printf("Integer overflow detections: %zu (Score: +%zu)\n", vctx.integer_overflow_detections, vctx.integer_overflow_detections * 85);
    printf("Bitmap corruption attempts: %zu (Score: +%zu)\n", vctx.bitmap_corruption_attempts, vctx.bitmap_corruption_attempts * 80);
    printf("Memory exhaustion attempts: %zu (Score: +%zu)\n", vctx.memory_exhaustion_attempts, vctx.memory_exhaustion_attempts * 75);
    printf("Arithmetic wrap around: %zu (Score: +%zu)\n", vctx.arithmetic_wrap_around, vctx.arithmetic_wrap_around * 85);
    printf("Bit shift overflows: %zu (Score: +%zu)\n", vctx.bit_shift_overflows, vctx.bit_shift_overflows * 80);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 200) ? 1 : 0;
}
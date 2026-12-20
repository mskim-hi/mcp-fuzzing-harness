#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

typedef enum {
    ANCHOR_UNANCHORED = 0,
    ANCHOR_START,
    ANCHOR_BOTH
} anchor_type_t;

typedef enum {
    MATCH_FIRST = 0,
    MATCH_LONGEST,
    MATCH_FULL
} match_kind_t;

typedef struct {
    const char* data;
    size_t size;
} string_view_t;

typedef struct {
    int* bitmap;
    size_t bitmap_size;
    int prog_list_count;
    int text_length;
    int allocated;
} bitstate_t;

typedef struct {
    int inst_count;
    int list_count;
    int can_bitstate;
    size_t max_mem;
} prog_t;

typedef struct {
    size_t memory_exhaustion;
    size_t integer_overflows;
    size_t bitmap_allocation_failures;
    size_t excessive_memory_usage;
    size_t search_failures;
} vulnerability_context_t;

string_view_t string_view_new(const char* data, size_t size) {
    string_view_t sv;
    sv.data = data;
    sv.size = size;
    return sv;
}

const char* string_view_end_ptr(const string_view_t* sv) {
    return sv ? sv->data + sv->size : NULL;
}

prog_t* prog_new(int inst_count, size_t max_mem) {
    prog_t* prog = malloc(sizeof(prog_t));
    if (!prog) return NULL;
    
    prog->inst_count = inst_count;
    prog->list_count = inst_count + 1;  // Approximate
    prog->can_bitstate = (inst_count < 500);  // Reasonable limit
    prog->max_mem = max_mem;
    
    return prog;
}

void prog_free(prog_t* prog) {
    free(prog);
}

bitstate_t* bitstate_new(prog_t* prog, vulnerability_context_t* ctx) {
    if (!prog) return NULL;
    
    bitstate_t* bs = malloc(sizeof(bitstate_t));
    if (!bs) {
        ctx->memory_exhaustion++;
        return NULL;
    }
    
    bs->prog_list_count = prog->list_count;
    bs->text_length = 0;  // Will be set later
    bs->bitmap = NULL;
    bs->bitmap_size = 0;
    bs->allocated = 0;
    
    return bs;
}

void bitstate_free(bitstate_t* bs) {
    if (bs) {
        free(bs->bitmap);
        free(bs);
    }
}

// Calculate bitmap size with overflow checking
int bitstate_allocate_bitmap(bitstate_t* bs, int text_len, vulnerability_context_t* ctx) {
    if (!bs) return 0;
    
    bs->text_length = text_len;
    
    // Check for integer overflow in size calculation
    // nvisited = prog_list_count * (text_len + 1)
    if (bs->prog_list_count > 0) {
        size_t max_text_len = SIZE_MAX / bs->prog_list_count;
        if (text_len >= max_text_len) {
            ctx->integer_overflows++;
            return 0;
        }
    }
    
    size_t nvisited_bits = bs->prog_list_count * (text_len + 1);
    
    // Check for reasonable memory usage limits
    if (nvisited_bits > 100 * 1024 * 1024) {  // 100M bits = ~12MB
        ctx->excessive_memory_usage++;
        return 0;
    }
    
    // Convert bits to bytes (rounded up)
    size_t nvisited_bytes = (nvisited_bits + 7) / 8;
    
    // Check for allocation size overflow
    if (nvisited_bytes > SIZE_MAX - sizeof(int)) {
        ctx->integer_overflows++;
        return 0;
    }
    
    // Allocate bitmap
    int* new_bitmap = malloc(nvisited_bytes);
    if (!new_bitmap) {
        ctx->bitmap_allocation_failures++;
        return 0;
    }
    
    // Clear bitmap
    memset(new_bitmap, 0, nvisited_bytes);
    
    // Update bitstate
    free(bs->bitmap);
    bs->bitmap = new_bitmap;
    bs->bitmap_size = nvisited_bytes;
    bs->allocated = 1;
    
    return 1;
}

// Simulate bitstate search with memory management checks
int bitstate_search(bitstate_t* bs, const string_view_t* text, 
                   const string_view_t* context, int anchored, int longest,
                   string_view_t* match, int nmatch, vulnerability_context_t* ctx) {
    if (!bs || !text || !context) return 0;
    
    int text_len = text->size;
    
    // Allocate bitmap for this search
    if (!bitstate_allocate_bitmap(bs, text_len, ctx)) {
        return 0;
    }
    
    // Check for excessive text length
    if (text_len > 1024 * 1024) {  // 1MB text limit
        ctx->excessive_memory_usage++;
        return 0;
    }
    
    // Check for excessive number of program lists
    if (bs->prog_list_count > 10000) {
        ctx->excessive_memory_usage++;
        return 0;
    }
    
    // Simulate search process with memory bounds checking
    int search_iterations = 0;
    const int max_iterations = text_len * bs->prog_list_count;
    
    // Check for potential iteration overflow
    if (text_len > 0 && bs->prog_list_count > INT_MAX / text_len) {
        ctx->integer_overflows++;
        return 0;
    }
    
    // Bound maximum iterations to prevent excessive computation
    if (max_iterations > 10000000) {  // 10M iterations max
        ctx->excessive_memory_usage++;
        return 0;
    }
    
    // Simulate visiting different (prog_list, position) combinations
    for (int pos = 0; pos <= text_len && search_iterations < max_iterations; pos++) {
        for (int list_id = 0; list_id < bs->prog_list_count && search_iterations < max_iterations; list_id++) {
            search_iterations++;
            
            // Calculate bitmap index
            size_t bit_index = list_id * (text_len + 1) + pos;
            size_t byte_index = bit_index / 8;
            int bit_offset = bit_index % 8;
            
            // Check bounds
            if (byte_index >= bs->bitmap_size) {
                ctx->memory_exhaustion++;
                return 0;
            }
            
            // Check if we've visited this state before
            unsigned char* bitmap_bytes = (unsigned char*)bs->bitmap;
            if (bitmap_bytes[byte_index] & (1 << bit_offset)) {
                continue;  // Already visited
            }
            
            // Mark as visited
            bitmap_bytes[byte_index] |= (1 << bit_offset);
            
            // Simulate finding a match
            if (anchored && pos == 0) {
                // Anchored match at start
                if (match && nmatch > 0) {
                    match[0] = string_view_new(text->data, pos + 1);
                }
                if (!longest) {
                    return 1;  // First match
                }
            } else if (!anchored && pos < text_len) {
                // Unanchored match
                if (match && nmatch > 0) {
                    match[0] = string_view_new(text->data + pos, text_len - pos);
                }
                if (!longest) {
                    return 1;  // First match
                }
            }
        }
    }
    
    // Check if search was cut short
    if (search_iterations >= max_iterations) {
        ctx->search_failures++;
        return 0;
    }
    
    return 1;  // Search completed successfully
}

// Simulate Prog::SearchBitState with vulnerability detection
int simulate_prog_search_bitstate(prog_t* prog, const string_view_t* text,
                                 const string_view_t* context, anchor_type_t anchor,
                                 match_kind_t kind, string_view_t* match, int nmatch,
                                 vulnerability_context_t* ctx) {
    if (!prog || !text || !context) return 0;
    
    // Check if program can use BitState
    if (!prog->can_bitstate) {
        ctx->search_failures++;
        return 0;
    }
    
    // Handle full match case
    string_view_t sp0 = {0};
    if (kind == MATCH_FULL) {
        anchor = ANCHOR_START;
        if (nmatch < 1) {
            match = &sp0;
            nmatch = 1;
        }
    }
    
    // Create BitState
    bitstate_t* bs = bitstate_new(prog, ctx);
    if (!bs) {
        return 0;
    }
    
    // Run the search
    int anchored = (anchor == ANCHOR_START || anchor == ANCHOR_BOTH);
    int longest = (kind != MATCH_FIRST);
    
    int result = bitstate_search(bs, text, context, anchored, longest, 
                               match, nmatch, ctx);
    
    if (result && kind == MATCH_FULL && match && nmatch > 0) {
        // Check that full match covers entire text
        const char* match_end = string_view_end_ptr(&match[0]);
        const char* text_end = string_view_end_ptr(text);
        if (match_end != text_end) {
            result = 0;
        }
    }
    
    bitstate_free(bs);
    return result;
}

int test_prog_search_bitstate_vulnerability(const uint8_t* data, size_t size, 
                                           vulnerability_context_t* ctx) {
    if (!data || size < 8) return 0;
    
    // Parse input parameters
    int inst_count = (data[0] % 100) + 1;     // 1-100 instructions
    size_t text_len = data[1] % 128 + 1;      // 1-128 characters
    size_t context_len = text_len + (data[2] % 64); // Context >= text
    anchor_type_t anchor = data[3] % 3;       // 0-2
    match_kind_t kind = data[4] % 3;          // 0-2
    int nmatch = (data[5] % 8) + 1;           // 1-8 matches
    size_t max_mem = 1024 * 1024;             // 1MB max
    
    if (size < 6 + text_len) return 0;
    
    // Create program
    prog_t* prog = prog_new(inst_count, max_mem);
    if (!prog) return 0;
    
    // Extract text and context
    string_view_t text = string_view_new((const char*)(data + 6), text_len);
    
    char* context_buf = malloc(context_len + 1);
    if (!context_buf) {
        prog_free(prog);
        return 0;
    }
    
    memcpy(context_buf, data + 6, text_len);
    if (context_len > text_len) {
        size_t extra_len = context_len - text_len;
        if (6 + text_len + extra_len <= size) {
            memcpy(context_buf + text_len, data + 6 + text_len, extra_len);
        } else {
            memset(context_buf + text_len, 'x', extra_len);
        }
    }
    context_buf[context_len] = '\0';
    
    string_view_t context = string_view_new(context_buf, context_len);
    
    // Allocate match array
    string_view_t* match = malloc(nmatch * sizeof(string_view_t));
    if (!match) {
        free(context_buf);
        prog_free(prog);
        return 0;
    }
    
    // Test search
    int result = simulate_prog_search_bitstate(prog, &text, &context, anchor, 
                                             kind, match, nmatch, ctx);
    
    // Test with edge cases
    
    // 1. Very large instruction count
    prog_t* large_prog = prog_new(50000, max_mem);
    if (large_prog) {
        simulate_prog_search_bitstate(large_prog, &text, &context, anchor, 
                                    kind, match, nmatch, ctx);
        prog_free(large_prog);
    }
    
    // 2. Very long text
    char* long_text = malloc(10001);
    if (long_text) {
        memset(long_text, 'a', 10000);
        long_text[10000] = '\0';
        string_view_t long_sv = string_view_new(long_text, 10000);
        simulate_prog_search_bitstate(prog, &long_sv, &long_sv, anchor, 
                                    kind, match, nmatch, ctx);
        free(long_text);
    }
    
    // 3. Edge case with maximum values
    prog_t* edge_prog = prog_new(INT_MAX / 1000, max_mem);
    if (edge_prog) {
        string_view_t small_text = string_view_new("test", 4);
        simulate_prog_search_bitstate(edge_prog, &small_text, &small_text, anchor, 
                                    kind, match, nmatch, ctx);
        prog_free(edge_prog);
    }
    
    // Cleanup
    free(match);
    free(context_buf);
    prog_free(prog);
    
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
        test_prog_search_bitstate_vulnerability(data + i * 16, 
                                              (size - i * 16) < 512 ? (size - i * 16) : 512, 
                                              &ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += ctx.memory_exhaustion * 85;
    vulnerability_score += ctx.integer_overflows * 95;
    vulnerability_score += ctx.bitmap_allocation_failures * 80;
    vulnerability_score += ctx.excessive_memory_usage * 75;
    vulnerability_score += ctx.search_failures * 60;
    
    printf("Prog SearchBitState Vulnerability Analysis:\n");
    printf("Memory exhaustion: %zu (Score: +%zu)\n", ctx.memory_exhaustion, ctx.memory_exhaustion * 85);
    printf("Integer overflows: %zu (Score: +%zu)\n", ctx.integer_overflows, ctx.integer_overflows * 95);
    printf("Bitmap allocation failures: %zu (Score: +%zu)\n", ctx.bitmap_allocation_failures, ctx.bitmap_allocation_failures * 80);
    printf("Excessive memory usage: %zu (Score: +%zu)\n", ctx.excessive_memory_usage, ctx.excessive_memory_usage * 75);
    printf("Search failures: %zu (Score: +%zu)\n", ctx.search_failures, ctx.search_failures * 60);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 200) ? 1 : 0;
}
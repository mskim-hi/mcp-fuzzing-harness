#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;
    
    // Extract parameters from first bytes
    FriBidiFlags flags = (FriBidiFlags)(data[0] | (data[1] << 8));
    FriBidiParType base_dir = (FriBidiParType)(data[2] % 3);
    FriBidiStrIndex offset = data[3] % 100; // Keep offset reasonable
    
    // Calculate string length from remaining data  
    FriBidiStrIndex str_len = (size - 4) / 3; // Divide by 3 for type, level, char
    if (str_len == 0 || str_len > 5000) return 0; // Limit to prevent excessive memory usage
    
    // Allocate arrays
    FriBidiCharType *bidi_types = malloc(str_len * sizeof(FriBidiCharType));
    FriBidiLevel *embedding_levels = malloc(str_len * sizeof(FriBidiLevel));
    FriBidiChar *visual_str = malloc(str_len * sizeof(FriBidiChar));
    FriBidiStrIndex *map = malloc(str_len * sizeof(FriBidiStrIndex));
    
    if (!bidi_types || !embedding_levels || !visual_str || !map) {
        free(bidi_types);
        free(embedding_levels);
        free(visual_str);
        free(map);
        return 0;
    }
    
    // Initialize arrays from fuzzer data
    for (FriBidiStrIndex i = 0; i < str_len; i++) {
        size_t data_offset = 4 + (i * 3);
        if (data_offset + 2 < size) {
            bidi_types[i] = (FriBidiCharType)(data[data_offset] % 23); // FriBidi type range
            embedding_levels[i] = data[data_offset + 1] % 62; // Max bidi level
            visual_str[i] = (FriBidiChar)(data[data_offset + 2] | 0x0600); // Arabic range
        } else {
            bidi_types[i] = FRIBIDI_TYPE_ON;
            embedding_levels[i] = 0;
            visual_str[i] = 0x0041; // Latin A
        }
        map[i] = i; // Initialize map as identity
    }
    
    // Adjust offset if it's larger than string length
    if (offset >= str_len) offset = str_len / 2;
    
    // Test 1: Normal reordering operation
    FriBidiLevel max_level = fribidi_reorder_line(
        flags,
        bidi_types,
        str_len,
        offset,
        base_dir,
        embedding_levels,
        visual_str,
        map
    );
    
    // Test 2: With NULL map
    FriBidiLevel *levels_copy = malloc(str_len * sizeof(FriBidiLevel));
    FriBidiChar *visual_copy = malloc(str_len * sizeof(FriBidiChar));
    if (levels_copy && visual_copy) {
        memcpy(levels_copy, embedding_levels, str_len * sizeof(FriBidiLevel));
        memcpy(visual_copy, visual_str, str_len * sizeof(FriBidiChar));
        fribidi_reorder_line(flags, bidi_types, str_len, offset, base_dir, levels_copy, visual_copy, NULL);
        free(levels_copy);
        free(visual_copy);
    }
    
    // Test 3: Zero length
    fribidi_reorder_line(flags, bidi_types, 0, 0, base_dir, embedding_levels, visual_str, map);
    
    // Test 4: Large offset value
    fribidi_reorder_line(flags, bidi_types, str_len, str_len * 2, base_dir, embedding_levels, visual_str, map);
    
    // Test 5: Extreme length values
    fribidi_reorder_line(flags, bidi_types, (FriBidiStrIndex)-1, offset, base_dir, embedding_levels, visual_str, map);
    
    // Test 6: Small output buffers (buffer overflow test)
    FriBidiLevel small_levels[4];
    FriBidiChar small_visual[4];
    FriBidiStrIndex small_map[4];
    fribidi_reorder_line(flags, bidi_types, str_len, offset, base_dir, small_levels, small_visual, small_map);
    
    // Test 7: Mixed embedding levels and bidi types
    if (str_len > 8) {
        bidi_types[0] = FRIBIDI_TYPE_L;   // Left-to-right
        bidi_types[1] = FRIBIDI_TYPE_R;   // Right-to-left  
        bidi_types[2] = FRIBIDI_TYPE_EN;  // European number
        bidi_types[3] = FRIBIDI_TYPE_AN;  // Arabic number
        bidi_types[4] = FRIBIDI_TYPE_NSM; // Non-spacing mark
        bidi_types[5] = FRIBIDI_TYPE_BN;  // Boundary neutral
        bidi_types[6] = FRIBIDI_TYPE_B;   // Block separator
        bidi_types[7] = FRIBIDI_TYPE_S;   // Segment separator
        
        embedding_levels[0] = 0;
        embedding_levels[1] = 1;
        embedding_levels[2] = 2;
        embedding_levels[3] = 3;
        embedding_levels[4] = 60;
        embedding_levels[5] = 61;
        embedding_levels[6] = 62; // Max level
        embedding_levels[7] = 63; // Invalid level
        
        fribidi_reorder_line(FRIBIDI_FLAGS_DEFAULT, bidi_types, str_len, offset, base_dir, embedding_levels, visual_str, map);
    }
    
    free(bidi_types);
    free(embedding_levels);
    free(visual_str);
    free(map);
    return 0;
}
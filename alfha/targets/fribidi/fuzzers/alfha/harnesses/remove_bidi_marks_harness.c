#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    
    // Calculate string length from fuzzer data
    FriBidiStrIndex str_len = (size / sizeof(FriBidiChar));
    if (str_len == 0 || str_len > 5000) return 0; // Limit to prevent excessive memory usage
    
    // Allocate input string
    FriBidiChar *str = malloc(str_len * sizeof(FriBidiChar));
    if (!str) return 0;
    
    // Fill string from fuzzer data
    for (FriBidiStrIndex i = 0; i < str_len; i++) {
        size_t offset = i * sizeof(FriBidiChar);
        if (offset + sizeof(FriBidiChar) <= size) {
            memcpy(&str[i], data + offset, sizeof(FriBidiChar));
        } else {
            str[i] = data[i % size];
        }
    }
    
    // Allocate position mapping arrays
    FriBidiStrIndex *positions_to_this = malloc(str_len * sizeof(FriBidiStrIndex));
    FriBidiStrIndex *position_from_this_list = malloc(str_len * sizeof(FriBidiStrIndex));
    FriBidiLevel *embedding_levels = malloc(str_len * sizeof(FriBidiLevel));
    
    if (!positions_to_this || !position_from_this_list || !embedding_levels) {
        free(str);
        free(positions_to_this);
        free(position_from_this_list);
        free(embedding_levels);
        return 0;
    }
    
    // Initialize arrays
    for (FriBidiStrIndex i = 0; i < str_len; i++) {
        positions_to_this[i] = i;
        position_from_this_list[i] = i;
        embedding_levels[i] = (FriBidiLevel)(i % 4); // Low embedding levels
    }
    
    // Add some bidi marks and special characters to test removal
    if (str_len > 8) {
        str[0] = FRIBIDI_CHAR_LRM;  // Left-to-right mark
        str[1] = FRIBIDI_CHAR_RLM;  // Right-to-left mark  
        str[2] = FRIBIDI_CHAR_LRE;  // Left-to-right embedding
        str[3] = FRIBIDI_CHAR_RLE;  // Right-to-left embedding
        str[4] = FRIBIDI_CHAR_LRO;  // Left-to-right override
        str[5] = FRIBIDI_CHAR_RLO;  // Right-to-left override
        str[6] = FRIBIDI_CHAR_PDF;  // Pop directional formatting
        str[7] = 0x0041;            // Regular character (A)
    }
    
    // Test 1: Normal operation with all parameters
    FriBidiStrIndex result_len = fribidi_remove_bidi_marks(
        str,
        str_len,
        positions_to_this,
        position_from_this_list,
        embedding_levels
    );
    
    // Test 2: With NULL position arrays
    FriBidiChar *str_copy1 = malloc(str_len * sizeof(FriBidiChar));
    if (str_copy1) {
        memcpy(str_copy1, str, str_len * sizeof(FriBidiChar));
        fribidi_remove_bidi_marks(str_copy1, str_len, NULL, NULL, embedding_levels);
        free(str_copy1);
    }
    
    // Test 3: With only positions_to_this (should create private from_this)
    FriBidiChar *str_copy2 = malloc(str_len * sizeof(FriBidiChar));
    FriBidiStrIndex *pos_copy = malloc(str_len * sizeof(FriBidiStrIndex));
    if (str_copy2 && pos_copy) {
        memcpy(str_copy2, str, str_len * sizeof(FriBidiChar));
        memcpy(pos_copy, positions_to_this, str_len * sizeof(FriBidiStrIndex));
        fribidi_remove_bidi_marks(str_copy2, str_len, pos_copy, NULL, embedding_levels);
        free(str_copy2);
        free(pos_copy);
    }
    
    // Test 4: Zero length string
    fribidi_remove_bidi_marks(str, 0, positions_to_this, position_from_this_list, embedding_levels);
    
    // Test 5: NULL string
    fribidi_remove_bidi_marks(NULL, 0, positions_to_this, position_from_this_list, embedding_levels);
    
    // Test 6: Large length value (potential integer overflow)
    FriBidiChar *str_copy3 = malloc(str_len * sizeof(FriBidiChar));
    if (str_copy3) {
        memcpy(str_copy3, str, str_len * sizeof(FriBidiChar));
        fribidi_remove_bidi_marks(str_copy3, (FriBidiStrIndex)-1, positions_to_this, position_from_this_list, embedding_levels);
        free(str_copy3);
    }
    
    // Test 7: Small output arrays (potential buffer overflow)
    FriBidiChar small_str[8];
    FriBidiStrIndex small_positions[8];
    FriBidiLevel small_levels[8];
    
    if (str_len > 8) {
        memcpy(small_str, str, 8 * sizeof(FriBidiChar));
        memcpy(small_positions, positions_to_this, 8 * sizeof(FriBidiStrIndex));
        memcpy(small_levels, embedding_levels, 8 * sizeof(FriBidiLevel));
        fribidi_remove_bidi_marks(small_str, str_len, small_positions, small_positions, small_levels);
    }
    
    // Test 8: String with only bidi marks
    FriBidiChar *bidi_only = malloc(6 * sizeof(FriBidiChar));
    FriBidiStrIndex *pos_only = malloc(6 * sizeof(FriBidiStrIndex));
    FriBidiLevel *levels_only = malloc(6 * sizeof(FriBidiLevel));
    
    if (bidi_only && pos_only && levels_only) {
        bidi_only[0] = FRIBIDI_CHAR_LRM;
        bidi_only[1] = FRIBIDI_CHAR_RLM;
        bidi_only[2] = FRIBIDI_CHAR_LRE;
        bidi_only[3] = FRIBIDI_CHAR_RLE;
        bidi_only[4] = FRIBIDI_CHAR_PDF;
        bidi_only[5] = FRIBIDI_CHAR_LRO;
        
        for (int i = 0; i < 6; i++) {
            pos_only[i] = i;
            levels_only[i] = 0;
        }
        
        fribidi_remove_bidi_marks(bidi_only, 6, pos_only, pos_only, levels_only);
        free(bidi_only);
        free(pos_only);
        free(levels_only);
    }
    
    free(str);
    free(positions_to_this);
    free(position_from_this_list);
    free(embedding_levels);
    return 0;
}
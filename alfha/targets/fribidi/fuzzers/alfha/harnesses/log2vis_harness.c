#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    
    // Extract base direction from first byte
    FriBidiParType base_dir = (FriBidiParType)(data[0] % 3);
    
    // Calculate string length from remaining data
    FriBidiStrIndex str_len = (size - 1) / sizeof(FriBidiChar);
    if (str_len == 0 || str_len > 10000) return 0; // Limit to prevent excessive memory usage
    
    // Allocate input string
    FriBidiChar *logical_str = malloc(str_len * sizeof(FriBidiChar));
    if (!logical_str) return 0;
    
    // Fill logical string from fuzzer data
    for (FriBidiStrIndex i = 0; i < str_len; i++) {
        size_t offset = 1 + (i * sizeof(FriBidiChar));
        if (offset + sizeof(FriBidiChar) <= size) {
            memcpy(&logical_str[i], data + offset, sizeof(FriBidiChar));
        } else {
            logical_str[i] = data[1 + (i % (size - 1))];
        }
    }
    
    // Allocate output buffers
    FriBidiChar *visual_str = malloc(str_len * sizeof(FriBidiChar));
    FriBidiStrIndex *positions_L_to_V = malloc(str_len * sizeof(FriBidiStrIndex));
    FriBidiStrIndex *positions_V_to_L = malloc(str_len * sizeof(FriBidiStrIndex));
    FriBidiLevel *embedding_levels = malloc(str_len * sizeof(FriBidiLevel));
    
    if (!visual_str || !positions_L_to_V || !positions_V_to_L || !embedding_levels) {
        free(logical_str);
        free(visual_str);
        free(positions_L_to_V);
        free(positions_V_to_L);
        free(embedding_levels);
        return 0;
    }
    
    // Test 1: Normal operation with all parameters
    FriBidiParType working_base_dir = base_dir;
    FriBidiLevel max_level = fribidi_log2vis(
        logical_str,
        str_len,
        &working_base_dir,
        visual_str,
        positions_L_to_V,
        positions_V_to_L,
        embedding_levels
    );
    
    // Test 2: With NULL output parameters (should still work)
    working_base_dir = base_dir;
    fribidi_log2vis(logical_str, str_len, &working_base_dir, NULL, NULL, NULL, NULL);
    
    // Test 3: Only visual string output
    working_base_dir = base_dir;
    fribidi_log2vis(logical_str, str_len, &working_base_dir, visual_str, NULL, NULL, NULL);
    
    // Test 4: Zero length string
    working_base_dir = base_dir;
    fribidi_log2vis(logical_str, 0, &working_base_dir, visual_str, positions_L_to_V, positions_V_to_L, embedding_levels);
    
    // Test 5: Extreme length values
    working_base_dir = base_dir;
    fribidi_log2vis(logical_str, (FriBidiStrIndex)-1, &working_base_dir, visual_str, positions_L_to_V, positions_V_to_L, embedding_levels);
    
    // Test 6: Small output buffers (buffer overflow test)
    FriBidiChar small_visual[4];
    FriBidiStrIndex small_positions[4];
    FriBidiLevel small_levels[4];
    working_base_dir = base_dir;
    fribidi_log2vis(logical_str, str_len, &working_base_dir, small_visual, small_positions, small_positions, small_levels);
    
    // Test 7: Mixed RTL/LTR content with special Unicode characters
    if (str_len > 4) {
        logical_str[0] = 0x0041; // Latin A
        logical_str[1] = 0x05D0; // Hebrew Alef
        logical_str[2] = 0x0628; // Arabic Beh
        logical_str[3] = 0x202E; // Right-to-left override
        working_base_dir = FRIBIDI_PAR_ON;
        fribidi_log2vis(logical_str, str_len, &working_base_dir, visual_str, positions_L_to_V, positions_V_to_L, embedding_levels);
    }
    
    free(logical_str);
    free(visual_str);
    free(positions_L_to_V);
    free(positions_V_to_L);
    free(embedding_levels);
    return 0;
}
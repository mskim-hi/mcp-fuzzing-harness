#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    
    // Calculate string length
    FriBidiStrIndex str_len = (size / 3); // 1 for char, 1 for level, 1 for padding
    if (str_len == 0 || str_len > 3000) return 0;
    
    // Allocate arrays
    FriBidiChar *str = malloc(str_len * sizeof(FriBidiChar));
    FriBidiLevel *embedding_levels = malloc(str_len * sizeof(FriBidiLevel));
    
    if (!str || !embedding_levels) {
        free(str);
        free(embedding_levels);
        return 0;
    }
    
    // Fill arrays from fuzzer data
    for (FriBidiStrIndex i = 0; i < str_len; i++) {
        size_t offset = i * 3;
        if (offset + 2 < size) {
            str[i] = (FriBidiChar)(data[offset] | (data[offset + 1] << 8));
            embedding_levels[i] = data[offset + 2] % 4; // Keep levels reasonable
        } else {
            str[i] = 0x0041; // Latin A
            embedding_levels[i] = 0;
        }
    }
    
    // Add characters that have mirror pairs for meaningful testing
    if (str_len > 16) {
        str[0] = 0x0028;  // Left parenthesis (
        str[1] = 0x0029;  // Right parenthesis )
        str[2] = 0x005B;  // Left square bracket [
        str[3] = 0x005D;  // Right square bracket ]
        str[4] = 0x007B;  // Left curly bracket {
        str[5] = 0x007D;  // Right curly bracket }
        str[6] = 0x003C;  // Less-than sign <
        str[7] = 0x003E;  // Greater-than sign >
        str[8] = 0x00AB;  // Left-pointing double angle quotation mark «
        str[9] = 0x00BB;  // Right-pointing double angle quotation mark »
        str[10] = 0x2018; // Left single quotation mark '
        str[11] = 0x2019; // Right single quotation mark '
        str[12] = 0x201C; // Left double quotation mark "
        str[13] = 0x201D; // Right double quotation mark "
        str[14] = 0x2039; // Single left-pointing angle quotation mark ‹
        str[15] = 0x203A; // Single right-pointing angle quotation mark ›
        
        // Set embedding levels for mirroring test
        embedding_levels[0] = 1;  // RTL context - should mirror
        embedding_levels[2] = 1;
        embedding_levels[4] = 1;
        embedding_levels[6] = 1;
        embedding_levels[8] = 1;
        embedding_levels[10] = 1;
        embedding_levels[12] = 1;
        embedding_levels[14] = 1;
    }
    
    // Test 1: Normal mirroring operation
    fribidi_shape_mirroring(embedding_levels, str_len, str);
    
    // Test 2: Zero length
    FriBidiChar *str_copy1 = malloc(str_len * sizeof(FriBidiChar));
    if (str_copy1) {
        memcpy(str_copy1, str, str_len * sizeof(FriBidiChar));
        fribidi_shape_mirroring(embedding_levels, 0, str_copy1);
        free(str_copy1);
    }
    
    // Test 3: Large length value
    FriBidiChar *str_copy2 = malloc(str_len * sizeof(FriBidiChar));
    if (str_copy2) {
        memcpy(str_copy2, str, str_len * sizeof(FriBidiChar));
        fribidi_shape_mirroring(embedding_levels, (FriBidiStrIndex)-1, str_copy2);
        free(str_copy2);
    }
    
    // Test 4: All even embedding levels (LTR - no mirroring)
    FriBidiLevel *even_levels = malloc(str_len * sizeof(FriBidiLevel));
    FriBidiChar *str_copy3 = malloc(str_len * sizeof(FriBidiChar));
    if (even_levels && str_copy3) {
        for (FriBidiStrIndex i = 0; i < str_len; i++) {
            even_levels[i] = (i % 2) * 2; // 0, 2, 0, 2, ... (all even)
        }
        memcpy(str_copy3, str, str_len * sizeof(FriBidiChar));
        fribidi_shape_mirroring(even_levels, str_len, str_copy3);
        free(even_levels);
        free(str_copy3);
    }
    
    // Test 5: All odd embedding levels (RTL - should mirror)
    FriBidiLevel *odd_levels = malloc(str_len * sizeof(FriBidiLevel));
    FriBidiChar *str_copy4 = malloc(str_len * sizeof(FriBidiChar));
    if (odd_levels && str_copy4) {
        for (FriBidiStrIndex i = 0; i < str_len; i++) {
            odd_levels[i] = 1 + (i % 2) * 2; // 1, 3, 1, 3, ... (all odd)
        }
        memcpy(str_copy4, str, str_len * sizeof(FriBidiChar));
        fribidi_shape_mirroring(odd_levels, str_len, str_copy4);
        free(odd_levels);
        free(str_copy4);
    }
    
    // Test 6: High embedding levels
    FriBidiLevel *high_levels = malloc(str_len * sizeof(FriBidiLevel));
    FriBidiChar *str_copy5 = malloc(str_len * sizeof(FriBidiChar));
    if (high_levels && str_copy5) {
        for (FriBidiStrIndex i = 0; i < str_len; i++) {
            high_levels[i] = 61 + (i % 2); // 61, 62, 61, 62, ... (high levels)
        }
        memcpy(str_copy5, str, str_len * sizeof(FriBidiChar));
        fribidi_shape_mirroring(high_levels, str_len, str_copy5);
        free(high_levels);
        free(str_copy5);
    }
    
    // Test 7: NULL embedding levels (potential crash)
    FriBidiChar *str_copy6 = malloc(str_len * sizeof(FriBidiChar));
    if (str_copy6) {
        memcpy(str_copy6, str, str_len * sizeof(FriBidiChar));
        fribidi_shape_mirroring(NULL, str_len, str_copy6);
        free(str_copy6);
    }
    
    // Test 8: Invalid characters (non-mirrorable)
    FriBidiChar *str_copy7 = malloc(str_len * sizeof(FriBidiChar));
    if (str_copy7) {
        for (FriBidiStrIndex i = 0; i < str_len; i++) {
            str_copy7[i] = 0x0041 + (i % 26); // Latin letters (no mirrors)
        }
        fribidi_shape_mirroring(embedding_levels, str_len, str_copy7);
        free(str_copy7);
    }
    
    free(str);
    free(embedding_levels);
    return 0;
}
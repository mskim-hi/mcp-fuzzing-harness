#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    
    // Extract base direction from first byte
    FriBidiParType base_dir = (FriBidiParType)(data[0] % 3);
    
    // Calculate string length
    FriBidiStrIndex str_len = (size - 1) / 2; // 1 byte for type, 1 for bracket
    if (str_len == 0 || str_len > 5000) return 0;
    
    // Allocate arrays
    FriBidiCharType *bidi_types = malloc(str_len * sizeof(FriBidiCharType));
    FriBidiBracketType *bracket_types = malloc(str_len * sizeof(FriBidiBracketType));
    FriBidiLevel *embedding_levels = malloc(str_len * sizeof(FriBidiLevel));
    
    if (!bidi_types || !bracket_types || !embedding_levels) {
        free(bidi_types);
        free(bracket_types);
        free(embedding_levels);
        return 0;
    }
    
    // Fill arrays from fuzzer data
    for (FriBidiStrIndex i = 0; i < str_len; i++) {
        size_t offset = 1 + (i * 2);
        if (offset + 1 < size) {
            bidi_types[i] = (FriBidiCharType)(data[offset] % 23);
            bracket_types[i] = (FriBidiBracketType)(data[offset + 1] % 3);
        } else {
            bidi_types[i] = FRIBIDI_TYPE_ON;
            bracket_types[i] = FRIBIDI_NO_BRACKET;
        }
    }
    
    // Test 1: Normal operation
    FriBidiParType working_base_dir = base_dir;
    FriBidiLevel max_level = fribidi_get_par_embedding_levels_ex(
        bidi_types,
        bracket_types,
        str_len,
        &working_base_dir,
        embedding_levels
    );
    
    // Test 2: Without bracket types
    working_base_dir = base_dir;
    fribidi_get_par_embedding_levels_ex(
        bidi_types,
        NULL,
        str_len,
        &working_base_dir,
        embedding_levels
    );
    
    // Test 3: Zero length
    working_base_dir = base_dir;
    fribidi_get_par_embedding_levels_ex(bidi_types, bracket_types, 0, &working_base_dir, embedding_levels);
    
    // Test 4: Large length value
    working_base_dir = base_dir;
    fribidi_get_par_embedding_levels_ex(bidi_types, bracket_types, (FriBidiStrIndex)-1, &working_base_dir, embedding_levels);
    
    // Test 5: Small output buffer
    FriBidiLevel small_levels[4];
    working_base_dir = base_dir;
    fribidi_get_par_embedding_levels_ex(bidi_types, bracket_types, str_len, &working_base_dir, small_levels);
    
    free(bidi_types);
    free(bracket_types);
    free(embedding_levels);
    return 0;
}
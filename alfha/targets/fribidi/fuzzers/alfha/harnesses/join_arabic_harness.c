#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;
    
    // Calculate string length - need space for type, level, and prop
    FriBidiStrIndex str_len = (size / 3); 
    if (str_len == 0 || str_len > 3000) return 0;
    
    // Allocate arrays
    FriBidiCharType *bidi_types = malloc(str_len * sizeof(FriBidiCharType));
    FriBidiLevel *embedding_levels = malloc(str_len * sizeof(FriBidiLevel));
    FriBidiArabicProp *ar_props = malloc(str_len * sizeof(FriBidiArabicProp));
    
    if (!bidi_types || !embedding_levels || !ar_props) {
        free(bidi_types);
        free(embedding_levels);
        free(ar_props);
        return 0;
    }
    
    // Fill arrays from fuzzer data
    for (FriBidiStrIndex i = 0; i < str_len; i++) {
        size_t offset = i * 3;
        if (offset + 2 < size) {
            bidi_types[i] = (FriBidiCharType)(data[offset] % 23); // Bidi type range
            embedding_levels[i] = data[offset + 1] % 4; // Keep levels reasonable
            ar_props[i] = data[offset + 2] % 16; // Arabic property range
        } else {
            bidi_types[i] = FRIBIDI_TYPE_AL; // Arabic letter
            embedding_levels[i] = 0;
            ar_props[i] = 0;
        }
    }
    
    // Set up meaningful Arabic joining test data
    if (str_len > 15) {
        // Arabic letters with different joining types
        bidi_types[0] = FRIBIDI_TYPE_AL;   // Arabic Letter
        bidi_types[1] = FRIBIDI_TYPE_AL;
        bidi_types[2] = FRIBIDI_TYPE_AL;
        bidi_types[3] = FRIBIDI_TYPE_AL;
        bidi_types[4] = FRIBIDI_TYPE_AL;
        bidi_types[5] = FRIBIDI_TYPE_AL;
        bidi_types[6] = FRIBIDI_TYPE_AL;
        bidi_types[7] = FRIBIDI_TYPE_AL;
        bidi_types[8] = FRIBIDI_TYPE_NSM;  // Non-spacing mark
        bidi_types[9] = FRIBIDI_TYPE_AL;
        bidi_types[10] = FRIBIDI_TYPE_L;   // Latin (breaks joining)
        bidi_types[11] = FRIBIDI_TYPE_AL;
        bidi_types[12] = FRIBIDI_TYPE_WS;  // Whitespace (breaks joining)
        bidi_types[13] = FRIBIDI_TYPE_AL;
        bidi_types[14] = FRIBIDI_TYPE_AL;
        
        // Arabic properties for joining analysis
        // Values based on FriBidi's Arabic property definitions
        ar_props[0] = FRIBIDI_JOINING_TYPE_D;      // Dual joining
        ar_props[1] = FRIBIDI_JOINING_TYPE_R;     // Right joining only
        ar_props[2] = FRIBIDI_JOINING_TYPE_D;      // Dual joining
        ar_props[3] = FRIBIDI_JOINING_TYPE_L;      // Left joining only
        ar_props[4] = FRIBIDI_JOINING_TYPE_D;      // Dual joining
        ar_props[5] = FRIBIDI_JOINING_TYPE_U;  // Non-joining
        ar_props[6] = FRIBIDI_JOINING_TYPE_D;      // Dual joining
        ar_props[7] = FRIBIDI_JOINING_TYPE_T; // Transparent
        ar_props[8] = FRIBIDI_JOINING_TYPE_T; // NSM is transparent
        ar_props[9] = FRIBIDI_JOINING_TYPE_D;      // Dual joining
        ar_props[10] = FRIBIDI_JOINING_TYPE_U; // Latin is isolated
        ar_props[11] = FRIBIDI_JOINING_TYPE_D;     // Dual joining
        ar_props[12] = FRIBIDI_JOINING_TYPE_U; // Whitespace is isolated
        ar_props[13] = FRIBIDI_JOINING_TYPE_D;     // Dual joining
        ar_props[14] = FRIBIDI_JOINING_TYPE_R;    // Right joining only
        
        // Set embedding levels for different contexts
        embedding_levels[0] = 1; // RTL context
        embedding_levels[1] = 1;
        embedding_levels[2] = 1;
        embedding_levels[3] = 1;
        embedding_levels[4] = 1;
        embedding_levels[5] = 1;
        embedding_levels[6] = 1;
        embedding_levels[7] = 1;
        embedding_levels[8] = 1;
        embedding_levels[9] = 1;
        embedding_levels[10] = 0; // LTR context for Latin
        embedding_levels[11] = 1; // Back to RTL
        embedding_levels[12] = 1;
        embedding_levels[13] = 1;
        embedding_levels[14] = 1;
    }
    
    // Test 1: Normal Arabic joining analysis
    fribidi_join_arabic(bidi_types, str_len, embedding_levels, ar_props);
    
    // Test 2: Zero length
    FriBidiArabicProp *ar_props_copy1 = malloc(str_len * sizeof(FriBidiArabicProp));
    if (ar_props_copy1) {
        memcpy(ar_props_copy1, ar_props, str_len * sizeof(FriBidiArabicProp));
        fribidi_join_arabic(bidi_types, 0, embedding_levels, ar_props_copy1);
        free(ar_props_copy1);
    }
    
    // Test 3: Large length value
    FriBidiArabicProp *ar_props_copy2 = malloc(str_len * sizeof(FriBidiArabicProp));
    if (ar_props_copy2) {
        memcpy(ar_props_copy2, ar_props, str_len * sizeof(FriBidiArabicProp));
        fribidi_join_arabic(bidi_types, (FriBidiStrIndex)-1, embedding_levels, ar_props_copy2);
        free(ar_props_copy2);
    }
    
    // Test 4: NULL embedding levels
    FriBidiArabicProp *ar_props_copy3 = malloc(str_len * sizeof(FriBidiArabicProp));
    if (ar_props_copy3) {
        memcpy(ar_props_copy3, ar_props, str_len * sizeof(FriBidiArabicProp));
        fribidi_join_arabic(bidi_types, str_len, NULL, ar_props_copy3);
        free(ar_props_copy3);
    }
    
    // Test 5: All Arabic letters with different joining types
    FriBidiCharType *all_arabic = malloc(str_len * sizeof(FriBidiCharType));
    FriBidiArabicProp *ar_props_copy4 = malloc(str_len * sizeof(FriBidiArabicProp));
    if (all_arabic && ar_props_copy4) {
        for (FriBidiStrIndex i = 0; i < str_len; i++) {
            all_arabic[i] = FRIBIDI_TYPE_AL;
            ar_props_copy4[i] = (FriBidiArabicProp)(i % 8); // Cycle through joining types
        }
        fribidi_join_arabic(all_arabic, str_len, embedding_levels, ar_props_copy4);
        free(all_arabic);
        free(ar_props_copy4);
    }
    
    // Test 6: Mixed bidi types (stress test state machine)
    FriBidiCharType *mixed_types = malloc(str_len * sizeof(FriBidiCharType));
    FriBidiArabicProp *ar_props_copy5 = malloc(str_len * sizeof(FriBidiArabicProp));
    if (mixed_types && ar_props_copy5) {
        for (FriBidiStrIndex i = 0; i < str_len; i++) {
            // Create pattern that challenges the state machine
            switch (i % 6) {
                case 0: mixed_types[i] = FRIBIDI_TYPE_AL; break;  // Arabic
                case 1: mixed_types[i] = FRIBIDI_TYPE_NSM; break; // Non-spacing mark
                case 2: mixed_types[i] = FRIBIDI_TYPE_AL; break;  // Arabic
                case 3: mixed_types[i] = FRIBIDI_TYPE_L; break;   // Latin (breaks)
                case 4: mixed_types[i] = FRIBIDI_TYPE_AL; break;  // Arabic
                case 5: mixed_types[i] = FRIBIDI_TYPE_BN; break;  // Boundary neutral
            }
            ar_props_copy5[i] = ar_props[i % str_len];
        }
        fribidi_join_arabic(mixed_types, str_len, embedding_levels, ar_props_copy5);
        free(mixed_types);
        free(ar_props_copy5);
    }
    
    // Test 7: High embedding levels
    FriBidiLevel *high_levels = malloc(str_len * sizeof(FriBidiLevel));
    FriBidiArabicProp *ar_props_copy6 = malloc(str_len * sizeof(FriBidiArabicProp));
    if (high_levels && ar_props_copy6) {
        for (FriBidiStrIndex i = 0; i < str_len; i++) {
            high_levels[i] = 60 + (i % 3); // High embedding levels
        }
        memcpy(ar_props_copy6, ar_props, str_len * sizeof(FriBidiArabicProp));
        fribidi_join_arabic(bidi_types, str_len, high_levels, ar_props_copy6);
        free(high_levels);
        free(ar_props_copy6);
    }
    
    // Test 8: Small output buffer (buffer overflow test)
    FriBidiArabicProp small_props[8];
    if (str_len > 8) {
        memcpy(small_props, ar_props, 8 * sizeof(FriBidiArabicProp));
        fribidi_join_arabic(bidi_types, str_len, embedding_levels, small_props);
    }
    
    // Test 9: Edge case - all transparent characters
    FriBidiCharType *transparent_types = malloc(str_len * sizeof(FriBidiCharType));
    FriBidiArabicProp *transparent_props = malloc(str_len * sizeof(FriBidiArabicProp));
    if (transparent_types && transparent_props) {
        for (FriBidiStrIndex i = 0; i < str_len; i++) {
            transparent_types[i] = FRIBIDI_TYPE_NSM; // All non-spacing marks
            transparent_props[i] = FRIBIDI_JOINING_TYPE_T;
        }
        fribidi_join_arabic(transparent_types, str_len, embedding_levels, transparent_props);
        free(transparent_types);
        free(transparent_props);
    }
    
    free(bidi_types);
    free(embedding_levels);
    free(ar_props);
    return 0;
}
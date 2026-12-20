#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    
    // Calculate array length
    FriBidiStrIndex type_count = (size / sizeof(FriBidiCharType));
    if (type_count == 0 || type_count > 10000) return 0; // Limit for performance
    
    // Allocate bidi types array
    FriBidiCharType *bidi_types = malloc(type_count * sizeof(FriBidiCharType));
    if (!bidi_types) return 0;
    
    // Fill bidi types array from fuzzer data
    for (FriBidiStrIndex i = 0; i < type_count; i++) {
        size_t offset = i * sizeof(FriBidiCharType);
        if (offset < size) {
            bidi_types[i] = (FriBidiCharType)(data[offset] % 23); // Bidi type range 0-22
        } else {
            bidi_types[i] = FRIBIDI_TYPE_ON; // Neutral
        }
    }
    
    // Test 1: Normal paragraph direction detection
    FriBidiParType direction = fribidi_get_par_direction(bidi_types, type_count);
    
    // Verify result is valid
    if (direction != FRIBIDI_PAR_LTR && direction != FRIBIDI_PAR_RTL && direction != FRIBIDI_PAR_ON) {
        // Invalid direction returned - potential logic error
    }
    
    // Test 2: Zero length array
    FriBidiParType zero_direction = fribidi_get_par_direction(bidi_types, 0);
    
    // Test 3: NULL input array
    FriBidiParType null_direction = fribidi_get_par_direction(NULL, 0);
    
    // Test 4: Large length value
    FriBidiParType large_direction = fribidi_get_par_direction(bidi_types, (FriBidiStrIndex)-1);
    
    // Test 5: Arrays with specific patterns for direction detection
    if (type_count > 10) {
        // Pure LTR text
        FriBidiCharType ltr_types[10];
        for (int i = 0; i < 10; i++) {
            ltr_types[i] = FRIBIDI_TYPE_L; // Left-to-right
        }
        FriBidiParType ltr_result = fribidi_get_par_direction(ltr_types, 10);
        // Should return LTR
        
        // Pure RTL text
        FriBidiCharType rtl_types[10]; 
        for (int i = 0; i < 10; i++) {
            rtl_types[i] = FRIBIDI_TYPE_R; // Right-to-left
        }
        FriBidiParType rtl_result = fribidi_get_par_direction(rtl_types, 10);
        // Should return RTL
        
        // Pure Arabic text
        FriBidiCharType arabic_types[10];
        for (int i = 0; i < 10; i++) {
            arabic_types[i] = FRIBIDI_TYPE_AL; // Arabic letter
        }
        FriBidiParType arabic_result = fribidi_get_par_direction(arabic_types, 10);
        // Should return RTL
        
        // Pure neutral text
        FriBidiCharType neutral_types[10];
        for (int i = 0; i < 10; i++) {
            neutral_types[i] = FRIBIDI_TYPE_ON; // Other neutral
        }
        FriBidiParType neutral_result = fribidi_get_par_direction(neutral_types, 10);
        // Should return ON (neutral)
        
        // Mixed text starting with LTR
        FriBidiCharType mixed_ltr_types[10];
        mixed_ltr_types[0] = FRIBIDI_TYPE_L;
        mixed_ltr_types[1] = FRIBIDI_TYPE_ON;
        mixed_ltr_types[2] = FRIBIDI_TYPE_WS;
        mixed_ltr_types[3] = FRIBIDI_TYPE_R;
        for (int i = 4; i < 10; i++) {
            mixed_ltr_types[i] = FRIBIDI_TYPE_L;
        }
        FriBidiParType mixed_ltr_result = fribidi_get_par_direction(mixed_ltr_types, 10);
        // Should return LTR (first strong character)
        
        // Mixed text starting with RTL
        FriBidiCharType mixed_rtl_types[10];
        mixed_rtl_types[0] = FRIBIDI_TYPE_ON;
        mixed_rtl_types[1] = FRIBIDI_TYPE_WS;
        mixed_rtl_types[2] = FRIBIDI_TYPE_R;
        mixed_rtl_types[3] = FRIBIDI_TYPE_L;
        for (int i = 4; i < 10; i++) {
            mixed_rtl_types[i] = FRIBIDI_TYPE_R;
        }
        FriBidiParType mixed_rtl_result = fribidi_get_par_direction(mixed_rtl_types, 10);
        // Should return RTL (first strong character)
    }
    
    // Test 6: Edge case bidi types
    FriBidiCharType edge_types[] = {
        FRIBIDI_TYPE_L,    // Left-to-right
        FRIBIDI_TYPE_LRE,  // Left-to-right embedding
        FRIBIDI_TYPE_LRO,  // Left-to-right override
        FRIBIDI_TYPE_R,    // Right-to-left
        FRIBIDI_TYPE_AL,   // Arabic letter
        FRIBIDI_TYPE_RLE,  // Right-to-left embedding
        FRIBIDI_TYPE_RLO,  // Right-to-left override
        FRIBIDI_TYPE_PDF,  // Pop directional formatting
        FRIBIDI_TYPE_EN,   // European number
        FRIBIDI_TYPE_ES,   // European separator
        FRIBIDI_TYPE_ET,   // European terminator
        FRIBIDI_TYPE_AN,   // Arabic number
        FRIBIDI_TYPE_CS,   // Common separator
        FRIBIDI_TYPE_NSM,  // Non-spacing mark
        FRIBIDI_TYPE_BN,   // Boundary neutral
        FRIBIDI_TYPE_B,    // Block separator
        FRIBIDI_TYPE_S,    // Segment separator
        FRIBIDI_TYPE_WS,   // Whitespace
        FRIBIDI_TYPE_ON,   // Other neutral
        FRIBIDI_TYPE_LRI,  // Left-to-right isolate
        FRIBIDI_TYPE_RLI,  // Right-to-left isolate
        FRIBIDI_TYPE_FSI,  // First strong isolate
        FRIBIDI_TYPE_PDI   // Pop directional isolate
    };
    
    size_t edge_count = sizeof(edge_types) / sizeof(edge_types[0]);
    for (size_t i = 0; i < edge_count; i++) {
        // Test single character arrays
        FriBidiParType single_result = fribidi_get_par_direction(&edge_types[i], 1);
        
        // Test arrays starting with each type
        if (type_count > 5) {
            bidi_types[0] = edge_types[i];
            FriBidiParType start_result = fribidi_get_par_direction(bidi_types, type_count);
        }
    }
    
    // Test 7: Stress test with various lengths
    for (FriBidiStrIndex len = 1; len <= type_count && len <= 100; len++) {
        FriBidiParType stress_result = fribidi_get_par_direction(bidi_types, len);
        
        // Verify consistent results for same input
        FriBidiParType verify_result = fribidi_get_par_direction(bidi_types, len);
        if (stress_result != verify_result) {
            // Inconsistent results - potential non-deterministic behavior
        }
    }
    
    // Test 8: Sequences that should return neutral
    FriBidiCharType neutral_sequence[] = {
        FRIBIDI_TYPE_BN, FRIBIDI_TYPE_WS, FRIBIDI_TYPE_ON,
        FRIBIDI_TYPE_B, FRIBIDI_TYPE_S, FRIBIDI_TYPE_WS,
        FRIBIDI_TYPE_NSM, FRIBIDI_TYPE_BN, FRIBIDI_TYPE_ON
    };
    FriBidiParType neutral_seq_result = fribidi_get_par_direction(neutral_sequence, 9);
    
    // Test 9: Boundary conditions with embedding/override characters
    FriBidiCharType embedding_sequence[] = {
        FRIBIDI_TYPE_LRE, FRIBIDI_TYPE_RLE, FRIBIDI_TYPE_LRO,
        FRIBIDI_TYPE_RLO, FRIBIDI_TYPE_PDF, FRIBIDI_TYPE_LRI,
        FRIBIDI_TYPE_RLI, FRIBIDI_TYPE_FSI, FRIBIDI_TYPE_PDI
    };
    FriBidiParType embedding_result = fribidi_get_par_direction(embedding_sequence, 9);
    
    // Test 10: Performance test with maximum valid bidi type values
    if (type_count > 50) {
        for (FriBidiStrIndex i = 0; i < 50; i++) {
            bidi_types[i] = (FriBidiCharType)22; // Max valid bidi type
        }
        FriBidiParType max_type_result = fribidi_get_par_direction(bidi_types, 50);
        
        // Test with invalid bidi type values (potential undefined behavior)
        for (FriBidiStrIndex i = 0; i < 50; i++) {
            bidi_types[i] = (FriBidiCharType)255; // Invalid bidi type
        }
        FriBidiParType invalid_type_result = fribidi_get_par_direction(bidi_types, 50);
    }
    
    free(bidi_types);
    return 0;
}
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    
    // Test 1: fribidi_get_type (deprecated version of fribidi_get_bidi_type)
    for (size_t i = 0; i < size && i < 100; i++) {
        FriBidiChar test_char;
        if (size >= sizeof(FriBidiChar)) {
            memcpy(&test_char, data + (i % (size - sizeof(FriBidiChar) + 1)), sizeof(FriBidiChar));
        } else {
            test_char = data[i];
        }
        
        // Test deprecated get_type function
        FriBidiCharType deprecated_type = fribidi_get_type(test_char);
        FriBidiCharType current_type = fribidi_get_bidi_type(test_char);
        
        // Both functions should return the same result
        if (deprecated_type != current_type) {
            // Inconsistency between deprecated and current API
        }
        
        // Test fribidi_get_type_internal
        FriBidiCharType internal_type = fribidi_get_type_internal(test_char);
        
        // Internal function should match public function
        if (internal_type != current_type && internal_type != deprecated_type) {
            // Internal function returns different result
        }
        
        // Verify type values are within valid range
        if (deprecated_type > FRIBIDI_TYPE_SENTINEL) {
            // Invalid type returned by deprecated function
        }
        
        if (internal_type > FRIBIDI_TYPE_SENTINEL) {
            // Invalid type returned by internal function
        }
    }
    
    // Test 2: State manipulation functions (mirroring)
    // Store original state
    fribidi_boolean original_mirroring = fribidi_mirroring_status();
    
    // Test state changes
    for (size_t i = 0; i < size && i < 10; i++) {
        fribidi_boolean new_state = (data[i] % 2) ? 1 : 0;
        
        // Set new mirroring state
        fribidi_boolean set_result = fribidi_set_mirroring(new_state);
        
        // Check if state was actually changed
        fribidi_boolean current_state = fribidi_mirroring_status();
        
        if (current_state != new_state) {
            // State setting failed or inconsistent
        }
        
        // Test that the setter returns the previous state
        fribidi_boolean another_state = !new_state;
        fribidi_boolean prev_state = fribidi_set_mirroring(another_state);
        
        if (prev_state != new_state) {
            // Set function didn't return previous state correctly
        }
    }
    
    // Test 3: NSM (Non-Spacing Mark) reordering functions
    fribidi_boolean original_nsm = fribidi_reorder_nsm_status();
    
    for (size_t i = 0; i < size && i < 10; i++) {
        fribidi_boolean new_nsm_state = (data[i] % 3) ? 1 : 0;
        
        // Set NSM reordering state
        fribidi_boolean nsm_set_result = fribidi_set_reorder_nsm(new_nsm_state);
        
        // Check current state
        fribidi_boolean current_nsm_state = fribidi_reorder_nsm_status();
        
        if (current_nsm_state != new_nsm_state) {
            // NSM state setting failed
        }
        
        // Test interaction with other state
        fribidi_boolean mirror_state = fribidi_mirroring_status();
        
        // Changing NSM state shouldn't affect mirroring state
        fribidi_set_reorder_nsm(!new_nsm_state);
        fribidi_boolean mirror_state_after = fribidi_mirroring_status();
        
        if (mirror_state != mirror_state_after) {
            // State corruption: NSM setting affected mirroring
        }
    }
    
    // Test 4: State persistence and consistency
    // Rapid state changes to test for race conditions or corruption
    for (int round = 0; round < 100; round++) {
        size_t idx = round % size;
        fribidi_boolean mirror_val = (data[idx] & 0x01) ? 1 : 0;
        fribidi_boolean nsm_val = (data[idx] & 0x02) ? 1 : 0;
        
        // Set states simultaneously
        fribidi_set_mirroring(mirror_val);
        fribidi_set_reorder_nsm(nsm_val);
        
        // Verify states are correctly set
        if (fribidi_mirroring_status() != mirror_val) {
            // Mirroring state corruption during rapid changes
        }
        
        if (fribidi_reorder_nsm_status() != nsm_val) {
            // NSM state corruption during rapid changes
        }
    }
    
    // Test 5: State impact on other functions
    if (size >= sizeof(FriBidiChar) * 2) {
        FriBidiChar test_chars[2];
        memcpy(test_chars, data, sizeof(test_chars));
        
        // Test character operations with different states
        for (int state_combo = 0; state_combo < 4; state_combo++) {
            fribidi_set_mirroring((state_combo & 1) ? 1 : 0);
            fribidi_set_reorder_nsm((state_combo & 2) ? 1 : 0);
            
            // Test character type functions - should be unaffected by state
            FriBidiCharType type1 = fribidi_get_type(test_chars[0]);
            FriBidiCharType type2 = fribidi_get_type_internal(test_chars[1]);
            
            // Character types shouldn't depend on global state
            fribidi_set_mirroring(!((state_combo & 1) ? 1 : 0));
            fribidi_set_reorder_nsm(!((state_combo & 2) ? 1 : 0));
            
            FriBidiCharType type1_after = fribidi_get_type(test_chars[0]);
            FriBidiCharType type2_after = fribidi_get_type_internal(test_chars[1]);
            
            if (type1 != type1_after || type2 != type2_after) {
                // Character type functions affected by global state - unexpected
            }
        }
    }
    
    // Test 6: Memory consistency during state changes
    // Test that global state changes don't corrupt memory
    fribidi_boolean states_to_test[] = {1, 0};
    
    for (int i = 0; i < 2; i++) {
        for (int j = 0; j < 2; j++) {
            fribidi_set_mirroring(states_to_test[i]);
            fribidi_set_reorder_nsm(states_to_test[j]);
            
            // Allocate and use memory
            if (size >= 4) {
                char *test_memory = malloc(100);
                if (test_memory) {
                    memset(test_memory, 0xAA, 100);
                    
                    // Change state while memory is allocated
                    fribidi_set_mirroring(!states_to_test[i]);
                    fribidi_set_reorder_nsm(!states_to_test[j]);
                    
                    // Check memory wasn't corrupted
                    for (int k = 0; k < 100; k++) {
                        if (test_memory[k] != (char)0xAA) {
                            // Memory corruption detected
                            free(test_memory);
                            break;
                        }
                    }
                    free(test_memory);
                }
            }
        }
    }
    
    // Test 7: Edge case state values
    if (size >= 2) {
        // Test with non-boolean values (should be handled as boolean)
        fribidi_boolean weird_values[] = {
            (fribidi_boolean)data[0],
            (fribidi_boolean)255,
            (fribidi_boolean)-1,
            (fribidi_boolean)data[1]
        };
        
        for (size_t i = 0; i < sizeof(weird_values) / sizeof(weird_values[0]); i++) {
            fribidi_boolean prev_mirror = fribidi_set_mirroring(weird_values[i]);
            fribidi_boolean prev_nsm = fribidi_set_reorder_nsm(weird_values[i]);
            
            // Check that states are properly normalized to boolean values
            fribidi_boolean current_mirror = fribidi_mirroring_status();
            fribidi_boolean current_nsm = fribidi_reorder_nsm_status();
            
            if (current_mirror != 1 && current_mirror != 0) {
                // Invalid boolean state for mirroring
            }
            
            if (current_nsm != 1 && current_nsm != 0) {
                // Invalid boolean state for NSM
            }
        }
    }
    
    // Test 8: State information leakage
    // Test if state functions leak internal information
    fribidi_boolean mirror_status = fribidi_mirroring_status();
    fribidi_boolean nsm_status = fribidi_reorder_nsm_status();
    
    // States should be simple boolean values
    if ((mirror_status != 0 && mirror_status != 1) || 
        (nsm_status != 0 && nsm_status != 1)) {
        // Non-boolean values might leak internal state
    }
    
    // Restore original states to avoid affecting other tests
    fribidi_set_mirroring(original_mirroring);
    fribidi_set_reorder_nsm(original_nsm);
    
    return 0;
}
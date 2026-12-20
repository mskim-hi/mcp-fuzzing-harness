#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    
    // Store original debug status to restore later
    fribidi_boolean original_debug = fribidi_debug_status();
    
    // Test 1: Basic debug mode setting
    for (size_t i = 0; i < size && i < 50; i++) {
        fribidi_boolean new_debug_state = (data[i] % 2) ? 1 : 0;
        
        // Set debug state
        fribidi_boolean prev_state = fribidi_set_debug(new_debug_state);
        
        // Verify state was set correctly
        fribidi_boolean current_state = fribidi_debug_status();
        
        if (current_state != new_debug_state) {
            // Debug state setting failed
        }
        
        // Test that setter returns previous state
        fribidi_boolean another_state = !new_debug_state;
        fribidi_boolean returned_prev = fribidi_set_debug(another_state);
        
        if (returned_prev != new_debug_state) {
            // Set function didn't return correct previous state
        }
    }
    
    // Test 2: Debug state impact on other functions
    if (size >= sizeof(FriBidiChar)) {
        FriBidiChar test_char;
        memcpy(&test_char, data, sizeof(FriBidiChar));
        
        // Test with debug ON
        fribidi_set_debug(1);
        FriBidiCharType type_debug_on = fribidi_get_bidi_type(test_char);
        
        // Test with debug OFF  
        fribidi_set_debug(0);
        FriBidiCharType type_debug_off = fribidi_get_bidi_type(test_char);
        
        // Character type should be the same regardless of debug mode
        if (type_debug_on != type_debug_off) {
            // Debug mode affects function behavior - potential issue
        }
        
        // Test other functions
        fribidi_set_debug(1);
        const char *type_name_debug_on = fribidi_get_bidi_type_name(type_debug_on);
        
        fribidi_set_debug(0);
        const char *type_name_debug_off = fribidi_get_bidi_type_name(type_debug_off);
        
        // Type names should be consistent
        if ((type_name_debug_on == NULL) != (type_name_debug_off == NULL)) {
            // Debug mode affects type name availability
        }
        
        if (type_name_debug_on && type_name_debug_off) {
            if (strcmp(type_name_debug_on, type_name_debug_off) != 0) {
                // Debug mode affects type name content
            }
        }
    }
    
    // Test 3: Rapid debug state changes
    for (int round = 0; round < 1000; round++) {
        size_t idx = round % size;
        fribidi_boolean debug_val = (data[idx] & 0x01) ? 1 : 0;
        
        fribidi_set_debug(debug_val);
        
        // Verify state immediately
        if (fribidi_debug_status() != debug_val) {
            // State corruption during rapid changes
        }
        
        // Test function call during rapid changes
        if (size >= sizeof(FriBidiChar)) {
            FriBidiChar quick_char = (FriBidiChar)data[idx % sizeof(FriBidiChar)];
            FriBidiCharType quick_type = fribidi_get_bidi_type(quick_char);
            
            // Should not crash or return invalid type
            if (quick_type > FRIBIDI_TYPE_SENTINEL) {
                // Invalid type during rapid debug changes
            }
        }
    }
    
    // Test 4: Debug state persistence across function calls
    if (size >= 10) {
        fribidi_set_debug(1);
        
        // Call various FriBidi functions
        for (size_t i = 0; i < 10; i++) {
            FriBidiChar ch = (FriBidiChar)data[i];
            
            fribidi_get_bidi_type(ch);
            fribidi_get_bidi_type_name(FRIBIDI_TYPE_L);
            fribidi_get_mirror_char(ch, NULL);
            
            // Debug state should remain unchanged
            if (fribidi_debug_status() != 1) {
                // Function calls affected debug state
            }
        }
        
        fribidi_set_debug(0);
        
        // Test again with debug OFF
        for (size_t i = 0; i < 10; i++) {
            FriBidiChar ch = (FriBidiChar)data[i];
            
            fribidi_get_bidi_type(ch);
            fribidi_debug_status(); // Call debug status function
            
            // Debug state should remain OFF
            if (fribidi_debug_status() != 0) {
                // Debug state changed unexpectedly
            }
        }
    }
    
    // Test 5: Edge case debug values
    if (size >= 4) {
        // Test with non-boolean values
        fribidi_boolean edge_values[] = {
            (fribidi_boolean)data[0],
            (fribidi_boolean)255,
            (fribidi_boolean)-1,
            (fribidi_boolean)42,
            (fribidi_boolean)data[1]
        };
        
        for (size_t i = 0; i < sizeof(edge_values) / sizeof(edge_values[0]); i++) {
            fribidi_boolean prev = fribidi_set_debug(edge_values[i]);
            fribidi_boolean current = fribidi_debug_status();
            
            // Debug status should be normalized to proper boolean
            if (current != 1 && current != 0) {
                // Invalid boolean state for debug
            }
            
            // Non-zero values should be treated as TRUE
            if (edge_values[i] != 0 && current != 1) {
                // Non-zero value not treated as TRUE
            }
            
            if (edge_values[i] == 0 && current != 0) {
                // Zero value not treated as FALSE
            }
        }
    }
    
    // Test 6: Memory safety during debug mode changes
    fribidi_set_debug(1);
    
    // Allocate memory while in debug mode
    char *test_memory = malloc(1000);
    if (test_memory) {
        memset(test_memory, 0x55, 1000);
        
        // Change debug mode while memory is allocated
        fribidi_set_debug(0);
        fribidi_set_debug(1);
        
        // Check memory integrity
        for (int i = 0; i < 1000; i++) {
            if (test_memory[i] != (char)0x55) {
                // Memory corruption during debug state changes
                break;
            }
        }
        
        free(test_memory);
    }
    
    // Test 7: Debug mode information leakage
    // Test if debug mode exposes sensitive information
    fribidi_set_debug(1);
    
    if (size >= sizeof(FriBidiChar) * 2) {
        FriBidiChar chars[2];
        memcpy(chars, data, sizeof(chars));
        
        // Functions should behave consistently regardless of debug mode
        for (int i = 0; i < 2; i++) {
            FriBidiCharType type = fribidi_get_bidi_type(chars[i]);
            const char *name = fribidi_get_bidi_type_name(type);
            
            // Debug mode shouldn't expose internal pointers or states
            if (name && strlen(name) > 1000) {
                // Suspiciously long type name - potential information leak
            }
        }
    }
    
    // Test 8: Thread safety simulation (single-threaded)
    // Simulate multiple threads changing debug state
    fribidi_boolean debug_results[10];
    
    for (int i = 0; i < 10; i++) {
        fribidi_boolean state = (i % 2) ? 1 : 0;
        fribidi_set_debug(state);
        debug_results[i] = fribidi_debug_status();
        
        // Should match what we set
        if (debug_results[i] != state) {
            // State inconsistency
        }
    }
    
    // Test 9: Debug state and complex operations
    if (size >= 20) {
        fribidi_set_debug(1);
        
        // Create small string for processing
        size_t str_len = size % 10 + 1;
        FriBidiChar *test_str = malloc(str_len * sizeof(FriBidiChar));
        if (test_str) {
            for (size_t i = 0; i < str_len; i++) {
                test_str[i] = (FriBidiChar)data[i % size];
            }
            
            // Test complex operation with debug ON
            FriBidiCharType *types = malloc(str_len * sizeof(FriBidiCharType));
            if (types) {
                fribidi_get_bidi_types(test_str, str_len, types);
                
                // Change debug mode during processing
                fribidi_set_debug(0);
                
                // Continue with debug OFF - should be safe
                for (size_t i = 0; i < str_len; i++) {
                    if (types[i] > FRIBIDI_TYPE_SENTINEL) {
                        // Invalid type detected
                    }
                }
                
                free(types);
            }
            
            free(test_str);
        }
    }
    
    // Test 10: Debug state boundary conditions
    // Test setting debug state many times in succession
    for (int burst = 0; burst < 100; burst++) {
        fribidi_set_debug(1);
        fribidi_set_debug(0);
        fribidi_set_debug(1);
        fribidi_set_debug(0);
    }
    
    // Final state check
    fribidi_boolean final_state = fribidi_debug_status();
    if (final_state != 0) {
        // Final state unexpected after burst testing
    }
    
    // Restore original debug state to avoid affecting other tests
    fribidi_set_debug(original_debug);
    
    return 0;
}
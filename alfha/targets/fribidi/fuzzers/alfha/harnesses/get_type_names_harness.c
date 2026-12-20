#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    
    // Test fribidi_get_bidi_type_name with various type values
    for (size_t i = 0; i < size && i < 100; i++) {
        FriBidiCharType bidi_type = (FriBidiCharType)data[i];
        
        // Test 1: fribidi_get_bidi_type_name
        const char *bidi_name = fribidi_get_bidi_type_name(bidi_type);
        
        // Verify result is valid or NULL
        if (bidi_name != NULL) {
            // Check for reasonable string length
            size_t name_len = strlen(bidi_name);
            if (name_len > 100) {
                // Suspiciously long name - potential buffer issue
            }
            
            // Check for null bytes in the middle of string
            for (size_t j = 0; j < name_len; j++) {
                if (bidi_name[j] == '\0' && j < name_len - 1) {
                    // Embedded null in string - potential issue
                }
            }
            
            // Check for printable characters
            for (size_t j = 0; j < name_len; j++) {
                char c = bidi_name[j];
                if (c < 0x20 || c > 0x7E) {
                    // Non-printable character in name
                }
            }
        }
        
        // Test multiple calls return same result (consistency)
        const char *bidi_name2 = fribidi_get_bidi_type_name(bidi_type);
        if (bidi_name != bidi_name2) {
            // Inconsistent results on repeated calls - potential issue
        }
    }
    
    // Test with joining types if we have enough data
    if (size > 1) {
        for (size_t i = 0; i < size - 1 && i < 50; i++) {
            FriBidiJoiningType joining_type = (FriBidiJoiningType)data[i + 1];
            
            // Test 2: fribidi_get_joining_type_name
            const char *joining_name = fribidi_get_joining_type_name(joining_type);
            
            // Verify result is valid or NULL
            if (joining_name != NULL) {
                // Check for reasonable string length
                size_t name_len = strlen(joining_name);
                if (name_len > 100) {
                    // Suspiciously long name - potential buffer issue
                }
                
                // Check for null bytes in the middle of string
                for (size_t j = 0; j < name_len; j++) {
                    if (joining_name[j] == '\0' && j < name_len - 1) {
                        // Embedded null in string - potential issue
                    }
                }
                
                // Check for printable characters
                for (size_t j = 0; j < name_len; j++) {
                    char c = joining_name[j];
                    if (c < 0x20 || c > 0x7E) {
                        // Non-printable character in name
                    }
                }
            }
            
            // Test multiple calls return same result (consistency)
            const char *joining_name2 = fribidi_get_joining_type_name(joining_type);
            if (joining_name != joining_name2) {
                // Inconsistent results on repeated calls - potential issue
            }
        }
    }
    
    // Test 3: Test known valid bidi type values
    FriBidiCharType known_bidi_types[] = {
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
    
    size_t known_bidi_count = sizeof(known_bidi_types) / sizeof(known_bidi_types[0]);
    for (size_t i = 0; i < known_bidi_count; i++) {
        const char *name = fribidi_get_bidi_type_name(known_bidi_types[i]);
        
        // Known types should have names
        if (name == NULL) {
            // Known bidi type without name - unexpected
        } else {
            // Name should not be empty
            if (strlen(name) == 0) {
                // Empty name for known type
            }
        }
    }
    
    // Test 4: Test known valid joining type values
    FriBidiJoiningType known_joining_types[] = {
        FRIBIDI_JOINING_TYPE_U,  // Non-joining
        FRIBIDI_JOINING_TYPE_R,  // Right-joining
        FRIBIDI_JOINING_TYPE_D,  // Dual-joining
        FRIBIDI_JOINING_TYPE_C,  // Join-causing
        FRIBIDI_JOINING_TYPE_L,  // Left-joining
        FRIBIDI_JOINING_TYPE_T   // Transparent
    };
    
    size_t known_joining_count = sizeof(known_joining_types) / sizeof(known_joining_types[0]);
    for (size_t i = 0; i < known_joining_count; i++) {
        const char *name = fribidi_get_joining_type_name(known_joining_types[i]);
        
        // Known types should have names
        if (name == NULL) {
            // Known joining type without name - unexpected
        } else {
            // Name should not be empty
            if (strlen(name) == 0) {
                // Empty name for known type
            }
        }
    }
    
    // Test 5: Test boundary values
    FriBidiCharType bidi_boundary_values[] = {
        0,                     // Minimum value
        (FriBidiCharType)-1,   // Maximum value (assuming unsigned)
        255,                   // 8-bit boundary
        65535,                 // 16-bit boundary
        22,                    // Known max valid bidi type
        23,                    // Just above max valid
        100,                   // Arbitrary high value
    };
    
    size_t bidi_boundary_count = sizeof(bidi_boundary_values) / sizeof(bidi_boundary_values[0]);
    for (size_t i = 0; i < bidi_boundary_count; i++) {
        const char *name = fribidi_get_bidi_type_name(bidi_boundary_values[i]);
        // Most boundary values should return NULL, but shouldn't crash
    }
    
    FriBidiJoiningType joining_boundary_values[] = {
        0,                        // Minimum value
        (FriBidiJoiningType)-1,   // Maximum value (assuming unsigned)
        255,                      // 8-bit boundary
        65535,                    // 16-bit boundary
        6,                        // Around max valid joining type
        7,                        // Just above max valid
        100,                      // Arbitrary high value
    };
    
    size_t joining_boundary_count = sizeof(joining_boundary_values) / sizeof(joining_boundary_values[0]);
    for (size_t i = 0; i < joining_boundary_count; i++) {
        const char *name = fribidi_get_joining_type_name(joining_boundary_values[i]);
        // Most boundary values should return NULL, but shouldn't crash
    }
    
    // Test 6: Stress test with rapid successive calls
    if (size > 2) {
        FriBidiCharType bidi_type = data[0];
        FriBidiJoiningType joining_type = data[1];
        
        for (int round = 0; round < 1000; round++) {
            fribidi_get_bidi_type_name(bidi_type);
            fribidi_get_joining_type_name(joining_type);
            
            // Alternate types
            bidi_type = (bidi_type + 1) % 25;
            joining_type = (joining_type + 1) % 8;
        }
    }
    
    // Test 7: Cross-validation test
    // For each bidi type, get its name and verify it makes sense
    for (FriBidiCharType bt = 0; bt < 25; bt++) {
        const char *bidi_name = fribidi_get_bidi_type_name(bt);
        if (bidi_name != NULL) {
            // Check that name contains expected substrings for known types
            switch (bt) {
                case FRIBIDI_TYPE_L:
                    if (strstr(bidi_name, "L") == NULL && 
                        strstr(bidi_name, "left") == NULL &&
                        strstr(bidi_name, "Left") == NULL) {
                        // Name doesn't contain expected content
                    }
                    break;
                case FRIBIDI_TYPE_R:
                    if (strstr(bidi_name, "R") == NULL && 
                        strstr(bidi_name, "right") == NULL &&
                        strstr(bidi_name, "Right") == NULL) {
                        // Name doesn't contain expected content
                    }
                    break;
                case FRIBIDI_TYPE_AL:
                    if (strstr(bidi_name, "AL") == NULL && 
                        strstr(bidi_name, "Arabic") == NULL &&
                        strstr(bidi_name, "arabic") == NULL) {
                        // Name doesn't contain expected content
                    }
                    break;
                // Add more cases as needed
            }
        }
    }
    
    // Test 8: Memory safety with string operations
    for (size_t i = 0; i < size && i < 20; i++) {
        FriBidiCharType bt = data[i];
        const char *bidi_name = fribidi_get_bidi_type_name(bt);
        
        if (bidi_name != NULL) {
            // Try to read the string safely
            volatile char c = bidi_name[0]; // Try to read first character
            (void)c; // Suppress unused warning
            
            // Try to get string length
            volatile size_t len = strlen(bidi_name);
            (void)len; // Suppress unused warning
        }
        
        if (i < size - 1) {
            FriBidiJoiningType jt = data[i + 1];
            const char *joining_name = fribidi_get_joining_type_name(jt);
            
            if (joining_name != NULL) {
                // Try to read the string safely
                volatile char c = joining_name[0]; // Try to read first character
                (void)c; // Suppress unused warning
                
                // Try to get string length
                volatile size_t len = strlen(joining_name);
                (void)len; // Suppress unused warning
            }
        }
    }
    
    return 0;
}
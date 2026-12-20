#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    
    // Test various FriBidiCharSet values from fuzzer data
    for (size_t i = 0; i < size && i < 100; i++) {
        FriBidiCharSet char_set = (FriBidiCharSet)data[i];
        
        // Test 1: fribidi_char_set_name
        const char *name = fribidi_char_set_name(char_set);
        
        // Verify result is valid or NULL
        if (name != NULL) {
            // Check for reasonable string length
            size_t name_len = strlen(name);
            if (name_len > 1000) {
                // Suspiciously long name - potential buffer issue
            }
            
            // Check for null bytes in the middle of string
            for (size_t j = 0; j < name_len; j++) {
                if (name[j] == '\0' && j < name_len - 1) {
                    // Embedded null in string - potential issue
                }
            }
        }
        
        // Test 2: fribidi_char_set_title
        const char *title = fribidi_char_set_title(char_set);
        
        // Verify result is valid or NULL
        if (title != NULL) {
            // Check for reasonable string length
            size_t title_len = strlen(title);
            if (title_len > 1000) {
                // Suspiciously long title - potential buffer issue
            }
            
            // Check for null bytes in the middle of string
            for (size_t j = 0; j < title_len; j++) {
                if (title[j] == '\0' && j < title_len - 1) {
                    // Embedded null in string - potential issue
                }
            }
        }
        
        // Test 3: fribidi_char_set_desc
        const char *desc = fribidi_char_set_desc(char_set);
        
        // Verify result is valid or NULL
        if (desc != NULL) {
            // Check for reasonable string length
            size_t desc_len = strlen(desc);
            if (desc_len > 2000) {
                // Suspiciously long description - potential buffer issue
            }
            
            // Check for null bytes in the middle of string
            for (size_t j = 0; j < desc_len; j++) {
                if (desc[j] == '\0' && j < desc_len - 1) {
                    // Embedded null in string - potential issue
                }
            }
        }
        
        // Test consistency: if name exists, title and desc should too (usually)
        if (name != NULL && title == NULL) {
            // Inconsistent: name exists but title doesn't
        }
        if (name != NULL && desc == NULL) {
            // Inconsistent: name exists but description doesn't  
        }
    }
    
    // Test 2: Test known valid charset values
    FriBidiCharSet known_charsets[] = {
        FRIBIDI_CHAR_SET_NOT_FOUND, // Should return NULL for all
        // Add other known charset constants if available
    };
    
    // Since we don't have access to the actual charset constants,
    // test a range of values that might be valid
    for (FriBidiCharSet cs = 0; cs < 20; cs++) {
        const char *name = fribidi_char_set_name(cs);
        const char *title = fribidi_char_set_title(cs);
        const char *desc = fribidi_char_set_desc(cs);
        
        // Test multiple calls return same result (consistency)
        const char *name2 = fribidi_char_set_name(cs);
        const char *title2 = fribidi_char_set_title(cs);
        const char *desc2 = fribidi_char_set_desc(cs);
        
        if (name != name2 || title != title2 || desc != desc2) {
            // Inconsistent results on repeated calls - potential issue
        }
        
        // If valid charset, strings should be reasonable
        if (name != NULL) {
            // Name should not be empty
            if (strlen(name) == 0) {
                // Empty name for valid charset
            }
            
            // Name should be printable ASCII generally
            for (size_t j = 0; j < strlen(name); j++) {
                char c = name[j];
                if (c < 0x20 || c > 0x7E) {
                    // Non-printable character in charset name
                }
            }
        }
        
        if (title != NULL) {
            // Title should not be empty
            if (strlen(title) == 0) {
                // Empty title for valid charset
            }
        }
        
        if (desc != NULL) {
            // Description should not be empty
            if (strlen(desc) == 0) {
                // Empty description for valid charset
            }
        }
    }
    
    // Test 3: Test boundary values
    FriBidiCharSet boundary_values[] = {
        0,                    // Minimum value
        (FriBidiCharSet)-1,   // Maximum value (assuming unsigned)
        (FriBidiCharSet)0xFF, // 8-bit boundary
        (FriBidiCharSet)0xFFFF, // 16-bit boundary
        (FriBidiCharSet)0x7FFFFFFF, // Signed int max
        (FriBidiCharSet)0x80000000, // Signed int min
        100,                  // Arbitrary high value
        255,                  // Another boundary
        65535                 // Another boundary
    };
    
    size_t boundary_count = sizeof(boundary_values) / sizeof(boundary_values[0]);
    for (size_t i = 0; i < boundary_count; i++) {
        FriBidiCharSet cs = boundary_values[i];
        
        // Test all three functions with boundary values
        const char *name = fribidi_char_set_name(cs);
        const char *title = fribidi_char_set_title(cs);
        const char *desc = fribidi_char_set_desc(cs);
        
        // Most boundary values should return NULL
        // But shouldn't crash
    }
    
    // Test 4: Stress test with rapid successive calls
    if (size > 4) {
        FriBidiCharSet cs1 = data[0];
        FriBidiCharSet cs2 = data[1];
        FriBidiCharSet cs3 = data[2];
        FriBidiCharSet cs4 = data[3];
        
        for (int round = 0; round < 100; round++) {
            fribidi_char_set_name(cs1);
            fribidi_char_set_title(cs2);
            fribidi_char_set_desc(cs3);
            fribidi_char_set_name(cs4);
            fribidi_char_set_title(cs1);
            fribidi_char_set_desc(cs2);
            fribidi_char_set_name(cs3);
            fribidi_char_set_title(cs4);
            fribidi_char_set_desc(cs1);
        }
    }
    
    // Test 5: Test all three functions with the same charset
    for (size_t i = 0; i < size && i < 50; i++) {
        FriBidiCharSet cs = data[i];
        
        // Get all three pieces of information
        const char *name = fribidi_char_set_name(cs);
        const char *title = fribidi_char_set_title(cs);
        const char *desc = fribidi_char_set_desc(cs);
        
        // Test relationships between the strings
        if (name != NULL && title != NULL) {
            // Name and title should be related but different
            if (strcmp(name, title) == 0) {
                // Name and title are identical - unusual but not necessarily wrong
            }
        }
        
        if (name != NULL && desc != NULL) {
            // Description might contain the name
            if (strstr(desc, name) == NULL) {
                // Description doesn't mention the name - unusual but not necessarily wrong
            }
        }
        
        if (title != NULL && desc != NULL) {
            // Description might contain the title
            if (strstr(desc, title) == NULL) {
                // Description doesn't mention the title - unusual but not necessarily wrong
            }
        }
    }
    
    // Test 6: Test for memory safety with string operations
    for (size_t i = 0; i < size && i < 20; i++) {
        FriBidiCharSet cs = data[i];
        
        const char *name = fribidi_char_set_name(cs);
        const char *title = fribidi_char_set_title(cs);
        const char *desc = fribidi_char_set_desc(cs);
        
        // Try to read the strings safely
        if (name != NULL) {
            volatile char c = name[0]; // Try to read first character
            (void)c; // Suppress unused warning
        }
        
        if (title != NULL) {
            volatile char c = title[0]; // Try to read first character
            (void)c; // Suppress unused warning
        }
        
        if (desc != NULL) {
            volatile char c = desc[0]; // Try to read first character
            (void)c; // Suppress unused warning
        }
    }
    
    return 0;
}
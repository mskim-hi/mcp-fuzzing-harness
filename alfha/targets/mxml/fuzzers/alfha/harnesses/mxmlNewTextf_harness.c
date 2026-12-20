/*
 * MXML NewTextf Format String Fuzzing Harness
 * Priority: CRITICAL - Format String Vulnerability
 * 
 * This harness targets mxmlNewTextf which creates text nodes with printf-style formatting.
 * Major vulnerabilities include:
 * - Format string attacks through format parameter
 * - Stack/heap corruption via %n specifier
 * - Information disclosure via %x, %p specifiers
 * - Buffer overflow in text content generation
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "mxml.h"

#ifdef __cplusplus
extern "C" {
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1 || size > 8192) {
        return 0;
    }

    // Create root element for text nodes
    mxml_node_t *xml = mxmlNewXML("1.0");
    if (!xml) return 0;
    
    mxml_node_t *root = mxmlNewElement(xml, "root");
    if (!root) {
        mxmlDelete(xml);
        return 0;
    }

    // Prepare format string from fuzzing input
    char *format_str = malloc(size + 1);
    if (!format_str) {
        mxmlDelete(xml);
        return 0;
    }

    memcpy(format_str, data, size);
    format_str[size] = '\0';

    // Remove embedded nulls that could truncate format string
    for (size_t i = 0; i < size; i++) {
        if (format_str[i] == '\0') format_str[i] = 'x';
    }

    // Test 1: Basic format string vulnerability - no arguments
    mxml_node_t *text1 = mxmlNewTextf(root, false, format_str);

    // Test 2: Format string with minimal arguments
    mxml_node_t *text2 = mxmlNewTextf(root, true, format_str, 
                                      "string_arg");

    // Test 3: Format string with various argument types
    mxml_node_t *text3 = mxmlNewTextf(root, false, format_str,
                                      42,              // int
                                      3.14159,         // double
                                      "test_str",      // string
                                      0xdeadbeef,      // hex value
                                      (void*)0x1000);  // pointer

    // Test 4: Format string with stack/heap addresses for %n exploitation
    int stack_var = 0;
    int *heap_var = malloc(sizeof(int));
    if (heap_var) {
        *heap_var = 0;
        mxml_node_t *text4 = mxmlNewTextf(root, true, format_str,
                                          &stack_var,   // stack address
                                          heap_var,     // heap address
                                          &format_str); // another address
        free(heap_var);
    }

    // Test 5: Large format string arguments to trigger buffer overflows
    char large_str[1024];
    memset(large_str, 'A', sizeof(large_str) - 1);
    large_str[sizeof(large_str) - 1] = '\0';
    
    mxml_node_t *text5 = mxmlNewTextf(root, false, format_str, large_str);

    // Test 6: Multiple format strings to test memory corruption persistence
    for (int i = 0; i < 5 && i * 100 < size; i++) {
        char limited_format[100];
        size_t copy_size = (size > 99) ? 99 : size;
        memcpy(limited_format, format_str, copy_size);
        limited_format[copy_size] = '\0';
        
        mxml_node_t *text_loop = mxmlNewTextf(root, i % 2, limited_format, i, i * 2);
    }

    // Test reading text content to trigger any corruption
    mxml_node_t *current = mxmlGetFirstChild(root);
    while (current) {
        if (mxmlGetType(current) == MXML_TYPE_TEXT) {
            bool whitespace;
            const char *text_content = mxmlGetText(current, &whitespace);
            // Verify text content is accessible without crashing
        }
        current = mxmlGetNextSibling(current);
    }

    free(format_str);
    mxmlDelete(xml);
    
    return 0;
}

#ifdef __cplusplus
}
#endif
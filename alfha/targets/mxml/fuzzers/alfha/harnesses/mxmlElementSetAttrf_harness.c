/*
 * MXML ElementSetAttrf Format String Fuzzing Harness
 * Priority: CRITICAL - Format String Vulnerability
 * 
 * This harness targets mxmlElementSetAttrf which uses printf-style formatting
 * and is susceptible to format string attacks when user input is used as format string.
 * 
 * Potential vulnerabilities:
 * - Format string attacks (%n, %x, %s specifiers)
 * - Buffer overflow in attribute value formatting
 * - Memory corruption through invalid format specifiers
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
    if (size < 2 || size > 4096) {
        return 0;
    }

    // Create a simple XML tree to work with
    mxml_node_t *xml = mxmlNewXML("1.0");
    if (!xml) return 0;
    
    mxml_node_t *element = mxmlNewElement(xml, "test");
    if (!element) {
        mxmlDelete(xml);
        return 0;
    }

    // Split input into attribute name and format string
    size_t split_point = size / 2;
    
    char *attr_name = malloc(split_point + 1);
    char *format_str = malloc(size - split_point + 1);
    
    if (!attr_name || !format_str) {
        free(attr_name);
        free(format_str);
        mxmlDelete(xml);
        return 0;
    }

    memcpy(attr_name, data, split_point);
    attr_name[split_point] = '\0';
    
    memcpy(format_str, data + split_point, size - split_point);
    format_str[size - split_point] = '\0';

    // Clean up null bytes and control characters that could crash the program
    for (size_t i = 0; i < split_point; i++) {
        if (attr_name[i] == '\0' || attr_name[i] < 32) attr_name[i] = 'x';
    }
    for (size_t i = 0; i < size - split_point; i++) {
        if (format_str[i] == '\0') format_str[i] = 'x';
    }

    // Test 1: Direct format string vulnerability
    // This is the main vulnerability - format_str is used as format string
    mxmlElementSetAttrf(element, attr_name, format_str, "dummy_arg");

    // Test 2: Format string with various argument types
    mxmlElementSetAttrf(element, attr_name, format_str, 
                        123,           // int
                        456.789,       // double
                        "test_string", // string
                        0xdeadbeef);   // hex

    // Test 3: Format string with potential memory addresses
    void *stack_addr = &attr_name;
    void *heap_addr = attr_name;
    mxmlElementSetAttrf(element, attr_name, format_str, 
                        stack_addr, heap_addr);

    // Test 4: Multiple format string attacks on same element
    mxmlElementSetAttrf(element, "attr1", format_str, "arg1");
    mxmlElementSetAttrf(element, "attr2", format_str, "arg2");

    // Test 5: Format string with no arguments (most dangerous)
    mxmlElementSetAttrf(element, attr_name, format_str);

    // Verify the element still has valid structure after potential corruption
    const char *attr_value = mxmlElementGetAttr(element, attr_name);
    size_t attr_count = mxmlElementGetAttrCount(element);

    // Test reading back attributes to trigger any corruption
    for (size_t i = 0; i < attr_count && i < 10; i++) {
        const char *name;
        const char *value = mxmlElementGetAttrByIndex(element, i, &name);
    }

    free(attr_name);
    free(format_str);
    mxmlDelete(xml);
    
    return 0;
}

#ifdef __cplusplus
}
#endif
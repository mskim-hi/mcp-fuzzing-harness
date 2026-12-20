/*
 * MXML Comprehensive Format String Vulnerability Harness
 * Priority: CRITICAL - All Format String Functions
 * 
 * This harness targets ALL format string functions in mxml:
 * - mxmlSetTextf, mxmlNewCDATAf, mxmlNewCommentf, mxmlNewDeclarationf
 * - mxmlNewDirectivef, mxmlNewOpaquef, mxmlSetCDATAf, mxmlSetCommentf
 * - mxmlSetDeclarationf, mxmlSetDirectivef, mxmlSetOpaquef
 * 
 * Critical vulnerabilities targeted:
 * - Format string attacks (%n, %x, %s, %p)
 * - Stack/heap information disclosure
 * - Arbitrary memory read/write via %n
 * - Buffer overflow in format string processing
 * - Type confusion in vararg handling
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

// Test data for format string exploitation
static const char* dangerous_format_strings[] = {
    // Basic format string attacks
    "%s%s%s%s%s%s%s%s",                    // Stack reading
    "%x%x%x%x%x%x%x%x",                    // Hex dump of stack
    "%p%p%p%p%p%p%p%p",                    // Pointer disclosure
    "%n%n%n%n",                            // Memory writing
    "%1000000s",                           // Large width specifier
    "%.*s",                                // Width via argument
    "%.1000000s",                          // Large precision
    "%1000000d",                           // Large width for integer
    
    // Advanced format string attacks
    "%08x.%08x.%08x.%08x",                // Formatted hex dump
    "%n%hn%hhn%ln",                        // Different size writes
    "%*%*%*%*%s%s%s%s",                    // Variable width attacks
    "AAAA%8$n",                            // Direct parameter access
    "BBBB%10$x",                           // Parameter jumping
    
    // Boundary testing
    "%s%n%s%n%s%n%s%n",                   // Mixed read/write
    "%65536s",                             // Very large width
    "%65536d",                             // Very large integer width
    "%.65536s",                            // Very large precision
    
    // Unicode and encoding attacks
    "%\xff%\xff%\xff%\xff",               // Invalid format specifiers
    "%\x00%\x00%\x00%\x00",               // Null bytes in format
    
    NULL
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2 || size > 8192) {
        return 0;
    }

    // Create base XML structure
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

    // Test arguments for format string functions
    int test_int = 0xDEADBEEF;
    int *test_int_ptr = &test_int;
    double test_double = 3.14159;
    char test_string[] = "test_string";
    void *test_ptr = &test_string;
    
    // Large buffer for width specifier attacks
    char large_buffer[2048];
    memset(large_buffer, 'A', sizeof(large_buffer) - 1);
    large_buffer[sizeof(large_buffer) - 1] = '\0';

    // Test 1: mxmlSetTextf - Format string in text setting
    mxml_node_t *text_node = mxmlNewText(root, false, "initial");
    if (text_node) {
        mxmlSetTextf(text_node, false, format_str, 
                     test_int, test_double, test_string, test_ptr, test_int_ptr);
        
        // Try with no arguments (most dangerous)
        mxmlSetTextf(text_node, true, format_str);
        
        // Try with many arguments
        mxmlSetTextf(text_node, false, format_str,
                     test_int, test_double, test_string, test_ptr,
                     0x1234, 0x5678, large_buffer, &large_buffer);
    }

    // Test 2: mxmlNewCDATAf - Format string in CDATA creation
    mxml_node_t *cdata_node = mxmlNewCDATAf(root, format_str, 
                                            test_int, test_string, test_ptr);
    
    // Test with stack addresses for %n exploitation
    mxml_node_t *cdata_node2 = mxmlNewCDATAf(root, format_str,
                                             &test_int, &test_double, test_int_ptr);

    // Test 3: mxmlNewCommentf - Format string in comment creation  
    mxml_node_t *comment_node = mxmlNewCommentf(root, format_str,
                                               "comment_arg", 0xFEEDBEEF);
    
    // Test with format string as only argument
    mxml_node_t *comment_node2 = mxmlNewCommentf(root, format_str);

    // Test 4: mxmlNewDeclarationf - Format string in declaration
    mxml_node_t *decl_node = mxmlNewDeclarationf(root, format_str,
                                                "version=\"1.0\"", test_int);

    // Test 5: mxmlNewDirectivef - Format string in directive
    mxml_node_t *dir_node = mxmlNewDirectivef(root, format_str,
                                             "stylesheet", "type=\"text/css\"");

    // Test 6: mxmlNewOpaquef - Format string in opaque data
    mxml_node_t *opaque_node = mxmlNewOpaquef(root, format_str,
                                             test_string, test_int, test_double);

    // Test 7: Set functions on existing nodes
    if (cdata_node) {
        mxmlSetCDATAf(cdata_node, format_str, large_buffer, &test_int);
    }
    
    if (comment_node) {
        mxmlSetCommentf(comment_node, format_str, test_ptr, 0xCAFEBABE);
    }
    
    if (decl_node) {
        mxmlSetDeclarationf(decl_node, format_str, "encoding=\"UTF-8\"");
    }
    
    if (dir_node) {
        mxmlSetDirectivef(dir_node, format_str, test_string);
    }
    
    if (opaque_node) {
        mxmlSetOpaquef(opaque_node, format_str, &test_double);
    }

    // Test 8: Use predefined dangerous format strings
    for (const char **dangerous_fmt = dangerous_format_strings; *dangerous_fmt; dangerous_fmt++) {
        // Test each dangerous format string with multiple functions
        mxml_node_t *dangerous_text = mxmlNewTextf(root, false, *dangerous_fmt,
                                                  test_int, test_string, test_ptr);
        
        mxml_node_t *dangerous_cdata = mxmlNewCDATAf(root, *dangerous_fmt,
                                                    &test_int, test_double);
        
        mxml_node_t *dangerous_comment = mxmlNewCommentf(root, *dangerous_fmt,
                                                        test_int_ptr, large_buffer);
        
        // Test setting on existing nodes
        if (text_node) {
            mxmlSetTextf(text_node, false, *dangerous_fmt, test_int, test_ptr);
        }
    }

    // Test 9: Format string with circular references
    char recursive_format[256];
    snprintf(recursive_format, sizeof(recursive_format), 
             "%%s recursive: %s", format_str);
    
    mxml_node_t *recursive_node = mxmlNewTextf(root, false, recursive_format,
                                              recursive_format, &recursive_format);

    // Test 10: Format string with very large argument counts
    mxml_node_t *many_args_node = mxmlNewTextf(root, false, format_str,
        test_int, test_double, test_string, test_ptr, test_int_ptr,
        large_buffer, &large_buffer, &test_double, &test_string,
        0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xA);

    // Test 11: Mixed format strings with different data types
    for (int i = 0; i < 10 && i * 50 < size; i++) {
        char mixed_format[100];
        size_t copy_size = (size > 99) ? 99 : size;
        memcpy(mixed_format, format_str + (i * 50), 
               copy_size > (i * 50) ? copy_size - (i * 50) : 0);
        mixed_format[copy_size > (i * 50) ? copy_size - (i * 50) : 0] = '\0';
        
        // Test with type-confused arguments
        mxml_node_t *mixed_node = mxmlNewOpaquef(root, mixed_format,
                                                (char*)test_int,      // int as string
                                                (int)test_string,     // string as int
                                                (double)test_ptr);    // ptr as double
    }

    // Test reading back all the created content to trigger any corruption
    mxml_node_t *current = mxmlGetFirstChild(root);
    while (current) {
        mxml_type_t type = mxmlGetType(current);
        
        switch (type) {
            case MXML_TYPE_TEXT: {
                bool whitespace;
                const char *text = mxmlGetText(current, &whitespace);
                break;
            }
            case MXML_TYPE_CDATA: {
                const char *cdata = mxmlGetCDATA(current);
                break;
            }
            case MXML_TYPE_COMMENT: {
                const char *comment = mxmlGetComment(current);
                break;
            }
            case MXML_TYPE_DECLARATION: {
                const char *decl = mxmlGetDeclaration(current);
                break;
            }
            case MXML_TYPE_DIRECTIVE: {
                const char *dir = mxmlGetDirective(current);
                break;
            }
            case MXML_TYPE_OPAQUE: {
                const char *opaque = mxmlGetOpaque(current);
                break;
            }
            default:
                break;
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
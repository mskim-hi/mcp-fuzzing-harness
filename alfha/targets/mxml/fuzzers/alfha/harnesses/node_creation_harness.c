/*
 * MXML Node Creation Functions Fuzzing Harness
 * Priority: MEDIUM/LOW - Node Creation and Content Injection
 * 
 * This harness targets node creation and content functions:
 * - mxmlNewText - Text node creation with XML injection
 * - mxmlElementGetAttr - Attribute reading operations
 * - Various utility functions for node access
 * 
 * Vulnerabilities targeted:
 * - XML injection through text content
 * - Content validation bypass
 * - Node type confusion
 * - Memory allocation in node creation
 * - Unicode/encoding attacks in content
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
    if (size < 1 || size > 16384) {
        return 0;
    }

    // Create base XML structure
    mxml_node_t *xml = mxmlNewXML("1.0");
    if (!xml) return 0;
    
    mxml_node_t *root = mxmlNewElement(xml, "test_root");
    if (!root) {
        mxmlDelete(xml);
        return 0;
    }

    // Prepare content strings from fuzzing input
    char *text_content = malloc(size + 1);
    char *attr_name = malloc(size + 1);
    char *element_name = malloc(size + 1);
    
    if (!text_content || !attr_name || !element_name) {
        free(text_content);
        free(attr_name);
        free(element_name);
        mxmlDelete(xml);
        return 0;
    }
    
    memcpy(text_content, data, size);
    text_content[size] = '\0';
    
    // Create variations for different parameters
    size_t third = size / 3;
    memcpy(attr_name, data, third);
    attr_name[third] = '\0';
    
    memcpy(element_name, data + third, size - third);
    element_name[size - third] = '\0';
    
    // Clean up null bytes that could truncate strings unexpectedly
    for (size_t i = 0; i < size; i++) {
        if (text_content[i] == '\0') text_content[i] = 'x';
    }
    for (size_t i = 0; i < third; i++) {
        if (attr_name[i] == '\0') attr_name[i] = 'y';
    }
    for (size_t i = 0; i < size - third; i++) {
        if (element_name[i] == '\0') element_name[i] = 'z';
    }

    // Test 1: mxmlNewText XML injection attacks
    // Test various XML injection patterns in text content
    mxml_node_t *text_nodes[20];
    int text_count = 0;
    
    // Basic text injection
    text_nodes[text_count++] = mxmlNewText(root, false, text_content);
    text_nodes[text_count++] = mxmlNewText(root, true, text_content);
    
    // XML injection patterns
    char injection_patterns[][128] = {
        "<script>alert(1)</script>",                    // HTML/JavaScript injection
        "]]><script>alert(1)</script><![CDATA[",       // CDATA escape injection
        "</root><script>alert(1)</script><root>",      // Element break-out injection
        "&lt;script&gt;alert(1)&lt;/script&gt;",      // Entity-encoded injection
        "<?xml version=\"1.0\"?><injected/>",          // XML declaration injection
        "<!-- comment --><injected/>",                  // Comment injection
        "<![CDATA[]]><injected/><![CDATA[",            // Mixed CDATA injection
        "&#60;script&#62;alert(1)&#60;/script&#62;",   // Numeric entity injection
        "\x00<script>alert(1)</script>\x00",           // Null byte injection
        "<script xmlns=\"http://malicious.com\">",      // Namespace injection
    };
    
    for (size_t i = 0; i < sizeof(injection_patterns)/sizeof(injection_patterns[0]) && text_count < 20; i++) {
        text_nodes[text_count++] = mxmlNewText(root, false, injection_patterns[i]);
    }
    
    // Test with very long content
    char *long_content = malloc(8192);
    if (long_content) {
        memset(long_content, 'A', 8191);
        long_content[8191] = '\0';
        
        // Inject XML at various positions
        for (int pos = 100; pos < 8000; pos += 1000) {
            strcpy(long_content + pos, "<script>");
        }
        
        mxml_node_t *long_text = mxmlNewText(root, false, long_content);
        free(long_content);
    }
    
    // Test 2: Unicode and encoding attacks
    char unicode_attacks[][64] = {
        "测试中文字符",                                    // Chinese characters
        "🎯💀🚨",                                        // Emojis
        "\xC0\x80",                                      // Invalid UTF-8 (overlong encoding)
        "\xED\xA0\x80\xED\xB0\x80",                     // UTF-8 surrogate pairs
        "\xFF\xFE\x00\x00",                             // BOM sequences
        "\x00\x01\x02\x03\x04\x05",                     // Control characters
        "\x7F\x80\x81\x82",                             // Boundary characters
    };
    
    for (size_t i = 0; i < sizeof(unicode_attacks)/sizeof(unicode_attacks[0]); i++) {
        mxml_node_t *unicode_text = mxmlNewText(root, false, unicode_attacks[i]);
    }
    
    // Test 3: Element creation with malicious names
    char malicious_element_names[][64] = {
        "",                                              // Empty name
        " ",                                             // Whitespace name
        "\t\n\r",                                        // Control chars
        "element with spaces",                           // Invalid XML name
        "123element",                                    // Name starting with number
        "element-with-dashes",                           // Valid but uncommon
        "element:with:colons",                           // Namespace-like
        "<script>",                                      // HTML injection
        "../../etc/passwd",                              // Path injection
        "element\x00truncated",                          // Null truncation
    };
    
    for (size_t i = 0; i < sizeof(malicious_element_names)/sizeof(malicious_element_names[0]); i++) {
        mxml_node_t *mal_elem = mxmlNewElement(root, malicious_element_names[i]);
        if (mal_elem) {
            // Add content to malicious elements
            mxmlNewText(mal_elem, false, "malicious content");
            mxmlElementSetAttr(mal_elem, "malicious", "attribute");
        }
    }
    
    // Test 4: Attribute reading with various edge cases
    // First create elements with diverse attributes
    mxml_node_t *attr_test_elem = mxmlNewElement(root, "attr_test");
    if (attr_test_elem) {
        // Set various attributes for testing
        mxmlElementSetAttr(attr_test_elem, attr_name, text_content);
        mxmlElementSetAttr(attr_test_elem, "normal_attr", "normal_value");
        mxmlElementSetAttr(attr_test_elem, "", "empty_name");
        mxmlElementSetAttr(attr_test_elem, "empty_value", "");
        mxmlElementSetAttr(attr_test_elem, "unicode", "测试中文");
        mxmlElementSetAttr(attr_test_elem, "special_chars", "<>&\"'");
        mxmlElementSetAttr(attr_test_elem, "long_name", "value");
        
        // Test attribute reading
        const char *read_attrs[] = {
            attr_name,
            "normal_attr",
            "",                          // Empty attribute name
            "nonexistent",               // Non-existent attribute
            "unicode",
            "special_chars",
            NULL,                        // NULL attribute name
        };
        
        for (size_t i = 0; i < sizeof(read_attrs)/sizeof(read_attrs[0]); i++) {
            const char *attr_value = mxmlElementGetAttr(attr_test_elem, read_attrs[i]);
            // Test returned value without causing crashes
            if (attr_value) {
                size_t len = strlen(attr_value);  // Just verify it's readable
            }
        }
        
        // Test attribute enumeration
        size_t attr_count = mxmlElementGetAttrCount(attr_test_elem);
        for (size_t i = 0; i < attr_count; i++) {
            const char *name;
            const char *value = mxmlElementGetAttrByIndex(attr_test_elem, i, &name);
            // Verify both name and value are readable
            if (name) {
                size_t name_len = strlen(name);
            }
            if (value) {
                size_t value_len = strlen(value);
            }
        }
        
        // Test out-of-bounds attribute access
        const char *oob_name;
        const char *oob_value = mxmlElementGetAttrByIndex(attr_test_elem, 999999, &oob_name);
        
        // Test with NULL pointers
        const char *null_test1 = mxmlElementGetAttrByIndex(attr_test_elem, 0, NULL);
        const char *null_test2 = mxmlElementGetAttr(NULL, "test");
    }
    
    // Test 5: Node type confusion attacks
    // Create nodes of different types and try to access them incorrectly
    mxml_node_t *various_nodes[10];
    int node_count = 0;
    
    various_nodes[node_count++] = mxmlNewText(root, false, text_content);
    various_nodes[node_count++] = mxmlNewCDATA(root, text_content);
    various_nodes[node_count++] = mxmlNewComment(root, text_content);
    various_nodes[node_count++] = mxmlNewElement(root, element_name);
    various_nodes[node_count++] = mxmlNewInteger(root, 12345);
    various_nodes[node_count++] = mxmlNewReal(root, 3.14159);
    various_nodes[node_count++] = mxmlNewOpaque(root, text_content);
    
    // Try to access each node as different types (type confusion)
    for (int i = 0; i < node_count; i++) {
        if (various_nodes[i]) {
            mxml_type_t actual_type = mxmlGetType(various_nodes[i]);
            
            // Try to access as different types
            const char *element = mxmlGetElement(various_nodes[i]);
            bool whitespace;
            const char *text = mxmlGetText(various_nodes[i], &whitespace);
            const char *cdata = mxmlGetCDATA(various_nodes[i]);
            const char *comment = mxmlGetComment(various_nodes[i]);
            const char *opaque = mxmlGetOpaque(various_nodes[i]);
            long integer = mxmlGetInteger(various_nodes[i]);
            double real = mxmlGetReal(various_nodes[i]);
            
            // Test node navigation
            mxml_node_t *parent = mxmlGetParent(various_nodes[i]);
            mxml_node_t *first_child = mxmlGetFirstChild(various_nodes[i]);
            mxml_node_t *last_child = mxmlGetLastChild(various_nodes[i]);
            mxml_node_t *next_sibling = mxmlGetNextSibling(various_nodes[i]);
            mxml_node_t *prev_sibling = mxmlGetPrevSibling(various_nodes[i]);
            
            // Test reference counting
            size_t ref_count = mxmlGetRefCount(various_nodes[i]);
            int retain_result = mxmlRetain(various_nodes[i]);
            int release_result = mxmlRelease(various_nodes[i]);
        }
    }
    
    // Test 6: Memory allocation stress through node creation
    for (int batch = 0; batch < 5; batch++) {
        mxml_node_t *stress_nodes[100];
        
        // Create many nodes rapidly
        for (int i = 0; i < 100; i++) {
            switch (i % 7) {
                case 0:
                    stress_nodes[i] = mxmlNewElement(root, element_name);
                    break;
                case 1:
                    stress_nodes[i] = mxmlNewText(root, false, text_content);
                    break;
                case 2:
                    stress_nodes[i] = mxmlNewCDATA(root, text_content);
                    break;
                case 3:
                    stress_nodes[i] = mxmlNewComment(root, text_content);
                    break;
                case 4:
                    stress_nodes[i] = mxmlNewInteger(root, i);
                    break;
                case 5:
                    stress_nodes[i] = mxmlNewReal(root, (double)i);
                    break;
                case 6:
                    stress_nodes[i] = mxmlNewOpaque(root, text_content);
                    break;
            }
        }
        
        // Delete some nodes randomly to test memory management
        for (int i = 0; i < 100; i += 7) {
            if (stress_nodes[i]) {
                mxmlDelete(stress_nodes[i]);
                stress_nodes[i] = NULL;
            }
        }
    }
    
    // Test 7: Content validation bypass attempts
    char validation_bypass[][128] = {
        "normal content",
        "content with\0null byte",                       // Embedded null
        "content with\r\n newlines",                     // Different line endings
        "content with \x01\x02 control chars",          // Control characters
        "very long content that exceeds normal limits and could cause buffer issues if not properly handled",
        "content with ]]> CDATA terminators",           // CDATA escape sequences
        "content with &amp; &lt; &gt; entities",        // XML entities
        "content with &#x41; &#65; numeric entities",   // Numeric entities
    };
    
    for (size_t i = 0; i < sizeof(validation_bypass)/sizeof(validation_bypass[0]); i++) {
        mxml_node_t *bypass_text = mxmlNewText(root, false, validation_bypass[i]);
        mxml_node_t *bypass_cdata = mxmlNewCDATA(root, validation_bypass[i]);
        mxml_node_t *bypass_comment = mxmlNewComment(root, validation_bypass[i]);
        mxml_node_t *bypass_opaque = mxmlNewOpaque(root, validation_bypass[i]);
        
        if (bypass_text) {
            bool ws;
            const char *retrieved = mxmlGetText(bypass_text, &ws);
            if (retrieved) {
                size_t ret_len = strlen(retrieved);
            }
        }
    }

    // Cleanup
    free(text_content);
    free(attr_name);
    free(element_name);
    mxmlDelete(xml);
    
    return 0;
}

#ifdef __cplusplus
}
#endif
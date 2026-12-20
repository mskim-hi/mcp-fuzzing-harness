/*
 * MXML LoadString Fuzzing Harness
 * Priority: CRITICAL - XML String Parsing Vulnerabilities
 * 
 * This harness targets mxmlLoadString function which is highly susceptible to:
 * - Buffer overflow attacks through malformed XML
 * - XXE (XML External Entity) attacks
 * - Denial of Service via deeply nested structures
 * - Memory exhaustion through large XML documents
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

// Include mxml headers
#include "mxml.h"

#ifdef __cplusplus
extern "C" {
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Avoid empty inputs and extremely large inputs
    if (size == 0 || size > 1024 * 1024) {
        return 0;
    }

    // Ensure null-terminated string
    char *xml_string = (char *)malloc(size + 1);
    if (!xml_string) {
        return 0;
    }
    
    memcpy(xml_string, data, size);
    xml_string[size] = '\0';

    // Create options for parsing
    mxml_options_t *options = mxmlOptionsNew();
    if (!options) {
        free(xml_string);
        return 0;
    }

    // Set error callback to prevent crashes from error handling
    mxmlOptionsSetErrorCallback(options, NULL, NULL);
    
    // Attempt to parse the XML string - this is where vulnerabilities occur
    mxml_node_t *tree = mxmlLoadString(NULL, options, xml_string);

    // Test various access patterns on the parsed tree
    if (tree) {
        // Test basic tree operations that could trigger use-after-free
        mxml_node_t *first_child = mxmlGetFirstChild(tree);
        mxml_node_t *next_sibling = mxmlGetNextSibling(tree);
        
        // Test element access which could trigger buffer overruns
        const char *element_name = mxmlGetElement(tree);
        mxml_type_t node_type = mxmlGetType(tree);
        
        // Test walking through tree - could trigger infinite loops
        mxml_node_t *current = mxmlWalkNext(tree, tree, MXML_DESCEND_ALL);
        int walk_count = 0;
        while (current && walk_count < 1000) {  // Prevent infinite loops
            current = mxmlWalkNext(current, tree, MXML_DESCEND_ALL);
            walk_count++;
        }
        
        // Test searching functionality - could trigger search injection
        mxml_node_t *found = mxmlFindElement(tree, tree, NULL, NULL, NULL, MXML_DESCEND_ALL);
        
        // Test attribute access on elements
        if (mxmlGetType(tree) == MXML_TYPE_ELEMENT) {
            const char *attr = mxmlElementGetAttr(tree, "test");
            size_t attr_count = mxmlElementGetAttrCount(tree);
        }

        // Clean up the parsed tree
        mxmlDelete(tree);
    }

    // Clean up options
    mxmlOptionsDelete(options);
    free(xml_string);
    
    return 0;
}

#ifdef __cplusplus
}
#endif
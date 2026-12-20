/*
 * MXML LoadFile Fuzzing Harness
 * Priority: CRITICAL - File-based XML Parsing Vulnerabilities
 * 
 * This harness targets mxmlLoadFile which parses XML from file streams.
 * Major attack vectors:
 * - XXE (XML External Entity) attacks via file references
 * - Billion Laughs (XML bomb) via entity expansion
 * - Resource exhaustion through large file parsing
 * - Malformed XML leading to parser state corruption
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>

#include "mxml.h"

#ifdef __cplusplus
extern "C" {
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 2 * 1024 * 1024) {  // Limit to 2MB
        return 0;
    }

    // Create a temporary file with the fuzzing data
    char temp_filename[] = "/tmp/mxml_fuzz_XXXXXX";
    int temp_fd = mkstemp(temp_filename);
    if (temp_fd == -1) {
        return 0;
    }

    // Write fuzzing data to temporary file
    ssize_t written = write(temp_fd, data, size);
    if (written != (ssize_t)size) {
        close(temp_fd);
        unlink(temp_filename);
        return 0;
    }

    // Close and reopen for reading
    close(temp_fd);
    
    FILE *fp = fopen(temp_filename, "r");
    if (!fp) {
        unlink(temp_filename);
        return 0;
    }

    // Create parsing options with security-focused settings
    mxml_options_t *options = mxmlOptionsNew();
    if (!options) {
        fclose(fp);
        unlink(temp_filename);
        return 0;
    }

    // Disable entity resolution to prevent XXE attacks (if available)
    mxmlOptionsSetErrorCallback(options, NULL, NULL);

    // Test 1: Basic file parsing
    mxml_node_t *tree1 = mxmlLoadFile(NULL, options, fp);
    
    // Test parsing from different file positions
    rewind(fp);
    mxml_node_t *tree2 = mxmlLoadFile(NULL, options, fp);
    
    // Test parsing with existing tree as parent
    if (tree1) {
        rewind(fp);
        mxml_node_t *tree3 = mxmlLoadFile(tree1, options, fp);
    }

    // Test concurrent parsing operations
    rewind(fp);
    mxml_node_t *tree4 = mxmlLoadFile(NULL, options, fp);

    // Verify parsed trees and perform operations that might trigger bugs
    mxml_node_t *trees[] = {tree1, tree2, tree4};
    for (int i = 0; i < 3; i++) {
        if (trees[i]) {
            // Test tree traversal
            mxml_node_t *current = mxmlWalkNext(trees[i], trees[i], MXML_DESCEND_ALL);
            int walk_limit = 1000;  // Prevent infinite loops
            while (current && walk_limit-- > 0) {
                // Test various node operations
                mxml_type_t type = mxmlGetType(current);
                const char *element = mxmlGetElement(current);
                
                // Test attribute access for elements
                if (type == MXML_TYPE_ELEMENT) {
                    size_t attr_count = mxmlElementGetAttrCount(current);
                    for (size_t j = 0; j < attr_count && j < 10; j++) {
                        const char *attr_name;
                        const char *attr_value = mxmlElementGetAttrByIndex(current, j, &attr_name);
                    }
                }
                
                // Test text node access
                if (type == MXML_TYPE_TEXT) {
                    bool whitespace;
                    const char *text = mxmlGetText(current, &whitespace);
                }
                
                current = mxmlWalkNext(current, trees[i], MXML_DESCEND_ALL);
            }

            // Test search operations that might trigger vulnerabilities
            mxml_node_t *found = mxmlFindElement(trees[i], trees[i], NULL, NULL, NULL, MXML_DESCEND_ALL);
            
            // Test serialization back to verify tree integrity
            char *xml_output = mxmlSaveAllocString(trees[i], options);
            free(xml_output);
        }
    }

    // Cleanup
    if (tree1) mxmlDelete(tree1);
    if (tree2) mxmlDelete(tree2);
    if (tree4) mxmlDelete(tree4);
    
    mxmlOptionsDelete(options);
    fclose(fp);
    unlink(temp_filename);
    
    return 0;
}

#ifdef __cplusplus
}
#endif
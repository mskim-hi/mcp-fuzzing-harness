/*
 * MXML Node Manipulation and Search Vulnerability Harness
 * Priority: HIGH - Node Operations and Search Functions
 * 
 * This harness targets high-risk node manipulation and search functions:
 * - mxmlNewElement, mxmlAdd, mxmlRemove (Node manipulation)
 * - mxmlFindPath, mxmlWalkNext, mxmlWalkPrev (Tree traversal)
 * - mxmlElementSetAttr, mxmlSaveString, mxmlSaveFilename (I/O operations)
 * 
 * Vulnerabilities targeted:
 * - Tree structure corruption leading to infinite loops
 * - XPath injection in mxmlFindPath
 * - Node hierarchy manipulation causing UAF
 * - Buffer overflow in save operations
 * - Path traversal in filename operations
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>

#include "mxml.h"

#ifdef __cplusplus
extern "C" {
#endif

// Create a complex tree structure for testing
static mxml_node_t* create_complex_tree(const char *base_name) {
    mxml_node_t *xml = mxmlNewXML("1.0");
    if (!xml) return NULL;
    
    char root_name[64];
    snprintf(root_name, sizeof(root_name), "%s_root", base_name ? base_name : "test");
    mxml_node_t *root = mxmlNewElement(xml, root_name);
    
    // Create nested structure with various node types
    for (int i = 0; i < 10; i++) {
        char elem_name[64];
        snprintf(elem_name, sizeof(elem_name), "%s_elem_%d", base_name ? base_name : "test", i);
        
        mxml_node_t *elem = mxmlNewElement(root, elem_name);
        if (elem) {
            mxmlElementSetAttr(elem, "id", elem_name);
            mxmlElementSetAttr(elem, "index", "value");
            
            // Add text content
            mxml_node_t *text = mxmlNewText(elem, false, "sample text data");
            
            // Add CDATA
            mxml_node_t *cdata = mxmlNewCDATA(elem, "CDATA content here");
            
            // Add comment
            mxml_node_t *comment = mxmlNewComment(elem, "comment content");
            
            // Create grandchildren
            for (int j = 0; j < 3; j++) {
                char child_name[64];
                snprintf(child_name, sizeof(child_name), "child_%d_%d", i, j);
                mxml_node_t *child = mxmlNewElement(elem, child_name);
                if (child) {
                    mxmlNewText(child, true, "child text");
                }
            }
        }
    }
    
    return xml;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 32768) {
        return 0;
    }

    // Use input to control test operations
    uint32_t operations = *(uint32_t*)data;
    const uint8_t *payload = data + 4;
    size_t payload_size = size - 4;

    // Create test trees
    mxml_node_t *tree1 = create_complex_tree("tree1");
    mxml_node_t *tree2 = create_complex_tree("tree2");
    
    if (!tree1 || !tree2) {
        if (tree1) mxmlDelete(tree1);
        if (tree2) mxmlDelete(tree2);
        return 0;
    }

    // Test 1: mxmlNewElement with malicious element names
    if (operations & 0x1) {
        char *element_name = malloc(payload_size + 1);
        if (element_name) {
            memcpy(element_name, payload, payload_size);
            element_name[payload_size] = '\0';
            
            // Test various injection patterns in element names
            mxml_node_t *root1 = mxmlGetFirstChild(tree1);
            if (root1) {
                // XML injection in element name
                mxml_node_t *inject_elem = mxmlNewElement(root1, element_name);
                
                // Very long element name (buffer overflow test)
                char long_name[2048];
                memset(long_name, 'A', sizeof(long_name) - 1);
                long_name[sizeof(long_name) - 1] = '\0';
                mxml_node_t *long_elem = mxmlNewElement(root1, long_name);
                
                // Element name with special characters
                mxml_node_t *special_elem = mxmlNewElement(root1, "<script>alert(1)</script>");
                mxml_node_t *null_elem = mxmlNewElement(root1, "\x00\x01\x02\x03");
            }
            free(element_name);
        }
    }

    // Test 2: Node manipulation leading to tree corruption
    if (operations & 0x2) {
        mxml_node_t *root1 = mxmlGetFirstChild(tree1);
        mxml_node_t *root2 = mxmlGetFirstChild(tree2);
        
        if (root1 && root2) {
            // Get some nodes to manipulate
            mxml_node_t *node1 = mxmlGetFirstChild(root1);
            mxml_node_t *node2 = mxmlGetFirstChild(root2);
            mxml_node_t *node3 = mxmlGetLastChild(root1);
            
            if (node1 && node2 && node3) {
                // Test complex node moves that could create corruption
                mxmlRemove(node1);
                mxmlAdd(root2, MXML_ADD_AFTER, NULL, node1);
                
                mxmlRemove(node2);
                mxmlAdd(root1, MXML_ADD_BEFORE, node3, node2);
                
                // Try to create circular references
                mxmlRemove(node3);
                mxmlAdd(node1, MXML_ADD_AFTER, NULL, node3);
                
                // Test accessing after manipulation
                mxml_type_t type1 = mxmlGetType(node1);
                mxml_type_t type2 = mxmlGetType(node2);
                mxml_type_t type3 = mxmlGetType(node3);
            }
        }
    }

    // Test 3: mxmlFindPath XPath injection
    if (operations & 0x4 && payload_size > 0) {
        char *xpath = malloc(payload_size + 1);
        if (xpath) {
            memcpy(xpath, payload, payload_size);
            xpath[payload_size] = '\0';
            
            // Clean up string for XPath (remove nulls)
            for (size_t i = 0; i < payload_size; i++) {
                if (xpath[i] == '\0') xpath[i] = 'x';
            }
            
            mxml_node_t *root1 = mxmlGetFirstChild(tree1);
            if (root1) {
                // Test XPath injection patterns
                mxml_node_t *found1 = mxmlFindPath(root1, xpath);
                
                // Test malicious XPath patterns
                char malicious_xpath[512];
                snprintf(malicious_xpath, sizeof(malicious_xpath), 
                         "//element[@id='%s']", xpath);
                mxml_node_t *found2 = mxmlFindPath(root1, malicious_xpath);
                
                // Test XPath with injected functions
                snprintf(malicious_xpath, sizeof(malicious_xpath),
                         "/*[contains(@id, '%s')]", xpath);
                mxml_node_t *found3 = mxmlFindPath(root1, malicious_xpath);
                
                // Test deeply nested XPath
                snprintf(malicious_xpath, sizeof(malicious_xpath),
                         "///*[position()=1][@id='%s']", xpath);
                mxml_node_t *found4 = mxmlFindPath(root1, malicious_xpath);
            }
            free(xpath);
        }
    }

    // Test 4: Tree traversal infinite loop protection
    if (operations & 0x8) {
        mxml_node_t *root1 = mxmlGetFirstChild(tree1);
        if (root1) {
            // Test forward walking with loop detection
            mxml_node_t *walker = mxmlWalkNext(root1, root1, MXML_DESCEND_ALL);
            int walk_count = 0;
            int max_walks = 10000;  // Prevent true infinite loops
            
            while (walker && walk_count < max_walks) {
                mxml_type_t type = mxmlGetType(walker);
                const char *element = mxmlGetElement(walker);
                
                // Try to corrupt walker during walking
                if (walk_count % 100 == 0) {
                    mxml_node_t *temp_node = mxmlGetFirstChild(walker);
                    if (temp_node) {
                        mxmlRemove(temp_node);
                        mxmlAdd(walker, MXML_ADD_AFTER, NULL, temp_node);
                    }
                }
                
                walker = mxmlWalkNext(walker, root1, MXML_DESCEND_ALL);
                walk_count++;
            }
            
            // Test backward walking
            walker = mxmlWalkPrev(root1, root1, MXML_DESCEND_ALL);
            walk_count = 0;
            while (walker && walk_count < max_walks) {
                mxml_type_t type = mxmlGetType(walker);
                walker = mxmlWalkPrev(walker, root1, MXML_DESCEND_ALL);
                walk_count++;
            }
        }
    }

    // Test 5: mxmlElementSetAttr with malicious attributes
    if (operations & 0x10) {
        mxml_node_t *root1 = mxmlGetFirstChild(tree1);
        mxml_node_t *elem = mxmlGetFirstChild(root1);
        
        if (elem && mxmlGetType(elem) == MXML_TYPE_ELEMENT) {
            char *attr_data = malloc(payload_size + 1);
            if (attr_data) {
                memcpy(attr_data, payload, payload_size);
                attr_data[payload_size] = '\0';
                
                // Split into name and value
                size_t split = payload_size / 2;
                char *attr_name = attr_data;
                char *attr_value = attr_data + split;
                if (split < payload_size) {
                    attr_data[split] = '\0';
                }
                
                // Test various attribute injection patterns
                mxmlElementSetAttr(elem, attr_name, attr_value);
                mxmlElementSetAttr(elem, "onclick", attr_value);
                mxmlElementSetAttr(elem, attr_name, "javascript:alert(1)");
                mxmlElementSetAttr(elem, "xmlns", attr_value);
                
                // Test very long attributes
                char long_attr[4096];
                memset(long_attr, 'B', sizeof(long_attr) - 1);
                long_attr[sizeof(long_attr) - 1] = '\0';
                mxmlElementSetAttr(elem, attr_name, long_attr);
                mxmlElementSetAttr(elem, long_attr, attr_value);
                
                free(attr_data);
            }
        }
    }

    // Test 6: mxmlSaveString buffer overflow
    if (operations & 0x20) {
        char small_buffer[64];
        char medium_buffer[512];
        char large_buffer[4096];
        
        mxml_node_t *root1 = mxmlGetFirstChild(tree1);
        if (root1) {
            // Test saving large tree to small buffer (overflow)
            size_t written1 = mxmlSaveString(root1, NULL, small_buffer, sizeof(small_buffer));
            size_t written2 = mxmlSaveString(root1, NULL, medium_buffer, sizeof(medium_buffer));
            size_t written3 = mxmlSaveString(root1, NULL, large_buffer, sizeof(large_buffer));
            
            // Test with options
            mxml_options_t *options = mxmlOptionsNew();
            if (options) {
                mxmlOptionsSetWrapMargin(options, 0);  // No wrapping
                size_t written4 = mxmlSaveString(root1, options, small_buffer, sizeof(small_buffer));
                
                mxmlOptionsSetWrapMargin(options, 1);  // Wrap every character
                size_t written5 = mxmlSaveString(root1, options, medium_buffer, sizeof(medium_buffer));
                
                mxmlOptionsDelete(options);
            }
        }
    }

    // Test 7: mxmlSaveFilename path traversal
    if (operations & 0x40 && payload_size > 0) {
        char *filename = malloc(payload_size + 20);
        if (filename) {
            strcpy(filename, "/tmp/");
            memcpy(filename + 5, payload, payload_size);
            filename[5 + payload_size] = '\0';
            
            // Clean filename to create valid paths but keep malicious patterns
            for (size_t i = 5; i < 5 + payload_size; i++) {
                if (filename[i] == '\0') filename[i] = 'x';
                if (filename[i] < 32 && filename[i] != '/') filename[i] = '_';
            }
            
            mxml_node_t *root1 = mxmlGetFirstChild(tree1);
            if (root1) {
                // Test various path traversal patterns
                bool saved1 = mxmlSaveFilename(root1, NULL, filename);
                
                // Test with malicious paths
                bool saved2 = mxmlSaveFilename(root1, NULL, "../../../etc/passwd");
                bool saved3 = mxmlSaveFilename(root1, NULL, "/dev/null");
                bool saved4 = mxmlSaveFilename(root1, NULL, "");
                
                // Clean up any files created
                unlink(filename);
            }
            free(filename);
        }
    }

    // Test 8: Complex attribute enumeration after corruption
    if (operations & 0x80) {
        mxml_node_t *root1 = mxmlGetFirstChild(tree1);
        mxml_node_t *elem = mxmlGetFirstChild(root1);
        
        while (elem) {
            if (mxmlGetType(elem) == MXML_TYPE_ELEMENT) {
                size_t attr_count = mxmlElementGetAttrCount(elem);
                
                // Enumerate all attributes
                for (size_t i = 0; i < attr_count; i++) {
                    const char *attr_name;
                    const char *attr_value = mxmlElementGetAttrByIndex(elem, i, &attr_name);
                    
                    // Try to corrupt during enumeration
                    if (i % 2 == 0) {
                        mxmlElementSetAttr(elem, "corrupt_attr", "corrupt_value");
                    }
                }
                
                // Test getting specific attributes after corruption
                const char *id_attr = mxmlElementGetAttr(elem, "id");
                const char *index_attr = mxmlElementGetAttr(elem, "index");
            }
            elem = mxmlGetNextSibling(elem);
        }
    }

    // Final verification - serialize both trees to check integrity
    char *tree1_output = mxmlSaveAllocString(tree1, NULL);
    char *tree2_output = mxmlSaveAllocString(tree2, NULL);
    
    free(tree1_output);
    free(tree2_output);
    
    mxmlDelete(tree1);
    mxmlDelete(tree2);
    
    return 0;
}

#ifdef __cplusplus
}
#endif
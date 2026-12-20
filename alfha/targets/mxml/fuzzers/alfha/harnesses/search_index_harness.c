/*
 * MXML Search and Index Functions Fuzzing Harness
 * Priority: MEDIUM - Search/Index Operations Vulnerability Testing
 * 
 * This harness targets search and indexing functions:
 * - mxmlFindElement - Search criteria injection
 * - mxmlWalkPrev - Backward tree traversal infinite loops
 * - mxmlIndexNew, mxmlIndexDelete, mxmlIndexFind - Index manipulation
 * 
 * Vulnerabilities targeted:
 * - Search criteria injection/bypass
 * - Index corruption and use-after-free
 * - Infinite loop protection in tree traversal
 * - Memory corruption through index manipulation
 * - Search result poisoning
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

// Create a complex searchable tree
static mxml_node_t* create_searchable_tree() {
    mxml_node_t *xml = mxmlNewXML("1.0");
    if (!xml) return NULL;
    
    mxml_node_t *root = mxmlNewElement(xml, "catalog");
    
    // Create diverse content for search testing
    const char *categories[] = {"books", "music", "movies", "games"};
    const char *attributes[] = {"id", "title", "author", "year", "genre"};
    const char *values[] = {"test", "sample", "demo", "example", "data"};
    
    for (int i = 0; i < 20; i++) {
        char elem_name[64];
        snprintf(elem_name, sizeof(elem_name), "%s_item_%d", 
                 categories[i % 4], i);
        
        mxml_node_t *item = mxmlNewElement(root, elem_name);
        if (item) {
            // Add searchable attributes
            for (int j = 0; j < 3; j++) {
                char attr_value[64];
                snprintf(attr_value, sizeof(attr_value), "%s_%d", 
                         values[j % 5], i * j);
                mxmlElementSetAttr(item, attributes[j % 5], attr_value);
            }
            
            // Add nested elements
            for (int k = 0; k < 2; k++) {
                char child_name[32];
                snprintf(child_name, sizeof(child_name), "child_%d", k);
                mxml_node_t *child = mxmlNewElement(item, child_name);
                if (child) {
                    mxmlElementSetAttr(child, "nested_attr", "nested_value");
                    mxmlNewText(child, false, "nested text content");
                }
            }
            
            // Add various node types
            mxmlNewText(item, true, "text content");
            mxmlNewComment(item, "comment content");
            mxmlNewCDATA(item, "CDATA content");
        }
    }
    
    return xml;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 16384) {
        return 0;
    }

    // Use input to control test operations
    uint32_t operations = *(uint32_t*)data;
    const uint8_t *search_data = data + 4;
    size_t search_size = size - 4;

    // Create searchable tree
    mxml_node_t *tree = create_searchable_tree();
    if (!tree) return 0;
    
    mxml_node_t *root = mxmlGetFirstChild(tree);
    if (!root) {
        mxmlDelete(tree);
        return 0;
    }

    // Prepare search strings from fuzzing input
    char *element_name = NULL;
    char *attr_name = NULL;
    char *attr_value = NULL;
    
    if (search_size > 0) {
        element_name = malloc(search_size + 1);
        attr_name = malloc(search_size + 1);
        attr_value = malloc(search_size + 1);
        
        if (element_name && attr_name && attr_value) {
            memcpy(element_name, search_data, search_size);
            element_name[search_size] = '\0';
            
            // Create variations for different search parameters
            size_t split1 = search_size / 3;
            size_t split2 = (search_size * 2) / 3;
            
            memcpy(attr_name, search_data, split1);
            attr_name[split1] = '\0';
            
            memcpy(attr_value, search_data + split1, split2 - split1);
            attr_value[split2 - split1] = '\0';
            
            // Clean up strings for valid searches but keep injection patterns
            for (size_t i = 0; i < search_size; i++) {
                if (element_name[i] == '\0') element_name[i] = 'x';
            }
            for (size_t i = 0; i < split1; i++) {
                if (attr_name[i] == '\0') attr_name[i] = 'y';
            }
            for (size_t i = 0; i < split2 - split1; i++) {
                if (attr_value[i] == '\0') attr_value[i] = 'z';
            }
        }
    }

    // Test 1: mxmlFindElement search criteria injection
    if (operations & 0x1 && element_name) {
        // Basic search tests
        mxml_node_t *found1 = mxmlFindElement(root, root, element_name, NULL, NULL, MXML_DESCEND_ALL);
        mxml_node_t *found2 = mxmlFindElement(root, root, NULL, attr_name, attr_value, MXML_DESCEND_ALL);
        mxml_node_t *found3 = mxmlFindElement(root, root, element_name, attr_name, attr_value, MXML_DESCEND_ALL);
        
        // Search injection patterns
        char injection_patterns[][64] = {
            "*",              // Wildcard injection
            "../*",           // Path traversal pattern
            "//script",       // XPath-like injection
            "'OR'1'='1",      // SQL-like injection
            "<script>",       // HTML injection
            "$()",            // Command injection
            "%00",            // Null byte injection
        };
        
        for (size_t i = 0; i < sizeof(injection_patterns)/sizeof(injection_patterns[0]); i++) {
            mxml_node_t *inject_found1 = mxmlFindElement(root, root, injection_patterns[i], NULL, NULL, MXML_DESCEND_ALL);
            mxml_node_t *inject_found2 = mxmlFindElement(root, root, NULL, injection_patterns[i], element_name, MXML_DESCEND_ALL);
            mxml_node_t *inject_found3 = mxmlFindElement(root, root, NULL, attr_name, injection_patterns[i], MXML_DESCEND_ALL);
        }
        
        // Test with different descend modes
        mxml_node_t *descend_none = mxmlFindElement(root, root, element_name, attr_name, attr_value, MXML_DESCEND_NONE);
        mxml_node_t *descend_first = mxmlFindElement(root, root, element_name, attr_name, attr_value, MXML_DESCEND_FIRST);
        
        // Test search from different starting points
        mxml_node_t *first_child = mxmlGetFirstChild(root);
        if (first_child) {
            mxml_node_t *child_search = mxmlFindElement(first_child, root, element_name, attr_name, attr_value, MXML_DESCEND_ALL);
        }
    }

    // Test 2: mxmlWalkPrev infinite loop protection
    if (operations & 0x2) {
        mxml_node_t *walker = mxmlGetLastChild(root);
        int walk_count = 0;
        int max_walks = 10000;  // Prevent true infinite loops
        
        while (walker && walk_count < max_walks) {
            mxml_type_t type = mxmlGetType(walker);
            const char *element = mxmlGetElement(walker);
            
            // Try to corrupt tree during walking (to trigger infinite loops)
            if (walk_count % 500 == 0) {
                mxml_node_t *temp = mxmlGetFirstChild(walker);
                if (temp) {
                    mxmlRemove(temp);
                    mxmlAdd(walker, MXML_ADD_BEFORE, NULL, temp);
                }
            }
            
            walker = mxmlWalkPrev(walker, root, MXML_DESCEND_ALL);
            walk_count++;
        }
        
        // Test backward walking with different descend modes
        walker = mxmlGetLastChild(root);
        walk_count = 0;
        while (walker && walk_count < 100) {
            walker = mxmlWalkPrev(walker, root, MXML_DESCEND_NONE);
            walk_count++;
        }
        
        walker = mxmlGetLastChild(root);
        walk_count = 0;
        while (walker && walk_count < 100) {
            walker = mxmlWalkPrev(walker, root, MXML_DESCEND_FIRST);
            walk_count++;
        }
    }

    // Test 3: Index creation and manipulation
    if (operations & 0x4 && attr_name) {
        // Create multiple indexes
        mxml_index_t *index1 = mxmlIndexNew(root, NULL, attr_name);
        mxml_index_t *index2 = mxmlIndexNew(root, element_name, NULL);
        mxml_index_t *index3 = mxmlIndexNew(root, element_name, attr_name);
        
        // Test index with injection patterns
        mxml_index_t *inject_index1 = mxmlIndexNew(root, "*", attr_name);
        mxml_index_t *inject_index2 = mxmlIndexNew(root, element_name, "../*");
        
        if (index1) {
            // Test index operations
            size_t count1 = mxmlIndexGetCount(index1);
            mxml_node_t *reset1 = mxmlIndexReset(index1);
            mxml_node_t *enum1 = mxmlIndexEnum(index1);
            
            // Index search with various patterns
            if (attr_value) {
                mxml_node_t *idx_found1 = mxmlIndexFind(index1, NULL, attr_value);
                mxml_node_t *idx_found2 = mxmlIndexFind(index1, element_name, attr_value);
                
                // Index search injection patterns
                mxml_node_t *idx_inject1 = mxmlIndexFind(index1, "*", attr_value);
                mxml_node_t *idx_inject2 = mxmlIndexFind(index1, element_name, "*");
                mxml_node_t *idx_inject3 = mxmlIndexFind(index1, NULL, "../*");
            }
            
            mxmlIndexDelete(index1);
        }
        
        if (index2) {
            // Test concurrent access to same index
            size_t count2a = mxmlIndexGetCount(index2);
            mxml_node_t *enum2a = mxmlIndexEnum(index2);
            size_t count2b = mxmlIndexGetCount(index2);
            mxml_node_t *enum2b = mxmlIndexEnum(index2);
            
            mxmlIndexDelete(index2);
        }
        
        if (index3) {
            mxmlIndexDelete(index3);
        }
        
        // Cleanup injection test indexes
        if (inject_index1) mxmlIndexDelete(inject_index1);
        if (inject_index2) mxmlIndexDelete(inject_index2);
    }

    // Test 4: Index use-after-free scenarios
    if (operations & 0x8 && element_name) {
        mxml_index_t *uaf_index = mxmlIndexNew(root, element_name, attr_name);
        
        if (uaf_index) {
            // Get some nodes via index
            mxml_node_t *indexed_node1 = mxmlIndexEnum(uaf_index);
            mxml_node_t *indexed_node2 = mxmlIndexEnum(uaf_index);
            
            // Delete index
            mxmlIndexDelete(uaf_index);
            
            // Try to use the index after deletion (should be protected against)
            // Note: This is dangerous but necessary for testing
            // In a real scenario, this would be caught by AddressSanitizer
            
            // Try to access nodes that were found via the deleted index
            if (indexed_node1) {
                mxml_type_t type1 = mxmlGetType(indexed_node1);
                const char *elem1 = mxmlGetElement(indexed_node1);
            }
            if (indexed_node2) {
                mxml_type_t type2 = mxmlGetType(indexed_node2);
                const char *elem2 = mxmlGetElement(indexed_node2);
            }
        }
    }

    // Test 5: Index corruption through tree modification
    if (operations & 0x10) {
        mxml_index_t *corrupt_index = mxmlIndexNew(root, NULL, "id");
        
        if (corrupt_index) {
            // Modify tree while index exists
            mxml_node_t *first_item = mxmlGetFirstChild(root);
            if (first_item) {
                // Remove nodes that might be in the index
                mxml_node_t *to_remove = mxmlGetFirstChild(first_item);
                if (to_remove) {
                    mxmlRemove(to_remove);
                    mxmlDelete(to_remove);
                }
                
                // Add new nodes
                mxml_node_t *new_node = mxmlNewElement(first_item, "corrupted_node");
                if (new_node) {
                    mxmlElementSetAttr(new_node, "id", "corrupted_value");
                }
            }
            
            // Try to use corrupted index
            size_t corrupted_count = mxmlIndexGetCount(corrupt_index);
            mxml_node_t *corrupted_enum = mxmlIndexEnum(corrupt_index);
            mxml_node_t *corrupted_find = mxmlIndexFind(corrupt_index, NULL, "corrupted_value");
            
            mxmlIndexDelete(corrupt_index);
        }
    }

    // Test 6: Large-scale search operations (performance/DoS testing)
    if (operations & 0x20) {
        for (int i = 0; i < 1000; i++) {
            char search_pattern[32];
            snprintf(search_pattern, sizeof(search_pattern), "pattern_%d", i);
            
            mxml_node_t *mass_search = mxmlFindElement(root, root, search_pattern, NULL, NULL, MXML_DESCEND_ALL);
            
            if (i % 100 == 0) {
                // Create and immediately delete indexes
                mxml_index_t *temp_index = mxmlIndexNew(root, search_pattern, NULL);
                if (temp_index) {
                    mxmlIndexDelete(temp_index);
                }
            }
        }
    }

    // Cleanup
    if (element_name) free(element_name);
    if (attr_name) free(attr_name);
    if (attr_value) free(attr_value);
    mxmlDelete(tree);
    
    return 0;
}

#ifdef __cplusplus
}
#endif
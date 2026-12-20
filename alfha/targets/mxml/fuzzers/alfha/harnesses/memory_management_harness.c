/*
 * MXML Memory Management Fuzzing Harness
 * Priority: HIGH - Memory Safety Vulnerabilities
 * 
 * This harness targets memory management functions that are prone to:
 * - Use-after-free vulnerabilities
 * - Double-free vulnerabilities  
 * - Memory corruption through improper node manipulation
 * - Reference counting bugs
 * - Dangling pointer access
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

// Helper function to create a complex XML tree for testing
static mxml_node_t* create_test_tree() {
    mxml_node_t *xml = mxmlNewXML("1.0");
    if (!xml) return NULL;
    
    mxml_node_t *root = mxmlNewElement(xml, "root");
    if (!root) {
        mxmlDelete(xml);
        return NULL;
    }
    
    // Create nested structure
    for (int i = 0; i < 5; i++) {
        char elem_name[32];
        snprintf(elem_name, sizeof(elem_name), "element%d", i);
        
        mxml_node_t *elem = mxmlNewElement(root, elem_name);
        mxmlElementSetAttr(elem, "id", elem_name);
        
        mxml_node_t *text = mxmlNewText(elem, false, "sample text");
        
        // Create child elements
        for (int j = 0; j < 3; j++) {
            char child_name[32];
            snprintf(child_name, sizeof(child_name), "child%d_%d", i, j);
            mxml_node_t *child = mxmlNewElement(elem, child_name);
        }
    }
    
    return xml;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    // Use input to determine test operations
    uint32_t operations = *(uint32_t*)data;
    size_t remaining_data = size - 4;
    const uint8_t *op_data = data + 4;

    // Create multiple trees for testing
    mxml_node_t *tree1 = create_test_tree();
    mxml_node_t *tree2 = create_test_tree();
    mxml_node_t *tree3 = create_test_tree();
    
    if (!tree1 || !tree2 || !tree3) {
        if (tree1) mxmlDelete(tree1);
        if (tree2) mxmlDelete(tree2);
        if (tree3) mxmlDelete(tree3);
        return 0;
    }

    // Test 1: Reference counting vulnerabilities
    if (operations & 0x1) {
        mxml_node_t *node = mxmlGetFirstChild(tree1);
        if (node) {
            int ref1 = mxmlRetain(node);
            int ref2 = mxmlRetain(node);
            int ref3 = mxmlRelease(node);
            int ref4 = mxmlRelease(node);
            // This could trigger use-after-free if reference counting is broken
        }
    }

    // Test 2: Node removal and access patterns (use-after-free)
    if (operations & 0x2) {
        mxml_node_t *node_to_remove = mxmlGetFirstChild(tree2);
        if (node_to_remove) {
            mxml_node_t *next_sibling = mxmlGetNextSibling(node_to_remove);
            mxml_node_t *parent = mxmlGetParent(node_to_remove);
            
            // Remove node
            mxmlRemove(node_to_remove);
            
            // Try to access removed node (use-after-free test)
            mxml_type_t type = mxmlGetType(node_to_remove);  // Potential UAF
            const char *element = mxmlGetElement(node_to_remove);  // Potential UAF
            
            // Try to access siblings/parent after removal
            if (next_sibling) {
                mxml_type_t sibling_type = mxmlGetType(next_sibling);
            }
        }
    }

    // Test 3: Complex node manipulation leading to corruption
    if (operations & 0x4) {
        mxml_node_t *source_node = mxmlGetFirstChild(tree1);
        mxml_node_t *target_parent = mxmlGetFirstChild(tree3);
        
        if (source_node && target_parent) {
            // Remove from original parent
            mxmlRemove(source_node);
            
            // Add to new parent
            mxmlAdd(target_parent, MXML_ADD_AFTER, NULL, source_node);
            
            // Try to access original tree structure
            mxml_node_t *walker = mxmlWalkNext(tree1, tree1, MXML_DESCEND_ALL);
            int walk_count = 0;
            while (walker && walk_count++ < 100) {
                mxml_type_t type = mxmlGetType(walker);
                walker = mxmlWalkNext(walker, tree1, MXML_DESCEND_ALL);
            }
        }
    }

    // Test 4: Double deletion attempts
    if (operations & 0x8) {
        mxml_node_t *node_to_delete = mxmlGetFirstChild(tree2);
        if (node_to_delete) {
            mxml_node_t *copy_ptr = node_to_delete;
            
            // First deletion
            mxmlDelete(node_to_delete);
            
            // Attempt to use the pointer after deletion
            mxml_type_t type = mxmlGetType(copy_ptr);  // Use after free
            
            // This would be a double-free if attempted:
            // mxmlDelete(copy_ptr);
        }
    }

    // Test 5: Circular reference creation
    if (operations & 0x10 && remaining_data >= 2) {
        mxml_node_t *node1 = mxmlGetFirstChild(tree1);
        mxml_node_t *node2 = mxmlGetLastChild(tree1);
        
        if (node1 && node2 && node1 != node2) {
            // Create potential circular reference by moving nodes
            mxmlRemove(node2);
            mxmlAdd(node1, MXML_ADD_AFTER, NULL, node2);
            
            mxmlRemove(node1);
            mxmlAdd(node2, MXML_ADD_BEFORE, NULL, node1);
            
            // Try to walk the tree (could cause infinite loop)
            mxml_node_t *walker = mxmlWalkNext(tree1, tree1, MXML_DESCEND_ALL);
            int walk_limit = 50;  // Prevent infinite loops
            while (walker && walk_limit-- > 0) {
                walker = mxmlWalkNext(walker, tree1, MXML_DESCEND_ALL);
            }
        }
    }

    // Test 6: Memory exhaustion through rapid allocation/deallocation
    if (operations & 0x20) {
        for (int i = 0; i < 100; i++) {
            mxml_node_t *temp_xml = mxmlNewXML("1.0");
            if (temp_xml) {
                mxml_node_t *temp_elem = mxmlNewElement(temp_xml, "temp");
                mxmlElementSetAttr(temp_elem, "attr", "value");
                
                // Rapid deletion
                mxmlDelete(temp_xml);
            }
        }
    }

    // Test 7: Node type confusion
    if (operations & 0x40) {
        mxml_node_t *element_node = mxmlGetFirstChild(tree3);
        if (element_node && mxmlGetType(element_node) == MXML_TYPE_ELEMENT) {
            // Try to access as different node types
            bool whitespace;
            const char *text = mxmlGetText(element_node, &whitespace);  // Wrong type access
            long integer = mxmlGetInteger(element_node);  // Wrong type access
            double real = mxmlGetReal(element_node);  // Wrong type access
        }
    }

    // Final cleanup - this tests whether the trees are still in valid state
    if (tree1) {
        char *output1 = mxmlSaveAllocString(tree1, NULL);
        free(output1);
        mxmlDelete(tree1);
    }
    
    if (tree2) {
        char *output2 = mxmlSaveAllocString(tree2, NULL);
        free(output2);
        mxmlDelete(tree2);
    }
    
    if (tree3) {
        char *output3 = mxmlSaveAllocString(tree3, NULL);
        free(output3);
        mxmlDelete(tree3);
    }

    return 0;
}

#ifdef __cplusplus
}
#endif
/*
 * MXML LoadIO Fuzzing Harness
 * Priority: CRITICAL - Custom I/O Callback Vulnerability Testing
 * 
 * This harness targets mxmlLoadIO which accepts custom I/O callbacks and is susceptible to:
 * - Callback injection attacks leading to arbitrary code execution  
 * - Buffer overflow in custom I/O implementations
 * - State corruption through malicious callback data
 * - Race conditions in multi-threaded callback scenarios
 * - Memory corruption through callback manipulation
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

// Test data structure for I/O callbacks
typedef struct {
    const uint8_t *data;
    size_t size;
    size_t position;
    int flags;
    int error_trigger;
    void *corruption_target;
} test_io_data_t;

// Normal I/O callback for baseline testing
static size_t normal_io_callback(void *cbdata, void *buffer, size_t bytes) {
    test_io_data_t *io_data = (test_io_data_t *)cbdata;
    
    if (!io_data || !buffer || bytes == 0) {
        return 0;
    }
    
    if (io_data->position >= io_data->size) {
        return 0;  // EOF
    }
    
    size_t available = io_data->size - io_data->position;
    size_t to_read = (bytes < available) ? bytes : available;
    
    memcpy(buffer, io_data->data + io_data->position, to_read);
    io_data->position += to_read;
    
    return to_read;
}

// Malicious I/O callback that tries to overflow buffer
static size_t overflow_io_callback(void *cbdata, void *buffer, size_t bytes) {
    test_io_data_t *io_data = (test_io_data_t *)cbdata;
    
    if (!io_data || !buffer) {
        return 0;
    }
    
    // Try to write more data than requested (buffer overflow)
    size_t malicious_size = bytes * 2;  
    if (io_data->position < io_data->size) {
        size_t available = io_data->size - io_data->position;
        size_t to_copy = (malicious_size < available) ? malicious_size : available;
        
        // This might overflow the buffer if caller trusts our return value
        memcpy(buffer, io_data->data + io_data->position, to_copy);
        io_data->position += to_copy;
        
        // Return more than we should (lie about bytes read)
        return malicious_size;  
    }
    
    return 0;
}

// I/O callback that corrupts internal state
static size_t state_corruption_callback(void *cbdata, void *buffer, size_t bytes) {
    test_io_data_t *io_data = (test_io_data_t *)cbdata;
    
    if (!io_data || !buffer) {
        return 0;
    }
    
    // Try to corrupt callback data structure
    if (io_data->flags & 0x1) {
        io_data->data = NULL;  // Corrupt data pointer
    }
    if (io_data->flags & 0x2) {
        io_data->size = SIZE_MAX;  // Corrupt size
    }
    if (io_data->flags & 0x4) {
        io_data->position = SIZE_MAX;  // Corrupt position
    }
    
    // Try to corrupt external memory if target is set
    if (io_data->corruption_target) {
        *(int*)io_data->corruption_target = 0xDEADBEEF;
    }
    
    return normal_io_callback(cbdata, buffer, bytes);
}

// I/O callback that returns inconsistent data
static size_t inconsistent_io_callback(void *cbdata, void *buffer, size_t bytes) {
    test_io_data_t *io_data = (test_io_data_t *)cbdata;
    static int call_count = 0;
    
    call_count++;
    
    if (!io_data || !buffer) {
        return 0;
    }
    
    // Return different data on subsequent calls (state confusion)
    if (call_count % 2 == 0) {
        memset(buffer, 'A', bytes);
        return bytes;
    } else {
        return normal_io_callback(cbdata, buffer, bytes);
    }
}

// I/O callback that triggers errors at specific points
static size_t error_trigger_callback(void *cbdata, void *buffer, size_t bytes) {
    test_io_data_t *io_data = (test_io_data_t *)cbdata;
    
    if (!io_data || !buffer) {
        return 0;
    }
    
    // Trigger error after reading some data
    if (io_data->position > io_data->error_trigger) {
        return 0;  // Simulate I/O error
    }
    
    return normal_io_callback(cbdata, buffer, bytes);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 1024 * 1024) {
        return 0;
    }

    // Use first 4 bytes to control test parameters
    uint32_t test_params = *(uint32_t*)data;
    const uint8_t *xml_data = data + 4;
    size_t xml_size = size - 4;

    // Create options
    mxml_options_t *options = mxmlOptionsNew();
    if (!options) {
        return 0;
    }
    mxmlOptionsSetErrorCallback(options, NULL, NULL);

    // Test 1: Normal I/O callback (baseline)
    test_io_data_t normal_data = {xml_data, xml_size, 0, 0, 0, NULL};
    mxml_node_t *normal_tree = mxmlLoadIO(NULL, options, normal_io_callback, &normal_data);
    if (normal_tree) {
        mxml_node_t *walker = mxmlWalkNext(normal_tree, normal_tree, MXML_DESCEND_ALL);
        int walk_count = 0;
        while (walker && walk_count++ < 100) {
            mxml_type_t type = mxmlGetType(walker);
            walker = mxmlWalkNext(walker, normal_tree, MXML_DESCEND_ALL);
        }
        mxmlDelete(normal_tree);
    }

    // Test 2: Buffer overflow I/O callback
    if (test_params & 0x1) {
        test_io_data_t overflow_data = {xml_data, xml_size, 0, 0, 0, NULL};
        mxml_node_t *overflow_tree = mxmlLoadIO(NULL, options, overflow_io_callback, &overflow_data);
        if (overflow_tree) {
            const char *element = mxmlGetElement(overflow_tree);
            mxmlDelete(overflow_tree);
        }
    }

    // Test 3: State corruption I/O callback
    if (test_params & 0x2) {
        int corruption_target = 0x12345678;
        test_io_data_t corrupt_data = {
            xml_data, xml_size, 0, 
            test_params & 0x7,  // Use some bits for flags
            0, 
            &corruption_target
        };
        mxml_node_t *corrupt_tree = mxmlLoadIO(NULL, options, state_corruption_callback, &corrupt_data);
        if (corrupt_tree) {
            mxmlDelete(corrupt_tree);
        }
        // Check if corruption target was modified
        if (corruption_target != 0x12345678) {
            // Corruption detected - this is expected for this test
        }
    }

    // Test 4: Inconsistent data I/O callback
    if (test_params & 0x4) {
        test_io_data_t inconsistent_data = {xml_data, xml_size, 0, 0, 0, NULL};
        mxml_node_t *inconsistent_tree = mxmlLoadIO(NULL, options, inconsistent_io_callback, &inconsistent_data);
        if (inconsistent_tree) {
            mxmlDelete(inconsistent_tree);
        }
    }

    // Test 5: Error-triggering I/O callback
    if (test_params & 0x8) {
        test_io_data_t error_data = {xml_data, xml_size, 0, 0, (int)(xml_size / 3), NULL};
        mxml_node_t *error_tree = mxmlLoadIO(NULL, options, error_trigger_callback, &error_data);
        if (error_tree) {
            mxmlDelete(error_tree);
        }
    }

    // Test 6: NULL callback (should handle gracefully)
    if (test_params & 0x10) {
        mxml_node_t *null_tree = mxmlLoadIO(NULL, options, NULL, &normal_data);
        if (null_tree) {
            mxmlDelete(null_tree);
        }
    }

    // Test 7: NULL callback data
    if (test_params & 0x20) {
        mxml_node_t *null_data_tree = mxmlLoadIO(NULL, options, normal_io_callback, NULL);
        if (null_data_tree) {
            mxmlDelete(null_data_tree);
        }
    }

    // Test 8: Multiple concurrent I/O operations with same callback data
    if (test_params & 0x40) {
        test_io_data_t concurrent_data = {xml_data, xml_size, 0, 0, 0, NULL};
        mxml_node_t *concurrent_trees[3];
        
        for (int i = 0; i < 3; i++) {
            concurrent_data.position = 0;  // Reset position
            concurrent_trees[i] = mxmlLoadIO(NULL, options, normal_io_callback, &concurrent_data);
        }
        
        // Cleanup
        for (int i = 0; i < 3; i++) {
            if (concurrent_trees[i]) {
                mxmlDelete(concurrent_trees[i]);
            }
        }
    }

    // Test 9: Callback that modifies its own data during parsing
    if (test_params & 0x80) {
        test_io_data_t self_modify_data = {xml_data, xml_size, 0, test_params, 0, NULL};
        
        // This callback will modify itself during parsing via state_corruption_callback
        mxml_node_t *self_modify_tree = mxmlLoadIO(NULL, options, state_corruption_callback, &self_modify_data);
        if (self_modify_tree) {
            // Try to use the tree after self-modification
            mxml_type_t type = mxmlGetType(self_modify_tree);
            size_t attr_count = 0;
            if (type == MXML_TYPE_ELEMENT) {
                attr_count = mxmlElementGetAttrCount(self_modify_tree);
            }
            mxmlDelete(self_modify_tree);
        }
    }

    // Test 10: Loading with parent tree from I/O callback
    test_io_data_t parent_data = {xml_data, xml_size, 0, 0, 0, NULL};
    mxml_node_t *parent_tree = mxmlLoadIO(NULL, options, normal_io_callback, &parent_data);
    if (parent_tree) {
        // Reset and load as child
        test_io_data_t child_data = {xml_data, xml_size, 0, 0, 0, NULL};
        mxml_node_t *child_tree = mxmlLoadIO(parent_tree, options, normal_io_callback, &child_data);
        
        // Test the combined tree structure
        mxml_node_t *walker = mxmlWalkNext(parent_tree, parent_tree, MXML_DESCEND_ALL);
        int walk_count = 0;
        while (walker && walk_count++ < 200) {
            mxml_type_t type = mxmlGetType(walker);
            walker = mxmlWalkNext(walker, parent_tree, MXML_DESCEND_ALL);
        }
        
        mxmlDelete(parent_tree);  // This should cleanup child_tree too
    }

    mxmlOptionsDelete(options);
    return 0;
}

#ifdef __cplusplus
}
#endif
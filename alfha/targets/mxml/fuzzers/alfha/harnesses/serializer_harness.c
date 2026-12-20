/*
 * MXML Serializer Functions Fuzzing Harness
 * Priority: MEDIUM - XML Serialization Vulnerability Testing
 * 
 * This harness targets serialization/output functions:
 * - mxmlSaveAllocString - Dynamic string allocation
 * - mxmlSaveFile, mxmlSaveFd - File output operations
 * - mxmlSaveIO - Custom I/O callback serialization
 * 
 * Vulnerabilities targeted:
 * - Buffer overflow in serialization
 * - Memory exhaustion through large output
 * - I/O callback injection in serialization
 * - File descriptor manipulation during output
 * - XML output injection/corruption
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>

#include "mxml.h"

#ifdef __cplusplus
extern "C" {
#endif

// Test data structure for serialization I/O callbacks
typedef struct {
    uint8_t *output_buffer;
    size_t buffer_size;
    size_t position;
    int error_trigger;
    int corruption_mode;
} serialize_io_data_t;

// Normal serialization I/O callback
static size_t normal_serialize_callback(void *cbdata, void *buffer, size_t bytes) {
    serialize_io_data_t *io_data = (serialize_io_data_t *)cbdata;
    
    if (!io_data || !buffer || bytes == 0) {
        return 0;
    }
    
    size_t available = io_data->buffer_size - io_data->position;
    if (available == 0) {
        return 0;  // Buffer full
    }
    
    size_t to_write = (bytes < available) ? bytes : available;
    memcpy(io_data->output_buffer + io_data->position, buffer, to_write);
    io_data->position += to_write;
    
    return to_write;
}

// Malicious serialization callback that corrupts output
static size_t corrupt_serialize_callback(void *cbdata, void *buffer, size_t bytes) {
    serialize_io_data_t *io_data = (serialize_io_data_t *)cbdata;
    
    if (!io_data || !buffer) {
        return 0;
    }
    
    // Apply corruption based on mode
    if (io_data->corruption_mode & 0x1) {
        // Corrupt the input buffer before writing
        char *char_buf = (char*)buffer;
        for (size_t i = 0; i < bytes; i++) {
            if (char_buf[i] == '<') char_buf[i] = '[';
            if (char_buf[i] == '>') char_buf[i] = ']';
        }
    }
    
    if (io_data->corruption_mode & 0x2) {
        // Inject malicious content
        const char *injection = "<script>alert(1)</script>";
        size_t inject_len = strlen(injection);
        if (io_data->position + inject_len < io_data->buffer_size) {
            memcpy(io_data->output_buffer + io_data->position, injection, inject_len);
            io_data->position += inject_len;
        }
    }
    
    return normal_serialize_callback(cbdata, buffer, bytes);
}

// Error-triggering callback
static size_t error_serialize_callback(void *cbdata, void *buffer, size_t bytes) {
    serialize_io_data_t *io_data = (serialize_io_data_t *)cbdata;
    
    if (!io_data) return 0;
    
    if (io_data->position > io_data->error_trigger) {
        return 0;  // Simulate I/O error
    }
    
    return normal_serialize_callback(cbdata, buffer, bytes);
}

// Create a complex tree for serialization testing
static mxml_node_t* create_complex_tree_for_serialization() {
    mxml_node_t *xml = mxmlNewXML("1.0");
    if (!xml) return NULL;
    
    mxml_node_t *root = mxmlNewElement(xml, "complex_document");
    mxmlElementSetAttr(root, "xmlns", "http://example.com/test");
    mxmlElementSetAttr(root, "version", "1.0");
    
    // Create deeply nested structure
    for (int i = 0; i < 50; i++) {
        char section_name[32];
        snprintf(section_name, sizeof(section_name), "section_%d", i);
        mxml_node_t *section = mxmlNewElement(root, section_name);
        
        // Add various attribute types
        mxmlElementSetAttr(section, "id", section_name);
        mxmlElementSetAttr(section, "class", "test-class");
        mxmlElementSetAttr(section, "special", "value with \"quotes\" and 'apostrophes'");
        mxmlElementSetAttr(section, "unicode", "测试中文字符");
        mxmlElementSetAttr(section, "entities", "&lt;&gt;&amp;&quot;");
        
        // Add various node types
        mxmlNewText(section, false, "Regular text content with <special> characters");
        mxmlNewCDATA(section, "CDATA section with ]]> and other special chars");
        mxmlNewComment(section, "Comment with -- and other special content");
        
        // Add nested elements
        for (int j = 0; j < 5; j++) {
            char item_name[32];
            snprintf(item_name, sizeof(item_name), "item_%d", j);
            mxml_node_t *item = mxmlNewElement(section, item_name);
            
            // Large text content to test buffer handling
            char large_text[1024];
            for (int k = 0; k < 1020; k++) {
                large_text[k] = 'A' + (k % 26);
            }
            large_text[1020] = '\0';
            mxmlNewText(item, true, large_text);
            
            // Binary-like data in CDATA
            char binary_data[256];
            for (int k = 0; k < 255; k++) {
                binary_data[k] = (char)k;
            }
            binary_data[255] = '\0';
            mxmlNewCDATA(item, binary_data);
        }
        
        // Add processing instructions and declarations
        mxmlNewDirective(section, "xml-stylesheet type=\"text/css\" href=\"style.css\"");
        mxmlNewDeclaration(section, "DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01//EN\"");
    }
    
    return xml;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 32768) {
        return 0;
    }

    // Use input to control test operations
    uint32_t operations = *(uint32_t*)data;
    
    // Create complex tree for serialization
    mxml_node_t *tree = create_complex_tree_for_serialization();
    if (!tree) return 0;
    
    mxml_node_t *root = mxmlGetFirstChild(tree);
    if (!root) {
        mxmlDelete(tree);
        return 0;
    }

    // Create options for serialization
    mxml_options_t *options = mxmlOptionsNew();
    if (!options) {
        mxmlDelete(tree);
        return 0;
    }

    // Test 1: mxmlSaveAllocString memory exhaustion
    if (operations & 0x1) {
        // Basic allocation test
        char *allocated1 = mxmlSaveAllocString(root, NULL);
        char *allocated2 = mxmlSaveAllocString(root, options);
        
        // Test with different wrapping options
        mxmlOptionsSetWrapMargin(options, 0);  // No wrapping
        char *allocated3 = mxmlSaveAllocString(root, options);
        
        mxmlOptionsSetWrapMargin(options, 1);  // Wrap every character
        char *allocated4 = mxmlSaveAllocString(root, options);
        
        mxmlOptionsSetWrapMargin(options, 80); // Normal wrapping
        char *allocated5 = mxmlSaveAllocString(root, options);
        
        // Test multiple rapid allocations (memory exhaustion)
        char *rapid_allocs[100];
        for (int i = 0; i < 100; i++) {
            rapid_allocs[i] = mxmlSaveAllocString(root, options);
        }
        
        // Cleanup allocations
        free(allocated1);
        free(allocated2);
        free(allocated3);
        free(allocated4);
        free(allocated5);
        for (int i = 0; i < 100; i++) {
            free(rapid_allocs[i]);
        }
    }

    // Test 2: File-based serialization
    if (operations & 0x2) {
        // Create temporary files
        char temp_files[5][32];
        int temp_fds[5];
        FILE *temp_fps[5];
        
        for (int i = 0; i < 5; i++) {
            snprintf(temp_files[i], sizeof(temp_files[i]), "/tmp/mxml_serial_%d_XXXXXX", i);
            temp_fds[i] = mkstemp(temp_files[i]);
            temp_fps[i] = (temp_fds[i] != -1) ? fdopen(temp_fds[i], "w+") : NULL;
        }
        
        // Test mxmlSaveFile with different scenarios
        if (temp_fps[0]) {
            bool saved1 = mxmlSaveFile(root, NULL, temp_fps[0]);
            fflush(temp_fps[0]);
        }
        
        if (temp_fps[1]) {
            bool saved2 = mxmlSaveFile(root, options, temp_fps[1]);
            fflush(temp_fps[1]);
        }
        
        // Test mxmlSaveFd
        if (temp_fds[2] != -1) {
            bool saved3 = mxmlSaveFd(root, NULL, temp_fds[2]);
        }
        
        if (temp_fds[3] != -1) {
            bool saved4 = mxmlSaveFd(root, options, temp_fds[3]);
        }
        
        // Test with invalid file descriptors
        bool saved_invalid1 = mxmlSaveFd(root, options, -1);
        bool saved_invalid2 = mxmlSaveFd(root, options, 99999);
        
        // Test with read-only file descriptor
        int readonly_fd = open("/dev/null", O_RDONLY);
        if (readonly_fd != -1) {
            bool saved_readonly = mxmlSaveFd(root, options, readonly_fd);
            close(readonly_fd);
        }
        
        // Cleanup files
        for (int i = 0; i < 5; i++) {
            if (temp_fps[i]) fclose(temp_fps[i]);
            else if (temp_fds[i] != -1) close(temp_fds[i]);
            unlink(temp_files[i]);
        }
    }

    // Test 3: mxmlSaveIO callback injection
    if (operations & 0x4) {
        // Prepare I/O data structures
        uint8_t output_buffer1[8192];
        uint8_t output_buffer2[4096];
        uint8_t output_buffer3[1024];
        
        serialize_io_data_t io_data1 = {output_buffer1, sizeof(output_buffer1), 0, 0, 0};
        serialize_io_data_t io_data2 = {output_buffer2, sizeof(output_buffer2), 0, 2048, 0x3};
        serialize_io_data_t io_data3 = {output_buffer3, sizeof(output_buffer3), 0, 512, 0x1};
        
        // Test normal I/O callback
        bool io_saved1 = mxmlSaveIO(root, NULL, normal_serialize_callback, &io_data1);
        bool io_saved2 = mxmlSaveIO(root, options, normal_serialize_callback, &io_data1);
        
        // Test corrupting I/O callback
        bool io_saved3 = mxmlSaveIO(root, options, corrupt_serialize_callback, &io_data2);
        
        // Test error-triggering callback
        bool io_saved4 = mxmlSaveIO(root, options, error_serialize_callback, &io_data3);
        
        // Test with NULL callback (should handle gracefully)
        bool io_saved5 = mxmlSaveIO(root, options, NULL, &io_data1);
        
        // Test with NULL callback data
        bool io_saved6 = mxmlSaveIO(root, options, normal_serialize_callback, NULL);
        
        // Test concurrent I/O operations
        serialize_io_data_t concurrent_data[3] = {
            {output_buffer1, sizeof(output_buffer1), 0, 0, 0},
            {output_buffer2, sizeof(output_buffer2), 0, 0, 0},
            {output_buffer3, sizeof(output_buffer3), 0, 0, 0}
        };
        
        bool concurrent1 = mxmlSaveIO(root, options, normal_serialize_callback, &concurrent_data[0]);
        bool concurrent2 = mxmlSaveIO(root, options, normal_serialize_callback, &concurrent_data[1]);
        bool concurrent3 = mxmlSaveIO(root, options, normal_serialize_callback, &concurrent_data[2]);
        
        // Verify output buffer integrity
        for (int i = 0; i < 3; i++) {
            if (concurrent_data[i].position > 0 && concurrent_data[i].position < concurrent_data[i].buffer_size) {
                // Check for basic XML structure
                char *output = (char*)concurrent_data[i].output_buffer;
                if (strstr(output, "<?xml") && strstr(output, "<complex_document")) {
                    // Output looks valid
                }
            }
        }
    }

    // Test 4: Large tree serialization (performance/DoS)
    if (operations & 0x8) {
        // Create an extremely large tree
        mxml_node_t *large_tree = mxmlNewXML("1.0");
        if (large_tree) {
            mxml_node_t *large_root = mxmlNewElement(large_tree, "large_document");
            
            // Add many elements to stress serialization
            for (int i = 0; i < 1000; i++) {
                char elem_name[32];
                snprintf(elem_name, sizeof(elem_name), "element_%d", i);
                mxml_node_t *elem = mxmlNewElement(large_root, elem_name);
                
                // Add many attributes
                for (int j = 0; j < 10; j++) {
                    char attr_name[16], attr_value[64];
                    snprintf(attr_name, sizeof(attr_name), "attr_%d", j);
                    snprintf(attr_value, sizeof(attr_value), "value_%d_%d", i, j);
                    mxmlElementSetAttr(elem, attr_name, attr_value);
                }
                
                // Add large text content
                char large_text[2048];
                memset(large_text, 'X', sizeof(large_text) - 1);
                large_text[sizeof(large_text) - 1] = '\0';
                mxmlNewText(elem, false, large_text);
            }
            
            // Try to serialize the large tree
            char *large_output = mxmlSaveAllocString(large_root, options);
            free(large_output);
            
            mxmlDelete(large_tree);
        }
    }

    // Test 5: Serialization with malformed/corrupted tree
    if (operations & 0x10) {
        // Create a tree and then corrupt it
        mxml_node_t *corrupt_tree = create_complex_tree_for_serialization();
        if (corrupt_tree) {
            mxml_node_t *corrupt_root = mxmlGetFirstChild(corrupt_tree);
            
            // Corrupt some nodes
            mxml_node_t *first_section = mxmlGetFirstChild(corrupt_root);
            if (first_section) {
                // Remove nodes during serialization preparation
                mxml_node_t *to_corrupt = mxmlGetFirstChild(first_section);
                while (to_corrupt) {
                    mxml_node_t *next = mxmlGetNextSibling(to_corrupt);
                    mxmlRemove(to_corrupt);
                    mxmlDelete(to_corrupt);
                    to_corrupt = next;
                }
                
                // Add nodes with NULL or invalid data
                mxml_node_t *null_elem = mxmlNewElement(first_section, "");
                if (null_elem) {
                    mxmlElementSetAttr(null_elem, "", "");
                    mxmlElementSetAttr(null_elem, NULL, "value");
                }
            }
            
            // Try to serialize corrupted tree
            char *corrupted_output = mxmlSaveAllocString(corrupt_root, options);
            free(corrupted_output);
            
            mxmlDelete(corrupt_tree);
        }
    }

    // Cleanup
    mxmlOptionsDelete(options);
    mxmlDelete(tree);
    
    return 0;
}

#ifdef __cplusplus
}
#endif
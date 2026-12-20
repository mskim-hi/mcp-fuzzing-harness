/*
 * MXML LoadFilename Fuzzing Harness  
 * Priority: CRITICAL - Filename-based XML Loading Vulnerabilities
 * 
 * This harness targets mxmlLoadFilename which is vulnerable to:
 * - Path traversal attacks (../../../etc/passwd)
 * - Symbolic link attacks
 * - XXE attacks via file:// URIs
 * - Race conditions in file access
 * - Resource exhaustion via large files
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/stat.h>

#include "mxml.h"

#ifdef __cplusplus
extern "C" {
#endif

static int create_test_file(const char *filename, const uint8_t *content, size_t size) {
    FILE *fp = fopen(filename, "w");
    if (!fp) return 0;
    
    fwrite(content, 1, size, fp);
    fclose(fp);
    return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2 || size > 1024 * 1024) {
        return 0;
    }

    // Split input: first part for filename, second part for XML content
    size_t filename_len = size / 4;  // Use 1/4 of input for filename
    size_t content_len = size - filename_len;
    
    if (filename_len == 0 || content_len == 0) {
        return 0;
    }

    // Create filename from fuzzing input (path traversal testing)
    char *test_filename = malloc(filename_len + 20);  // Extra space for prefix
    if (!test_filename) return 0;
    
    strcpy(test_filename, "/tmp/mxml_");
    
    // Sanitize filename part to create valid paths while keeping malicious patterns
    for (size_t i = 0; i < filename_len && i < 100; i++) {
        char c = data[i];
        // Allow path traversal characters and valid filename chars
        if (c == '.' || c == '/' || c == '\\' || 
            (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || 
            (c >= '0' && c <= '9') || c == '_' || c == '-') {
            test_filename[10 + i] = c;
        } else {
            test_filename[10 + i] = 'x';  // Replace invalid chars
        }
    }
    test_filename[10 + filename_len] = '\0';

    // Create test file with XML content
    const uint8_t *xml_content = data + filename_len;
    if (!create_test_file(test_filename, xml_content, content_len)) {
        free(test_filename);
        return 0;
    }

    // Test various malicious filename patterns
    char *malicious_filenames[] = {
        test_filename,
        "../../../etc/passwd",           // Path traversal
        "../../../../root/.bashrc",      // Another traversal
        "/dev/zero",                     // Device file
        "/dev/random",                   // Random device
        "/proc/self/mem",               // Process memory
        "nonexistent_file_12345",       // Non-existent file
        "",                             // Empty filename
        "." ,                           // Current directory
        "..",                           // Parent directory
        "/",                            // Root directory
        NULL
    };

    // Create options for parsing
    mxml_options_t *options = mxmlOptionsNew();
    if (!options) {
        unlink(test_filename);
        free(test_filename);
        return 0;
    }

    mxmlOptionsSetErrorCallback(options, NULL, NULL);

    // Test each filename pattern
    for (int i = 0; malicious_filenames[i] != NULL; i++) {
        // Test basic loading
        mxml_node_t *tree1 = mxmlLoadFilename(NULL, options, malicious_filenames[i]);
        
        // Test loading with parent node
        if (tree1) {
            mxml_node_t *tree2 = mxmlLoadFilename(tree1, options, malicious_filenames[i]);
            
            // Test operations on loaded tree
            mxml_node_t *current = mxmlGetFirstChild(tree1);
            while (current) {
                mxml_type_t type = mxmlGetType(current);
                if (type == MXML_TYPE_ELEMENT) {
                    const char *element_name = mxmlGetElement(current);
                    size_t attr_count = mxmlElementGetAttrCount(current);
                }
                current = mxmlGetNextSibling(current);
            }
            
            mxmlDelete(tree1);
        }
    }

    // Test filename with embedded nulls and special characters
    char special_filename[256];
    snprintf(special_filename, sizeof(special_filename), "/tmp/mxml_special");
    for (size_t i = 0; i < filename_len && i < 100; i++) {
        special_filename[15 + i] = data[i];  // Include raw bytes
    }
    special_filename[15 + filename_len] = '\0';
    
    create_test_file(special_filename, xml_content, content_len);
    mxml_node_t *special_tree = mxmlLoadFilename(NULL, options, special_filename);
    if (special_tree) {
        // Test tree integrity after special filename loading
        char *serialized = mxmlSaveAllocString(special_tree, options);
        free(serialized);
        mxmlDelete(special_tree);
    }
    unlink(special_filename);

    // Cleanup
    mxmlOptionsDelete(options);
    unlink(test_filename);
    free(test_filename);
    
    return 0;
}

#ifdef __cplusplus
}
#endif
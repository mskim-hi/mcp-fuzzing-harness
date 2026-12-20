/*
 * MXML LoadFd Fuzzing Harness
 * Priority: CRITICAL - Low-level File Descriptor XML Parsing 
 * 
 * This harness targets mxmlLoadFd which is highly susceptible to:
 * - Resource exhaustion through file descriptor manipulation
 * - XXE attacks via crafted file descriptors
 * - Race conditions in concurrent fd access
 * - Buffer overflow through malformed XML via file descriptors
 * - File descriptor confusion/substitution attacks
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
#include <errno.h>

#include "mxml.h"

#ifdef __cplusplus
extern "C" {
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 2 * 1024 * 1024) {  // Limit to 2MB
        return 0;
    }

    // Create multiple temporary files for testing various fd scenarios
    char temp_files[5][32];
    int temp_fds[5] = {-1, -1, -1, -1, -1};
    
    for (int i = 0; i < 5; i++) {
        snprintf(temp_files[i], sizeof(temp_files[i]), "/tmp/mxml_fd_%d_XXXXXX", i);
        temp_fds[i] = mkstemp(temp_files[i]);
        if (temp_fds[i] != -1) {
            // Write fuzzing data with different patterns
            size_t write_size = size / (i + 1);  // Different sizes for each file
            ssize_t written = write(temp_fds[i], data, write_size);
            if (written > 0) {
                // Add some XML-specific patterns for better fuzzing
                const char *xml_patterns[] = {
                    "<?xml version=\"1.0\"?>",
                    "<!DOCTYPE root [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>",
                    "<root>&xxe;</root>",
                    "]]>",
                    NULL
                };
                
                for (const char **pattern = xml_patterns; *pattern && i < 2; pattern++) {
                    write(temp_fds[i], *pattern, strlen(*pattern));
                }
            }
            lseek(temp_fds[i], 0, SEEK_SET);  // Reset to beginning
        }
    }

    // Create options for secure parsing
    mxml_options_t *options = mxmlOptionsNew();
    if (!options) {
        goto cleanup;
    }
    mxmlOptionsSetErrorCallback(options, NULL, NULL);

    // Test 1: Basic file descriptor parsing with valid fd
    if (temp_fds[0] != -1) {
        lseek(temp_fds[0], 0, SEEK_SET);
        mxml_node_t *tree1 = mxmlLoadFd(NULL, options, temp_fds[0]);
        
        if (tree1) {
            // Test tree operations that might reveal fd-specific bugs
            mxml_node_t *walker = mxmlWalkNext(tree1, tree1, MXML_DESCEND_ALL);
            int walk_count = 0;
            while (walker && walk_count++ < 1000) {
                mxml_type_t type = mxmlGetType(walker);
                const char *element = mxmlGetElement(walker);
                walker = mxmlWalkNext(walker, tree1, MXML_DESCEND_ALL);
            }
            mxmlDelete(tree1);
        }
    }

    // Test 2: Invalid file descriptors (negative, closed, non-existent)
    int invalid_fds[] = {-1, -999, 9999, 1000000};
    for (size_t i = 0; i < sizeof(invalid_fds)/sizeof(invalid_fds[0]); i++) {
        mxml_node_t *tree_invalid = mxmlLoadFd(NULL, options, invalid_fds[i]);
        if (tree_invalid) {
            mxmlDelete(tree_invalid);  // Should not happen, but cleanup if it does
        }
    }

    // Test 3: Special file descriptors (stdin, stdout, stderr)
    // Create pipes to simulate special fds safely
    int pipe_fds[2];
    if (pipe(pipe_fds) == 0) {
        // Write test data to pipe
        write(pipe_fds[1], data, size > 1024 ? 1024 : size);
        close(pipe_fds[1]);  // Close write end
        
        mxml_node_t *pipe_tree = mxmlLoadFd(NULL, options, pipe_fds[0]);
        if (pipe_tree) {
            mxmlDelete(pipe_tree);
        }
        close(pipe_fds[0]);
    }

    // Test 4: Concurrent access to same file descriptor
    if (temp_fds[1] != -1) {
        lseek(temp_fds[1], 0, SEEK_SET);
        
        // Simulate concurrent access by loading same fd multiple times
        mxml_node_t *concurrent_trees[3];
        for (int i = 0; i < 3; i++) {
            lseek(temp_fds[1], 0, SEEK_SET);  // Reset position each time
            concurrent_trees[i] = mxmlLoadFd(NULL, options, temp_fds[1]);
        }
        
        // Cleanup concurrent trees
        for (int i = 0; i < 3; i++) {
            if (concurrent_trees[i]) {
                mxmlDelete(concurrent_trees[i]);
            }
        }
    }

    // Test 5: File descriptor position manipulation during parsing
    if (temp_fds[2] != -1) {
        lseek(temp_fds[2], 0, SEEK_SET);
        
        // Try to confuse parser by changing fd position during parse
        mxml_node_t *pos_tree = mxmlLoadFd(NULL, options, temp_fds[2]);
        
        // Manipulate fd position (simulating race condition)
        lseek(temp_fds[2], size / 2, SEEK_SET);
        
        if (pos_tree) {
            // Test if tree is still valid after position manipulation
            const char *element = mxmlGetElement(pos_tree);
            mxml_type_t type = mxmlGetType(pos_tree);
            mxmlDelete(pos_tree);
        }
    }

    // Test 6: Loading from device files (safely)
    int dev_fd = open("/dev/null", O_RDONLY);
    if (dev_fd != -1) {
        mxml_node_t *dev_tree = mxmlLoadFd(NULL, options, dev_fd);
        if (dev_tree) {
            mxmlDelete(dev_tree);
        }
        close(dev_fd);
    }

    // Test 7: File descriptor resource exhaustion
    // Create many file descriptors and try to parse from all
    int many_fds[50];
    int created_fds = 0;
    
    for (int i = 0; i < 50; i++) {
        char temp_name[] = "/tmp/mxml_many_XXXXXX";
        many_fds[i] = mkstemp(temp_name);
        if (many_fds[i] != -1) {
            created_fds++;
            write(many_fds[i], data, size > 100 ? 100 : size);
            lseek(many_fds[i], 0, SEEK_SET);
            unlink(temp_name);  // Delete immediately to save disk space
            
            // Try to parse every 10th fd
            if (i % 10 == 0) {
                mxml_node_t *many_tree = mxmlLoadFd(NULL, options, many_fds[i]);
                if (many_tree) {
                    mxmlDelete(many_tree);
                }
            }
        } else {
            break;  // Can't create more fds
        }
    }
    
    // Cleanup many fds
    for (int i = 0; i < created_fds; i++) {
        if (many_fds[i] != -1) {
            close(many_fds[i]);
        }
    }

cleanup:
    // Cleanup options
    if (options) {
        mxmlOptionsDelete(options);
    }
    
    // Cleanup temporary files and fds
    for (int i = 0; i < 5; i++) {
        if (temp_fds[i] != -1) {
            close(temp_fds[i]);
            unlink(temp_files[i]);
        }
    }
    
    return 0;
}

#ifdef __cplusplus
}
#endif
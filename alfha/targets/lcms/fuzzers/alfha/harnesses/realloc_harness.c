#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <lcms2.h>
#include <lcms2_plugin.h>

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) return 0;
    
    cmsContext ctx = cmsCreateContext(NULL, NULL);
    if (!ctx) return 0;

    size_t offset = 0;
    void* ptr = NULL;
    
    while (offset + 8 <= size) {
        uint32_t old_size = *(uint32_t*)(data + offset);
        uint32_t new_size = *(uint32_t*)(data + offset + 4);
        offset += 8;
        
        // Limit sizes to prevent excessive memory usage
        old_size = old_size % (1024 * 1024); // Max 1MB
        new_size = new_size % (1024 * 1024);
        
        // Test various realloc scenarios
        if (ptr == NULL) {
            // Initial allocation
            ptr = _cmsMalloc(ctx, old_size);
            if (ptr && old_size > 0) {
                memset(ptr, 0xAA, old_size);
            }
        }
        
        if (ptr) {
            // Test realloc with different size patterns
            void* new_ptr = _cmsRealloc(ctx, ptr, new_size);
            if (new_ptr) {
                ptr = new_ptr;
                // Verify old data is preserved (if shrinking) or write new data
                if (new_size > 0) {
                    if (new_size > old_size) {
                        // Growing - fill new space
                        if (old_size < new_size) {
                            memset((char*)ptr + old_size, 0xBB, new_size - old_size);
                        }
                    }
                    // Touch the memory to verify it's accessible
                    *((char*)ptr) = 0xCC;
                }
            }
        }
        
        // Test edge cases if we have more data
        if (offset + 4 <= size) {
            uint32_t edge_test = *(uint32_t*)(data + offset) % 10;
            offset += 4;
            
            switch(edge_test) {
                case 0: // Realloc to zero (should free)
                    if (ptr) {
                        ptr = _cmsRealloc(ctx, ptr, 0);
                        ptr = NULL; // Should be freed
                    }
                    break;
                case 1: // Realloc with NULL (should work like malloc)
                    {
                        void* test_ptr = _cmsRealloc(ctx, NULL, 1024);
                        if (test_ptr) {
                            memset(test_ptr, 0xDD, 1024);
                            _cmsFree(ctx, test_ptr);
                        }
                    }
                    break;
                case 2: // Realloc to very large size (should fail)
                    if (ptr) {
                        void* test_ptr = _cmsRealloc(ctx, ptr, 0xFFFFFFFF);
                        if (!test_ptr) {
                            // Realloc failed, original pointer should still be valid
                            *((char*)ptr) = 0xEE;
                        } else {
                            ptr = test_ptr;
                        }
                    }
                    break;
                case 3: // Shrink allocation
                    if (ptr) {
                        ptr = _cmsRealloc(ctx, ptr, new_size / 2);
                        if (ptr && (new_size / 2) > 0) {
                            *((char*)ptr) = 0xFF;
                        }
                    }
                    break;
                case 4: // Grow allocation significantly
                    if (ptr) {
                        ptr = _cmsRealloc(ctx, ptr, new_size * 2);
                        if (ptr) {
                            memset(ptr, 0x11, new_size * 2);
                        }
                    }
                    break;
                case 5: // Multiple small reallocations
                    if (ptr) {
                        for (int i = 1; i <= 10; i++) {
                            ptr = _cmsRealloc(ctx, ptr, i * 64);
                            if (ptr) {
                                memset(ptr, 0x22 + i, i * 64);
                            }
                        }
                    }
                    break;
                case 6: // Realloc same size (should not move)
                    if (ptr) {
                        void* old_ptr = ptr;
                        ptr = _cmsRealloc(ctx, ptr, new_size);
                        if (ptr) {
                            // May or may not be the same pointer
                            *((char*)ptr) = 0x33;
                        }
                    }
                    break;
                case 7: // Stress test - rapid realloc changes
                    if (ptr) {
                        for (int i = 0; i < 20; i++) {
                            size_t test_size = (i + 1) * 128;
                            ptr = _cmsRealloc(ctx, ptr, test_size);
                            if (ptr) {
                                memset(ptr, 0x44, test_size);
                            } else {
                                break;
                            }
                        }
                    }
                    break;
                case 8: // Pattern preservation test
                    if (ptr && new_size > 256) {
                        // Write pattern
                        for (size_t i = 0; i < 256; i++) {
                            ((char*)ptr)[i] = (char)(i % 256);
                        }
                        // Grow and verify pattern
                        ptr = _cmsRealloc(ctx, ptr, new_size + 512);
                        if (ptr) {
                            for (size_t i = 0; i < 256; i++) {
                                if (((char*)ptr)[i] != (char)(i % 256)) {
                                    // Pattern corruption detected
                                    break;
                                }
                            }
                        }
                    }
                    break;
                case 9: // Free and reallocate cycle
                    if (ptr) {
                        _cmsFree(ctx, ptr);
                        ptr = NULL;
                        ptr = _cmsMalloc(ctx, new_size);
                        if (ptr && new_size > 0) {
                            memset(ptr, 0x55, new_size);
                        }
                    }
                    break;
            }
        }
    }
    
    // Final cleanup
    if (ptr) {
        _cmsFree(ctx, ptr);
    }
    
    cmsDeleteContext(ctx);
    return 0;
}
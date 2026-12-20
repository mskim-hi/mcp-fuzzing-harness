#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <lcms2.h>
#include <lcms2_plugin.h>

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;
    
    cmsContext ctx = cmsCreateContext(NULL, NULL);
    if (!ctx) return 0;

    size_t offset = 0;
    void* allocations[100] = {0};
    int alloc_count = 0;
    
    while (offset + 4 <= size && alloc_count < 90) {
        uint32_t alloc_size = *(uint32_t*)(data + offset);
        offset += 4;
        
        // Test _cmsMalloc with various sizes including edge cases
        if (alloc_size & 1) {
            void* ptr = _cmsMalloc(ctx, alloc_size >> 1);
            if (ptr && alloc_count < 90) {
                allocations[alloc_count++] = ptr;
                // Touch allocated memory
                if ((alloc_size >> 1) > 0) {
                    *((char*)ptr) = 0x42;
                }
            }
        } else {
            // Test _cmsMallocZero
            void* ptr = _cmsMallocZero(ctx, alloc_size >> 1);
            if (ptr && alloc_count < 90) {
                allocations[alloc_count++] = ptr;
                // Verify zero initialization and touch memory
                if ((alloc_size >> 1) > 0) {
                    char first = *((char*)ptr);
                    *((char*)ptr) = 0x43;
                }
            }
        }
        
        // Test edge cases
        if (offset + 4 <= size) {
            uint32_t edge_case = *(uint32_t*)(data + offset) % 8;
            offset += 4;
            
            switch(edge_case) {
                case 0: _cmsMalloc(ctx, 0); break; // Zero size
                case 1: _cmsMalloc(ctx, 0xFFFFFFFF); break; // Max size
                case 2: _cmsMallocZero(ctx, 0); break;
                case 3: _cmsMallocZero(ctx, 0x20000000); break; // 512MB
                case 4: _cmsMalloc(ctx, 1); break; // Minimal size
                case 5: _cmsMallocZero(ctx, 1); break;
                default: break;
            }
        }
    }
    
    // Cleanup
    for (int i = 0; i < alloc_count; i++) {
        if (allocations[i]) {
            _cmsFree(ctx, allocations[i]);
        }
    }
    
    cmsDeleteContext(ctx);
    return 0;
}
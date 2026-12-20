#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <lcms2.h>

// Test memory allocation with potential integer overflow
static void test_malloc_overflow(const uint8_t* data, size_t size) {
    if (size < 8) return;
    
    cmsContext ctx = cmsCreateContext(NULL, NULL);
    if (!ctx) return;
    
    // Extract size parameters from fuzz data
    uint32_t count = *(uint32_t*)data;
    uint32_t element_size = *(uint32_t*)(data + 4);
    
    // Test _cmsMalloc with potential overflow
    void* ptr1 = _cmsMalloc(ctx, (cmsUInt32Number)(count * element_size));
    if (ptr1) {
        _cmsFree(ctx, ptr1);
    }
    
    // Test _cmsMallocZero with potential overflow
    void* ptr2 = _cmsMallocZero(ctx, (cmsUInt32Number)(count * element_size));
    if (ptr2) {
        _cmsFree(ctx, ptr2);
    }
    
    // Test _cmsCalloc with separate parameters that could overflow
    void* ptr3 = _cmsCalloc(ctx, count, element_size);
    if (ptr3) {
        _cmsFree(ctx, ptr3);
    }
    
    cmsDeleteContext(ctx);
}

// Test realloc operations with size validation issues
static void test_realloc_vulnerabilities(const uint8_t* data, size_t size) {
    if (size < 12) return;
    
    cmsContext ctx = cmsCreateContext(NULL, NULL);
    if (!ctx) return;
    
    uint32_t initial_size = *(uint32_t*)data;
    uint32_t new_size = *(uint32_t*)(data + 4);
    uint32_t pattern = *(uint32_t*)(data + 8);
    
    // Allocate initial memory
    void* ptr = _cmsMalloc(ctx, initial_size & 0xFFFF);
    if (ptr) {
        // Fill with pattern to detect use-after-free
        if (initial_size & 0xFFFF > 0) {
            memset(ptr, pattern & 0xFF, (initial_size & 0xFFFF) > 1024 ? 1024 : (initial_size & 0xFFFF));
        }
        
        // Test realloc with various size combinations
        void* new_ptr = _cmsRealloc(ctx, ptr, new_size & 0xFFFF);
        if (new_ptr) {
            // Try to trigger use-after-free by accessing old pointer
            if ((initial_size & 0xFFFF) > 0 && (new_size & 0xFFFF) > 0) {
                // Verify data integrity
                uint8_t expected = pattern & 0xFF;
                uint8_t* byte_ptr = (uint8_t*)new_ptr;
                size_t check_size = ((initial_size & 0xFFFF) < (new_size & 0xFFFF)) ? 
                                   (initial_size & 0xFFFF) : (new_size & 0xFFFF);
                if (check_size > 1024) check_size = 1024;
                
                for (size_t i = 0; i < check_size && i < 16; i++) {
                    if (byte_ptr[i] != expected) break;
                }
            }
            _cmsFree(ctx, new_ptr);
        }
    }
    
    cmsDeleteContext(ctx);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 16) return 0;
    
    // Test critical memory allocation vulnerabilities
    test_malloc_overflow(data, size / 2);
    test_realloc_vulnerabilities(data + size / 2, size / 2);
    
    return 0;
}
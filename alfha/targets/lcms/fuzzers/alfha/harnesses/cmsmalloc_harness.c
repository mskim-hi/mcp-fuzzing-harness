#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "lcms2.h"

// Need internal header for _cmsMalloc functions
void* CMSEXPORT _cmsMalloc(cmsContext ContextID, cmsUInt32Number size);
void* CMSEXPORT _cmsMallocZero(cmsContext ContextID, cmsUInt32Number size);  
void* CMSEXPORT _cmsRealloc(cmsContext ContextID, void* Ptr, cmsUInt32Number size);
void CMSEXPORT _cmsFree(cmsContext ContextID, void* Ptr);

// Test _cmsMalloc for integer overflow vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    // Extract size values from fuzzer input for controlled testing
    uint32_t alloc_size1 = *(uint32_t*)data;
    uint32_t alloc_size2 = size > 8 ? *(uint32_t*)(data + 4) : 0x1000;
    uint32_t count = size > 12 ? *(uint32_t*)(data + 8) : 1;
    
    // Test 1: Direct _cmsMalloc calls with various sizes
    cmsContext ctx = NULL;
    void* ptr1 = NULL;
    void* ptr2 = NULL;
    void* ptr3 = NULL;

    // Test normal allocation
    if (alloc_size1 > 0 && alloc_size1 < 0x10000000) { // 256MB limit
        ptr1 = _cmsMalloc(ctx, alloc_size1);
        if (ptr1) {
            // Touch allocated memory to ensure it's valid
            memset(ptr1, 0xAA, alloc_size1 < 4096 ? alloc_size1 : 4096);
            _cmsFree(ctx, ptr1);
        }
    }

    // Test edge case: zero size allocation
    ptr2 = _cmsMalloc(ctx, 0);
    if (ptr2) {
        _cmsFree(ctx, ptr2);
    }

    // Test large size allocation (potential integer overflow)
    if (alloc_size2 < 0x80000000) { // Avoid obvious overflow
        ptr3 = _cmsMalloc(ctx, alloc_size2);
        if (ptr3) {
            // Only touch small portion to avoid crashes
            if (alloc_size2 >= 1) {
                ((char*)ptr3)[0] = 0x55;
            }
            if (alloc_size2 >= 2) {
                ((char*)ptr3)[1] = 0x55;
            }
            _cmsFree(ctx, ptr3);
        }
    }

    // Test 2: Multiplication overflow scenarios
    if (count > 0 && count < 0x100000) { // Reasonable count limit
        uint32_t element_size = alloc_size1 % 1024 + 1; // 1-1024 bytes
        
        // Test potential overflow: count * element_size
        uint64_t total_size = (uint64_t)count * element_size;
        if (total_size < 0x10000000) { // 256MB limit
            void* array_ptr = _cmsMalloc(ctx, (uint32_t)total_size);
            if (array_ptr) {
                // Touch beginning and end
                if (total_size >= 1) {
                    ((char*)array_ptr)[0] = 0xBB;
                }
                if (total_size > 1) {
                    ((char*)array_ptr)[total_size - 1] = 0xBB;
                }
                _cmsFree(ctx, array_ptr);
            }
        }
    }

    // Test 3: Stress test with multiple small allocations
    void* small_ptrs[100];
    int allocated_count = 0;
    
    for (int i = 0; i < 100 && i < (int)(size % 50 + 10); i++) {
        uint32_t small_size = (data[i % size] % 4096) + 1; // 1-4096 bytes
        small_ptrs[i] = _cmsMalloc(ctx, small_size);
        if (small_ptrs[i]) {
            allocated_count++;
            // Touch memory
            if (small_size >= 4) {
                *(uint32_t*)small_ptrs[i] = 0xDEADBEEF;
            }
        }
    }
    
    // Free all small allocations
    for (int i = 0; i < allocated_count; i++) {
        if (small_ptrs[i]) {
            _cmsFree(ctx, small_ptrs[i]);
        }
    }

    // Test 4: Test _cmsMalloc through high-level API calls
    if (size >= 128) {
        // Create a profile which will internally use _cmsMalloc
        cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
        if (hProfile) {
            // Operations that trigger _cmsMalloc internally
            cmsInt32Number profile_info_len = cmsGetProfileInfo(hProfile, cmsInfoDescription, "en", "US", NULL, 0);
            if (profile_info_len > 0 && profile_info_len < 0x10000) {
                wchar_t* info_buffer = (wchar_t*)_cmsMalloc(NULL, profile_info_len * sizeof(wchar_t));
                if (info_buffer) {
                    cmsGetProfileInfo(hProfile, cmsInfoDescription, "en", "US", info_buffer, profile_info_len);
                    _cmsFree(NULL, info_buffer);
                }
            }
            
            // Test PostScript generation allocation
            cmsUInt32Number ps_size = cmsGetPostScriptCRD(NULL, hProfile, 0, NULL, 0);
            if (ps_size > 0 && ps_size < 0x100000) {
                char* ps_buffer = (char*)_cmsMalloc(NULL, ps_size);
                if (ps_buffer) {
                    cmsGetPostScriptCRD(NULL, hProfile, 0, ps_buffer, ps_size);
                    _cmsFree(NULL, ps_buffer);
                }
            }
            
            cmsCloseProfile(hProfile);
        }
    }

    // Test 5: Test boundary conditions
    uint32_t boundary_sizes[] = {
        1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024,
        2048, 4096, 8192, 16384, 32768, 65536,
        0x7FFFFFFF, 0x80000000, 0xFFFFFFFF
    };
    
    for (size_t i = 0; i < sizeof(boundary_sizes)/sizeof(boundary_sizes[0]) && i < 10; i++) {
        uint32_t test_size = boundary_sizes[i % (sizeof(boundary_sizes)/sizeof(boundary_sizes[0]))];
        
        // Skip obviously problematic sizes
        if (test_size == 0 || test_size > 0x7FFFFFFF) {
            continue;
        }
        
        void* boundary_ptr = _cmsMalloc(ctx, test_size);
        if (boundary_ptr) {
            // Minimal memory access
            if (test_size >= 1) {
                ((char*)boundary_ptr)[0] = 0xCC;
            }
            _cmsFree(ctx, boundary_ptr);
        }
    }

    // Test 6: Test with custom context
    if (size >= 16) {
        cmsContext custom_ctx = cmsCreateContext(NULL, NULL);
        if (custom_ctx) {
            uint32_t ctx_size = *(uint32_t*)(data + size - 4);
            if (ctx_size > 0 && ctx_size < 0x1000000) { // 16MB limit
                void* ctx_ptr = _cmsMalloc(custom_ctx, ctx_size);
                if (ctx_ptr) {
                    // Touch memory
                    if (ctx_size >= sizeof(int)) {
                        *(int*)ctx_ptr = 0x12345678;
                    }
                    _cmsFree(custom_ctx, ctx_ptr);
                }
            }
            cmsDeleteContext(custom_ctx);
        }
    }

    return 0;
}
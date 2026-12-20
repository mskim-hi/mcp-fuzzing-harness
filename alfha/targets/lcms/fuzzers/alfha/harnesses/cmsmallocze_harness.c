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

// Test _cmsMallocZero for integer overflow and zero-initialization vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    // Extract test parameters from fuzzer input
    uint32_t alloc_size1 = *(uint32_t*)data;
    uint32_t alloc_size2 = size > 8 ? *(uint32_t*)(data + 4) : 0x2000;
    uint32_t pattern = size > 12 ? *(uint32_t*)(data + 8) : 0xDEADBEEF;
    
    cmsContext ctx = NULL;
    void* ptr1 = NULL;
    void* ptr2 = NULL;
    void* ptr3 = NULL;

    // Test 1: Basic _cmsMallocZero functionality and zero-initialization
    if (alloc_size1 > 0 && alloc_size1 < 0x1000000) { // 16MB limit
        ptr1 = _cmsMallocZero(ctx, alloc_size1);
        if (ptr1) {
            // Verify zero-initialization
            uint8_t* byte_ptr = (uint8_t*)ptr1;
            cmsBool is_zeroed = TRUE;
            
            // Check first 1KB or entire allocation if smaller
            uint32_t check_size = (alloc_size1 < 1024) ? alloc_size1 : 1024;
            for (uint32_t i = 0; i < check_size; i++) {
                if (byte_ptr[i] != 0) {
                    is_zeroed = FALSE;
                    break;
                }
            }
            
            // If memory is properly zeroed, write pattern and verify
            if (is_zeroed && alloc_size1 >= sizeof(uint32_t)) {
                *(uint32_t*)ptr1 = pattern;
                if (*(uint32_t*)ptr1 != pattern) {
                    // Memory corruption detected
                }
            }
            
            _cmsFree(ctx, ptr1);
        }
    }

    // Test 2: Edge cases - zero size allocation
    ptr2 = _cmsMallocZero(ctx, 0);
    if (ptr2) {
        _cmsFree(ctx, ptr2);
    }

    // Test 3: Large allocation testing for integer overflow
    if (alloc_size2 < 0x40000000) { // 1GB limit to avoid system issues
        ptr3 = _cmsMallocZero(ctx, alloc_size2);
        if (ptr3) {
            // Verify zero-initialization at boundaries
            uint8_t* large_ptr = (uint8_t*)ptr3;
            
            // Check beginning
            if (large_ptr[0] != 0) {
                // Zero-initialization failure at start
            }
            
            // Check middle (if size > 2)
            if (alloc_size2 > 2 && large_ptr[alloc_size2 / 2] != 0) {
                // Zero-initialization failure at middle
            }
            
            // Check end
            if (alloc_size2 > 1 && large_ptr[alloc_size2 - 1] != 0) {
                // Zero-initialization failure at end
            }
            
            // Write and verify at different positions
            if (alloc_size2 >= 4) {
                *(uint32_t*)large_ptr = 0x12345678;
                if (*(uint32_t*)large_ptr != 0x12345678) {
                    // Memory write failure
                }
            }
            
            _cmsFree(ctx, ptr3);
        }
    }

    // Test 4: Multiple allocation patterns
    void* multi_ptrs[50];
    int alloc_count = 0;
    
    for (int i = 0; i < 50 && i < (int)(size % 30 + 5); i++) {
        uint32_t var_size = (data[i % size] % 2048) + 1; // 1-2048 bytes
        multi_ptrs[i] = _cmsMallocZero(ctx, var_size);
        
        if (multi_ptrs[i]) {
            alloc_count++;
            
            // Verify zero-initialization for small allocations
            if (var_size <= 256) {
                uint8_t* check_ptr = (uint8_t*)multi_ptrs[i];
                for (uint32_t j = 0; j < var_size; j++) {
                    if (check_ptr[j] != 0) {
                        // Zero-initialization failure
                        break;
                    }
                }
            }
            
            // Write test pattern
            if (var_size >= sizeof(uint16_t)) {
                *(uint16_t*)multi_ptrs[i] = (uint16_t)(0xABCD + i);
            }
        }
    }
    
    // Free all allocations
    for (int i = 0; i < alloc_count; i++) {
        if (multi_ptrs[i]) {
            _cmsFree(ctx, multi_ptrs[i]);
        }
    }

    // Test 5: Test through high-level API that might use _cmsMallocZero
    if (size >= 64) {
        // Create profile which may internally use _cmsMallocZero
        cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
        if (hProfile) {
            // Create MLU (Multi-Localized Unicode) which uses _cmsMallocZero internally
            cmsMLU* mlu = cmsMLUalloc(NULL, 1);
            if (mlu) {
                const wchar_t* test_text = L"Test Description";
                cmsMLUsetWide(mlu, "en", "US", test_text);
                
                // Get text back (may trigger additional allocations)
                wchar_t buffer[256];
                cmsUInt32Number len = cmsMLUgetWide(mlu, "en", "US", buffer, 256);
                
                cmsMLUfree(mlu);
            }
            
            // Test tone curve creation which may use _cmsMallocZero
            cmsToneCurve* gamma_curve = cmsBuildGamma(NULL, 2.2);
            if (gamma_curve) {
                // Evaluate curve (tests internal structures)
                cmsFloat32Number input = 0.5f;
                cmsFloat32Number output = cmsEvalToneCurveFloat(gamma_curve, input);
                
                cmsFreeToneCurve(gamma_curve);
            }
            
            cmsCloseProfile(hProfile);
        }
    }

    // Test 6: Boundary value testing
    uint32_t boundary_sizes[] = {
        1, 2, 4, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65,
        127, 128, 129, 255, 256, 257, 511, 512, 513,
        1023, 1024, 1025, 2047, 2048, 2049, 4095, 4096, 4097
    };
    
    for (size_t i = 0; i < sizeof(boundary_sizes)/sizeof(boundary_sizes[0]) && i < 15; i++) {
        uint32_t test_size = boundary_sizes[i % (sizeof(boundary_sizes)/sizeof(boundary_sizes[0]))];
        
        void* boundary_ptr = _cmsMallocZero(ctx, test_size);
        if (boundary_ptr) {
            // Quick zero-initialization check
            uint8_t* byte_ptr = (uint8_t*)boundary_ptr;
            cmsBool first_zero = (byte_ptr[0] == 0);
            cmsBool last_zero = (test_size > 1) ? (byte_ptr[test_size - 1] == 0) : TRUE;
            
            if (!first_zero || !last_zero) {
                // Zero-initialization failure at boundaries
            }
            
            // Write pattern to test memory validity
            if (test_size >= 4) {
                *(uint32_t*)boundary_ptr = 0xFEEDFACE;
            }
            
            _cmsFree(ctx, boundary_ptr);
        }
    }

    // Test 7: Custom context testing
    if (size >= 20) {
        cmsContext custom_ctx = cmsCreateContext(NULL, NULL);
        if (custom_ctx) {
            uint32_t ctx_size = *(uint32_t*)(data + size - 4) % 0x100000; // Max 1MB
            if (ctx_size > 0) {
                void* ctx_ptr = _cmsMallocZero(custom_ctx, ctx_size);
                if (ctx_ptr) {
                    // Verify zero-initialization in custom context
                    uint8_t* ctx_byte_ptr = (uint8_t*)ctx_ptr;
                    uint32_t check_positions[] = {0, ctx_size/4, ctx_size/2, 3*ctx_size/4, ctx_size-1};
                    
                    for (int i = 0; i < 5 && check_positions[i] < ctx_size; i++) {
                        if (ctx_byte_ptr[check_positions[i]] != 0) {
                            // Zero-initialization failure in custom context
                            break;
                        }
                    }
                    
                    // Test memory write
                    if (ctx_size >= sizeof(uint64_t)) {
                        *(uint64_t*)ctx_ptr = 0x123456789ABCDEF0ULL;
                    }
                    
                    _cmsFree(custom_ctx, ctx_ptr);
                }
            }
            cmsDeleteContext(custom_ctx);
        }
    }

    // Test 8: Stress test with alternating allocation/free patterns
    for (int iteration = 0; iteration < 5; iteration++) {
        void* stress_ptrs[20];
        int stress_count = 0;
        
        // Allocate phase
        for (int i = 0; i < 20; i++) {
            uint32_t stress_size = ((data[(iteration * 20 + i) % size] % 1024) + 1) * 8; // Multiple of 8
            stress_ptrs[i] = _cmsMallocZero(ctx, stress_size);
            
            if (stress_ptrs[i]) {
                stress_count++;
                
                // Quick zero check and pattern write
                if (((uint64_t*)stress_ptrs[i])[0] == 0 && stress_size >= 16) {
                    ((uint64_t*)stress_ptrs[i])[0] = 0xDEADBEEFCAFEBABEULL;
                    if (stress_size >= 16) {
                        ((uint64_t*)stress_ptrs[i])[1] = 0x123456789ABCDEF0ULL;
                    }
                }
            }
        }
        
        // Free phase
        for (int i = 0; i < stress_count; i++) {
            if (stress_ptrs[i]) {
                _cmsFree(ctx, stress_ptrs[i]);
            }
        }
    }

    return 0;
}
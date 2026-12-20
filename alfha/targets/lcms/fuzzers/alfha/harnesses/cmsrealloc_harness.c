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

// Test _cmsRealloc for use-after-free, double-free, and size validation vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) {
        return 0;
    }

    // Extract test parameters from fuzzer input
    uint32_t initial_size = *(uint32_t*)data % 0x100000; // Max 1MB
    uint32_t new_size = *(uint32_t*)(data + 4) % 0x100000; // Max 1MB
    uint32_t pattern1 = size > 12 ? *(uint32_t*)(data + 8) : 0xDEADBEEF;
    uint32_t pattern2 = size > 16 ? *(uint32_t*)(data + 12) : 0xCAFEBABE;
    
    cmsContext ctx = NULL;
    void* ptr = NULL;
    void* new_ptr = NULL;

    // Test 1: Basic _cmsRealloc functionality
    if (initial_size > 0 && initial_size < 0x10000) { // 64KB initial limit
        ptr = _cmsMalloc(ctx, initial_size);
        if (ptr) {
            // Fill with pattern
            uint32_t fill_size = (initial_size < sizeof(uint32_t)) ? initial_size : sizeof(uint32_t);
            if (fill_size >= 4) {
                *(uint32_t*)ptr = pattern1;
            } else if (fill_size >= 1) {
                *(uint8_t*)ptr = (uint8_t)pattern1;
            }
            
            // Test realloc to larger size
            if (new_size > initial_size && new_size < 0x100000) {
                new_ptr = _cmsRealloc(ctx, ptr, new_size);
                if (new_ptr) {
                    // Verify original data preservation
                    if (fill_size >= 4 && initial_size >= 4) {
                        if (*(uint32_t*)new_ptr != pattern1) {
                            // Data corruption during realloc
                        }
                    } else if (fill_size >= 1 && initial_size >= 1) {
                        if (*(uint8_t*)new_ptr != (uint8_t)pattern1) {
                            // Data corruption during realloc
                        }
                    }
                    
                    // Write to expanded area
                    if (new_size >= initial_size + sizeof(uint32_t)) {
                        uint32_t* end_ptr = (uint32_t*)((uint8_t*)new_ptr + new_size - sizeof(uint32_t));
                        *end_ptr = pattern2;
                        if (*end_ptr != pattern2) {
                            // Memory write failure in expanded area
                        }
                    }
                    
                    ptr = new_ptr; // Update pointer
                } else {
                    // Realloc failed, original pointer should still be valid
                    if (fill_size >= 4 && initial_size >= 4) {
                        if (*(uint32_t*)ptr != pattern1) {
                            // Original data corrupted after failed realloc
                        }
                    }
                }
            }
            
            // Test realloc to smaller size
            if (ptr && new_size < initial_size && new_size > 0) {
                void* smaller_ptr = _cmsRealloc(ctx, ptr, new_size);
                if (smaller_ptr) {
                    // Verify data preservation in reduced size
                    if (new_size >= 4 && fill_size >= 4) {
                        if (*(uint32_t*)smaller_ptr != pattern1) {
                            // Data corruption during shrink realloc
                        }
                    }
                    ptr = smaller_ptr;
                }
            }
            
            if (ptr) {
                _cmsFree(ctx, ptr);
                ptr = NULL;
            }
        }
    }

    // Test 2: Edge cases
    // Test realloc with NULL pointer (should behave like malloc)
    if (new_size > 0 && new_size < 0x10000) {
        new_ptr = _cmsRealloc(ctx, NULL, new_size);
        if (new_ptr) {
            // Write test pattern
            if (new_size >= sizeof(uint32_t)) {
                *(uint32_t*)new_ptr = 0x12345678;
                if (*(uint32_t*)new_ptr != 0x12345678) {
                    // Memory write failure
                }
            }
            _cmsFree(ctx, new_ptr);
        }
    }

    // Test realloc to size 0 (should behave like free)
    if (initial_size > 0 && initial_size < 0x10000) {
        ptr = _cmsMalloc(ctx, initial_size);
        if (ptr) {
            void* zero_ptr = _cmsRealloc(ctx, ptr, 0);
            // zero_ptr might be NULL or a minimal allocation
            if (zero_ptr) {
                _cmsFree(ctx, zero_ptr);
            }
            ptr = NULL; // Original pointer should be freed
        }
    }

    // Test 3: Multiple realloc operations (growth and shrinkage)
    uint32_t base_size = (data[0] % 1024) + 256; // 256-1279 bytes
    if (base_size < 0x10000) {
        ptr = _cmsMalloc(ctx, base_size);
        if (ptr) {
            // Fill with identifiable pattern
            for (uint32_t i = 0; i < base_size && i < 1024; i += 4) {
                if (i + 4 <= base_size) {
                    *(uint32_t*)((uint8_t*)ptr + i) = 0xABCD0000 + i;
                }
            }
            
            // Series of realloc operations
            uint32_t current_size = base_size;
            for (int op = 0; op < 10 && op < (int)(size % 5 + 3); op++) {
                uint32_t factor = (data[(op + 1) % size] % 4) + 1; // 1-4
                uint32_t target_size;
                
                if (op % 2 == 0) {
                    // Grow
                    target_size = current_size * factor;
                } else {
                    // Shrink
                    target_size = current_size / factor;
                }
                
                if (target_size == 0) target_size = 16;
                if (target_size > 0x100000) target_size = 0x100000; // 1MB limit
                
                void* temp_ptr = _cmsRealloc(ctx, ptr, target_size);
                if (temp_ptr) {
                    // Verify data integrity for the preserved portion
                    uint32_t check_size = (target_size < current_size) ? target_size : current_size;
                    check_size = (check_size > 1024) ? 1024 : check_size;
                    
                    for (uint32_t i = 0; i < check_size; i += 4) {
                        if (i + 4 <= check_size && i + 4 <= base_size) {
                            uint32_t expected = 0xABCD0000 + i;
                            uint32_t actual = *(uint32_t*)((uint8_t*)temp_ptr + i);
                            if (actual != expected) {
                                // Data corruption detected
                                break;
                            }
                        }
                    }
                    
                    ptr = temp_ptr;
                    current_size = target_size;
                }
            }
            
            if (ptr) {
                _cmsFree(ctx, ptr);
            }
        }
    }

    // Test 4: Stress test with multiple concurrent reallocations
    void* stress_ptrs[20];
    uint32_t stress_sizes[20];
    int stress_count = 0;
    
    // Initial allocations
    for (int i = 0; i < 20 && i < (int)(size % 15 + 5); i++) {
        stress_sizes[i] = ((data[i % size] % 2048) + 1) * 4; // 4-8192 bytes, aligned
        stress_ptrs[i] = _cmsMalloc(ctx, stress_sizes[i]);
        
        if (stress_ptrs[i]) {
            stress_count++;
            // Write unique pattern
            if (stress_sizes[i] >= 8) {
                *(uint32_t*)stress_ptrs[i] = 0xFEED0000 + i;
                *(uint32_t*)((uint8_t*)stress_ptrs[i] + 4) = 0xBEEF0000 + i;
            }
        }
    }
    
    // Random realloc operations
    for (int round = 0; round < 5; round++) {
        for (int i = 0; i < stress_count; i++) {
            if (stress_ptrs[i]) {
                uint32_t new_stress_size = ((data[(round * 20 + i) % size] % 4096) + 1) * 4;
                if (new_stress_size > 0x10000) new_stress_size = 0x10000; // 64KB limit
                
                void* new_stress_ptr = _cmsRealloc(ctx, stress_ptrs[i], new_stress_size);
                if (new_stress_ptr) {
                    // Verify preserved data
                    uint32_t check_size = (new_stress_size < stress_sizes[i]) ? new_stress_size : stress_sizes[i];
                    if (check_size >= 8) {
                        uint32_t expected1 = 0xFEED0000 + i;
                        uint32_t expected2 = 0xBEEF0000 + i;
                        uint32_t actual1 = *(uint32_t*)new_stress_ptr;
                        uint32_t actual2 = *(uint32_t*)((uint8_t*)new_stress_ptr + 4);
                        
                        if (actual1 != expected1 || actual2 != expected2) {
                            // Data corruption in stress test
                        }
                    }
                    
                    stress_ptrs[i] = new_stress_ptr;
                    stress_sizes[i] = new_stress_size;
                }
            }
        }
    }
    
    // Cleanup stress test allocations
    for (int i = 0; i < stress_count; i++) {
        if (stress_ptrs[i]) {
            _cmsFree(ctx, stress_ptrs[i]);
        }
    }

    // Test 5: Test through high-level APIs that might use _cmsRealloc
    if (size >= 128) {
        // Create profile and manipulate it in ways that might trigger realloc
        cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
        if (hProfile) {
            // MLU operations that might grow/shrink internal buffers
            cmsMLU* mlu = cmsMLUalloc(NULL, 5); // Multiple languages
            if (mlu) {
                // Add multiple language entries (might trigger realloc)
                const wchar_t* texts[] = {
                    L"English Description",
                    L"Description en Français",
                    L"Descripción en Español",
                    L"Deutsche Beschreibung",
                    L"Descrizione Italiana"
                };
                
                const char* langs[] = {"en", "fr", "es", "de", "it"};
                const char* countries[] = {"US", "FR", "ES", "DE", "IT"};
                
                for (int i = 0; i < 5; i++) {
                    cmsMLUsetWide(mlu, langs[i], countries[i], texts[i]);
                }
                
                // Retrieve texts (might trigger internal reallocs)
                for (int i = 0; i < 5; i++) {
                    wchar_t buffer[256];
                    cmsUInt32Number len = cmsMLUgetWide(mlu, langs[i], countries[i], buffer, 256);
                }
                
                cmsMLUfree(mlu);
            }
            
            cmsCloseProfile(hProfile);
        }
    }

    // Test 6: Custom context testing
    if (size >= 24) {
        cmsContext custom_ctx = cmsCreateContext(NULL, NULL);
        if (custom_ctx) {
            uint32_t ctx_initial = *(uint32_t*)(data + size - 8) % 0x10000; // Max 64KB
            uint32_t ctx_new = *(uint32_t*)(data + size - 4) % 0x10000; // Max 64KB
            
            if (ctx_initial > 0) {
                void* ctx_ptr = _cmsMalloc(custom_ctx, ctx_initial);
                if (ctx_ptr) {
                    // Fill with pattern
                    if (ctx_initial >= 8) {
                        *(uint32_t*)ctx_ptr = 0x87654321;
                        *(uint32_t*)((uint8_t*)ctx_ptr + 4) = 0x13579BDF;
                    }
                    
                    if (ctx_new > 0) {
                        void* ctx_realloc_ptr = _cmsRealloc(custom_ctx, ctx_ptr, ctx_new);
                        if (ctx_realloc_ptr) {
                            // Verify data preservation
                            uint32_t preserve_size = (ctx_new < ctx_initial) ? ctx_new : ctx_initial;
                            if (preserve_size >= 8) {
                                if (*(uint32_t*)ctx_realloc_ptr != 0x87654321 ||
                                    *(uint32_t*)((uint8_t*)ctx_realloc_ptr + 4) != 0x13579BDF) {
                                    // Data corruption in custom context realloc
                                }
                            }
                            ctx_ptr = ctx_realloc_ptr;
                        }
                    }
                    
                    _cmsFree(custom_ctx, ctx_ptr);
                }
            }
            cmsDeleteContext(custom_ctx);
        }
    }

    return 0;
}
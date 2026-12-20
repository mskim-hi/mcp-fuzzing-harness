#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <lcms2.h>
#include <lcms2_plugin.h>

// Custom I/O handler for testing alignment scenarios
typedef struct {
    cmsIOHANDLER base;
    const uint8_t* data;
    size_t size;
    size_t position;
    cmsBool simulate_misalignment;
    uint32_t alignment_offset;
} custom_io_handler_t;

static cmsUInt32Number custom_read(cmsIOHANDLER* iohandler, void* ptr, cmsUInt32Number size, cmsUInt32Number count) {
    custom_io_handler_t* handler = (custom_io_handler_t*)iohandler;
    
    size_t bytes_to_read = (size_t)size * count;
    size_t available = handler->size - handler->position;
    
    if (bytes_to_read > available) {
        bytes_to_read = available;
        count = (cmsUInt32Number)(bytes_to_read / size);
    }
    
    if (bytes_to_read > 0) {
        memcpy(ptr, handler->data + handler->position, bytes_to_read);
        handler->position += bytes_to_read;
    }
    
    return count;
}

static cmsBool custom_seek(cmsIOHANDLER* iohandler, cmsUInt32Number offset) {
    custom_io_handler_t* handler = (custom_io_handler_t*)iohandler;
    
    if (offset <= handler->size) {
        handler->position = offset;
        return TRUE;
    }
    return FALSE;
}

static cmsUInt32Number custom_tell(cmsIOHANDLER* iohandler) {
    custom_io_handler_t* handler = (custom_io_handler_t*)iohandler;
    
    // Simulate misalignment if requested
    if (handler->simulate_misalignment) {
        return (cmsUInt32Number)(handler->position + handler->alignment_offset);
    }
    
    return (cmsUInt32Number)handler->position;
}

static cmsBool custom_write(cmsIOHANDLER* iohandler, cmsUInt32Number size, const void* ptr) {
    // Write operations not supported in this test
    return FALSE;
}

static cmsBool custom_close(cmsIOHANDLER* iohandler) {
    return TRUE;
}

static custom_io_handler_t* create_custom_io_handler(cmsContext ctx, const uint8_t* data, size_t size) {
    custom_io_handler_t* handler = (custom_io_handler_t*)_cmsMalloc(ctx, sizeof(custom_io_handler_t));
    if (!handler) return NULL;
    
    memset(handler, 0, sizeof(custom_io_handler_t));
    
    handler->base.Read = custom_read;
    handler->base.Seek = custom_seek;
    handler->base.Tell = custom_tell;
    handler->base.Write = custom_write;
    handler->base.Close = custom_close;
    handler->base.ReportedSize = (cmsUInt32Number)size;
    
    handler->data = data;
    handler->size = size;
    handler->position = 0;
    handler->simulate_misalignment = FALSE;
    handler->alignment_offset = 0;
    
    return handler;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) return 0;
    
    cmsContext ctx = cmsCreateContext(NULL, NULL);
    if (!ctx) return 0;
    
    size_t offset = 0;
    
    // Test 1: Direct alignment testing with various positions
    while (offset + 4 <= size) {
        uint32_t position = *(uint32_t*)(data + offset);
        offset += 4;
        
        // Limit position to reasonable range
        position = position % (size + 128);
        
        custom_io_handler_t* handler = create_custom_io_handler(ctx, data, size);
        if (handler) {
            // Set position to test alignment
            handler->position = position % size;
            
            // Test alignment check at this position
            cmsBool alignment_result = _cmsReadAlignment((cmsIOHANDLER*)handler);
            
            _cmsFree(ctx, handler);
        }
    }
    
    // Test 2: Misalignment simulation
    for (uint32_t misalign_offset = 1; misalign_offset <= 4; misalign_offset++) {
        custom_io_handler_t* handler = create_custom_io_handler(ctx, data, size);
        if (handler) {
            handler->simulate_misalignment = TRUE;
            handler->alignment_offset = misalign_offset;
            
            // Test various positions with simulated misalignment
            for (size_t pos = 0; pos < size && pos < 100; pos += 4) {
                handler->position = pos;
                cmsBool result = _cmsReadAlignment((cmsIOHANDLER*)handler);
                
                // The function should handle misalignment gracefully
                if (!result) {
                    // Expected failure for bad alignment
                }
            }
            
            _cmsFree(ctx, handler);
        }
    }
    
    // Test 3: Edge cases - boundary conditions
    custom_io_handler_t* edge_handler = create_custom_io_handler(ctx, data, size);
    if (edge_handler) {
        // Test at exact boundaries
        uint32_t test_positions[] = {0, 1, 2, 3, 4, 5, 8, 12, 16, 32, 64};
        
        for (size_t i = 0; i < sizeof(test_positions) / sizeof(test_positions[0]); i++) {
            if (test_positions[i] < size) {
                edge_handler->position = test_positions[i];
                edge_handler->simulate_misalignment = FALSE;
                cmsBool result = _cmsReadAlignment((cmsIOHANDLER*)edge_handler);
            }
        }
        
        _cmsFree(ctx, edge_handler);
    }
    
    // Test 4: Test alignment in context of actual profile parsing
    if (size >= 128) {
        // Create a profile-like structure with potential alignment issues
        uint8_t* test_profile = (uint8_t*)_cmsMalloc(ctx, size + 8);
        if (test_profile) {
            memcpy(test_profile, data, size);
            
            // Add some padding bytes to test alignment scenarios
            for (size_t i = 0; i < 8; i++) {
                test_profile[size + i] = (uint8_t)((offset + i) % 256);
            }
            
            // Try to parse as ICC profile (this internally uses alignment checks)
            cmsHPROFILE profile = cmsOpenProfileFromMem(test_profile, (cmsUInt32Number)(size + 8));
            if (profile) {
                // If successfully parsed, try operations that might trigger alignment issues
                if (cmsIsTag(profile, cmsSigRedColorantTag)) {
                    void* tag_data = cmsReadTag(profile, cmsSigRedColorantTag);
                }
                if (cmsIsTag(profile, cmsSigGreenColorantTag)) {
                    void* tag_data = cmsReadTag(profile, cmsSigGreenColorantTag);
                }
                if (cmsIsTag(profile, cmsSigBlueColorantTag)) {
                    void* tag_data = cmsReadTag(profile, cmsSigBlueColorantTag);
                }
                
                cmsCloseProfile(profile);
            }
            
            _cmsFree(ctx, test_profile);
        }
    }
    
    // Test 5: Stress test with many small alignment operations
    if (size >= 16) {
        for (size_t stress_iter = 0; stress_iter < 50 && stress_iter * 4 < size; stress_iter++) {
            uint32_t stress_pos = *(uint32_t*)(data + stress_iter * 4);
            stress_pos = stress_pos % (size / 2);
            
            custom_io_handler_t* stress_handler = create_custom_io_handler(ctx, data, size);
            if (stress_handler) {
                stress_handler->position = stress_pos;
                
                // Rapidly test alignment at different positions
                for (int quick_test = 0; quick_test < 10; quick_test++) {
                    cmsBool result = _cmsReadAlignment((cmsIOHANDLER*)stress_handler);
                    stress_handler->position = (stress_handler->position + 1) % size;
                }
                
                _cmsFree(ctx, stress_handler);
            }
        }
    }
    
    // Test 6: Test with artificially crafted alignment scenarios
    uint8_t alignment_test_data[] = {
        // Some data with specific patterns for alignment testing
        0x00, 0x01, 0x02, 0x03,  // 4-byte aligned
        0x04,                     // +1 misalignment  
        0x05, 0x06,              // +2 misalignment
        0x07, 0x08, 0x09,        // +3 misalignment
        0x0A, 0x0B, 0x0C, 0x0D,  // Back to alignment
        0x0E, 0x0F               // Partial data
    };
    
    custom_io_handler_t* pattern_handler = create_custom_io_handler(ctx, alignment_test_data, sizeof(alignment_test_data));
    if (pattern_handler) {
        for (size_t test_pos = 0; test_pos < sizeof(alignment_test_data); test_pos++) {
            pattern_handler->position = test_pos;
            cmsBool result = _cmsReadAlignment((cmsIOHANDLER*)pattern_handler);
            
            // Test with simulated misalignment too
            for (uint32_t sim_offset = 1; sim_offset <= 3; sim_offset++) {
                pattern_handler->position = test_pos;
                pattern_handler->simulate_misalignment = TRUE;
                pattern_handler->alignment_offset = sim_offset;
                
                cmsBool sim_result = _cmsReadAlignment((cmsIOHANDLER*)pattern_handler);
                
                pattern_handler->simulate_misalignment = FALSE;
            }
        }
        
        _cmsFree(ctx, pattern_handler);
    }
    
    // Test 7: Corner case - very large positions
    if (offset < size) {
        uint32_t large_position = 0xFFFFFFF0; // Very large position
        
        custom_io_handler_t* large_handler = create_custom_io_handler(ctx, data, size);
        if (large_handler) {
            large_handler->position = size - 1; // Set to end
            
            // Override Tell to return large position
            large_handler->simulate_misalignment = TRUE;
            large_handler->alignment_offset = large_position - (uint32_t)large_handler->position;
            
            cmsBool result = _cmsReadAlignment((cmsIOHANDLER*)large_handler);
            
            _cmsFree(ctx, large_handler);
        }
    }
    
    cmsDeleteContext(ctx);
    return 0;
}
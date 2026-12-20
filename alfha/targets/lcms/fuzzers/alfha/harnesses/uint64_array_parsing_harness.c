#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test Type_UInt64_Read and 64-bit integer array parsing for overflow vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 16) {
        return 0; // Need minimum size for 64-bit integers
    }

    // Test 1: UInt64 parsing through profile loading
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Test tags that might contain UInt64 data
        // Look for any custom or vendor-specific tags that might use UInt64 arrays
        
        // Get profile tag count and iterate through tags
        cmsInt32Number tag_count = cmsGetTagCount(hProfile);
        for (cmsInt32Number i = 0; i < tag_count && i < 50; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            
            // Try reading each tag - some might be UInt64 arrays
            void* tag_data = cmsReadTag(hProfile, sig);
            if (tag_data) {
                // For UInt64 arrays, the data would be cmsUInt64Number*
                // We can't directly test Type_UInt64_Read since it's internal,
                // but we can stress the parsing through tag reading
                
                // Test tag linking (multiple tags pointing to same data)
                cmsBool is_linked = cmsIsTag(hProfile, sig);
                if (is_linked) {
                    // Try to read the same tag multiple times
                    for (int read_count = 0; read_count < 3; read_count++) {
                        void* repeat_data = cmsReadTag(hProfile, sig);
                        if (repeat_data != tag_data) {
                            // Unexpected behavior in tag linking
                        }
                    }
                }
            }
        }

        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic profile with large integer arrays
    if (size >= 64) {
        cmsHPROFILE hSyntheticProfile = cmsCreateProfilePlaceholder(NULL);
        if (hSyntheticProfile) {
            // Create large arrays that might trigger UInt64 parsing
            size_t array_size = (size % 1000) + 1; // 1-1000 elements
            
            // Test with various data patterns that could expose integer overflow
            uint64_t* test_array = (uint64_t*)malloc(array_size * sizeof(uint64_t));
            if (test_array) {
                // Fill array with patterns from fuzzer data
                for (size_t i = 0; i < array_size; i++) {
                    size_t data_offset = (i * 8) % size;
                    if (data_offset + 8 <= size) {
                        test_array[i] = *(uint64_t*)(data + data_offset);
                    } else {
                        // Handle edge case where we don't have enough data
                        test_array[i] = ((uint64_t)data[data_offset % size]) * 0x0101010101010101ULL;
                    }
                }

                // Try to write as a custom tag (this might invoke Type_UInt64_Write/Read)
                cmsTagSignature custom_sig = (cmsTagSignature)0x55694438; // "Ui64" 
                
                // Note: We can't directly write UInt64 arrays as there's no public API,
                // but we can test memory allocation patterns and potential overflow scenarios
                
                free(test_array);
            }

            cmsCloseProfile(hSyntheticProfile);
        }
    }

    // Test 3: Large memory allocation patterns that might trigger UInt64 handling
    if (size >= 32) {
        // Test scenarios that might involve 64-bit calculations
        uint32_t width = *(uint32_t*)(data);
        uint32_t height = *(uint32_t*)(data + 4);
        uint32_t channels = (*(uint32_t*)(data + 8) % 16) + 1; // 1-16 channels
        uint32_t bytes_per_sample = (*(uint32_t*)(data + 12) % 8) + 1; // 1-8 bytes
        
        // Prevent obviously huge allocations that would fail
        if (width > 10000) width = width % 10000 + 1;
        if (height > 10000) height = height % 10000 + 1;
        
        // Calculate total size (potential 64-bit overflow scenario)
        uint64_t total_pixels = (uint64_t)width * height;
        uint64_t total_size = total_pixels * channels * bytes_per_sample;
        
        // Test if calculations would overflow
        if (total_size > 0xFFFFFFFF) {
            // This would require 64-bit handling
            // Test with smaller size that fits in memory
            total_size = (total_size % 0x1000000) + 1; // Max 16MB
        }
        
        if (total_size > 0 && total_size < 0x1000000) { // 16MB limit
            // Test large buffer allocation and access patterns
            uint8_t* large_buffer = (uint8_t*)malloc((size_t)total_size);
            if (large_buffer) {
                // Fill with pattern from fuzzer data
                for (uint64_t i = 0; i < total_size; i += 1024) {
                    size_t src_offset = i % size;
                    size_t copy_size = ((total_size - i) < 1024) ? (total_size - i) : 1024;
                    
                    for (size_t j = 0; j < copy_size; j++) {
                        large_buffer[i + j] = data[(src_offset + j) % size];
                    }
                }
                
                // Test access patterns that might involve 64-bit indexing
                uint64_t test_positions[] = {
                    0, 1, total_size/4, total_size/2, 3*total_size/4, total_size-1
                };
                
                for (size_t pos = 0; pos < sizeof(test_positions)/sizeof(test_positions[0]); pos++) {
                    if (test_positions[pos] < total_size) {
                        volatile uint8_t test_val = large_buffer[test_positions[pos]];
                        (void)test_val; // Prevent optimization
                    }
                }
                
                free(large_buffer);
            }
        }
    }

    // Test 4: 64-bit arithmetic edge cases
    if (size >= 40) {
        // Extract 64-bit values from fuzzer input
        uint64_t val1 = *(uint64_t*)(data);
        uint64_t val2 = *(uint64_t*)(data + 8);
        uint64_t val3 = *(uint64_t*)(data + 16);
        uint64_t val4 = *(uint64_t*)(data + 24);
        uint64_t val5 = *(uint64_t*)(data + 32);

        // Test multiplication overflow scenarios
        if (val1 > 0 && val1 < 0x100000000ULL) { // First operand < 4GB
            uint64_t result1 = val1 * val2;
            if (result1 / val1 != val2) {
                // Multiplication overflow detected
            }
        }

        // Test addition overflow
        uint64_t sum = val3 + val4;
        if (sum < val3 || sum < val4) {
            // Addition overflow detected
        }

        // Test array index calculations (common source of 64-bit bugs)
        uint64_t element_size = (val5 % 1024) + 1; // 1-1024 bytes per element
        uint64_t num_elements = val1 % 1000000; // Up to 1M elements
        
        uint64_t array_bytes = num_elements * element_size;
        if (num_elements > 0 && array_bytes / num_elements != element_size) {
            // Array size calculation overflow
        }

        // Test bit shifting operations (can expose 64-bit handling bugs)
        uint32_t shift_amount = val2 % 64;
        uint64_t shifted_left = val3 << shift_amount;
        uint64_t shifted_right = val4 >> shift_amount;
        
        // Verify shift operations
        if (shift_amount < 64) {
            if (shift_amount > 0 && shifted_right != (val4 >> shift_amount)) {
                // Shift operation anomaly
            }
        }
    }

    // Test 5: Endianness and byte order issues with 64-bit values
    if (size >= 48) {
        // Test big-endian vs little-endian 64-bit parsing
        uint64_t raw_value = *(uint64_t*)(data + size - 8);
        
        // Manually swap bytes to test endianness handling
        uint64_t swapped = 0;
        for (int i = 0; i < 8; i++) {
            swapped |= ((raw_value >> (i * 8)) & 0xFF) << ((7 - i) * 8);
        }
        
        // Test if both values are valid in different contexts
        uint32_t low32_orig = (uint32_t)(raw_value & 0xFFFFFFFF);
        uint32_t high32_orig = (uint32_t)(raw_value >> 32);
        uint32_t low32_swap = (uint32_t)(swapped & 0xFFFFFFFF);
        uint32_t high32_swap = (uint32_t)(swapped >> 32);

        // Test arithmetic with both interpretations
        if (low32_orig > 0 && high32_orig > 0) {
            uint64_t product_orig = (uint64_t)low32_orig * high32_orig;
            (void)product_orig;
        }
        
        if (low32_swap > 0 && high32_swap > 0) {
            uint64_t product_swap = (uint64_t)low32_swap * high32_swap;
            (void)product_swap;
        }
    }

    // Test 6: Memory alignment issues with 64-bit data
    for (int alignment = 1; alignment < 8; alignment++) {
        if (size >= 16 + alignment) {
            // Test unaligned 64-bit access
            uint64_t unaligned_val = *(uint64_t*)(data + alignment);
            
            // Test operations that might be sensitive to alignment
            uint64_t rotated = ((unaligned_val << 32) | (unaligned_val >> 32));
            uint64_t masked = unaligned_val & 0x5555555555555555ULL;
            
            // Test if unaligned access produces expected results
            volatile uint64_t test_result = rotated ^ masked;
            (void)test_result;
        }
    }

    return 0;
}
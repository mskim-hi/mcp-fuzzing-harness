#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <lcms2.h>

// Device class signatures we want to test
static const cmsUInt32Number known_device_classes[] = {
    0x00000000,           // Zero (should be valid according to code)
    0x73636E72,           // cmsSigInputClass 'scnr'
    0x6D6E7472,           // cmsSigDisplayClass 'mntr'  
    0x70727472,           // cmsSigOutputClass 'prtr'
    0x6C696E6B,           // cmsSigLinkClass 'link'
    0x61627374,           // cmsSigAbstractClass 'abst'
    0x73706163,           // cmsSigColorSpaceClass 'spac'
    0x6E6D636C,           // cmsSigNamedColorClass 'nmcl'
    0xFFFFFFFF,           // Invalid max value
    0x80000000,           // Invalid high bit
    0x12345678,           // Random invalid value
    0x41424344,           // 'ABCD' - potentially valid looking but invalid
    0x73636E71,           // Close to valid but wrong
    0x6D6E7473,           // Close to valid but wrong
};

// Create a minimal ICC profile with specific device class
static uint8_t* create_test_profile_with_device_class(cmsUInt32Number device_class, size_t* out_size) {
    // Minimal ICC profile structure
    static uint8_t base_profile[] = {
        // Profile size (will be updated)
        0x00, 0x00, 0x01, 0x00,
        // Preferred CMM type
        0x00, 0x00, 0x00, 0x00,
        // Profile version
        0x04, 0x40, 0x00, 0x00,
        // Device class (will be updated)
        0x6D, 0x6E, 0x74, 0x72, // 'mntr' by default
        // Data color space 'RGB '
        0x52, 0x47, 0x42, 0x20,
        // PCS 'XYZ '
        0x58, 0x59, 0x5A, 0x20,
        // Creation date/time (16 bytes)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // Platform signature 'ADBE'
        0x41, 0x44, 0x42, 0x45,
        // Profile flags
        0x00, 0x00, 0x00, 0x00,
        // Device manufacturer
        0x00, 0x00, 0x00, 0x00,
        // Device model
        0x00, 0x00, 0x00, 0x00,
        // Device attributes
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // Rendering intent
        0x00, 0x00, 0x00, 0x00,
        // PCS illuminant XYZ
        0x00, 0x00, 0xF6, 0xD6, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xD3, 0x2D,
        // Profile creator
        0x00, 0x00, 0x00, 0x00,
        // Reserved (44 bytes)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // Tag count (big-endian)
        0x00, 0x00, 0x00, 0x01,
        // Tag table (one tag: 'desc')
        0x64, 0x65, 0x73, 0x63,  // 'desc'
        0x00, 0x00, 0x00, 0x84,  // Offset
        0x00, 0x00, 0x00, 0x30,  // Size
        // Tag data (desc tag)
        0x64, 0x65, 0x73, 0x63,  // 'desc' type
        0x00, 0x00, 0x00, 0x00,  // Reserved
        0x00, 0x00, 0x00, 0x10,  // Description length
        'T', 'e', 's', 't', ' ', 'P', 'r', 'o', 'f', 'i', 'l', 'e', 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,              // Unicode lang code
        0x00, 0x00, 0x00, 0x00,  // Unicode length
        0x00, 0x00,              // ScriptCode
        0x00,                    // ScriptCode length
        0x00                     // ScriptCode data
    };
    
    uint8_t* profile = malloc(sizeof(base_profile));
    if (!profile) return NULL;
    
    memcpy(profile, base_profile, sizeof(base_profile));
    
    // Update profile size
    uint32_t profile_size = sizeof(base_profile);
    profile[0] = (profile_size >> 24) & 0xFF;
    profile[1] = (profile_size >> 16) & 0xFF;
    profile[2] = (profile_size >> 8) & 0xFF;
    profile[3] = profile_size & 0xFF;
    
    // Update device class (offset 12)
    profile[12] = (device_class >> 24) & 0xFF;
    profile[13] = (device_class >> 16) & 0xFF;
    profile[14] = (device_class >> 8) & 0xFF;
    profile[15] = device_class & 0xFF;
    
    *out_size = sizeof(base_profile);
    return profile;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;
    
    cmsContext ctx = cmsCreateContext(NULL, NULL);
    if (!ctx) return 0;
    
    size_t offset = 0;
    
    // Test 1: Known device class values from our list
    for (size_t i = 0; i < sizeof(known_device_classes) / sizeof(known_device_classes[0]); i++) {
        size_t profile_size;
        uint8_t* test_profile = create_test_profile_with_device_class(known_device_classes[i], &profile_size);
        
        if (test_profile) {
            // Try to open profile with potentially invalid device class
            cmsHPROFILE profile = cmsOpenProfileFromMem(test_profile, (cmsUInt32Number)profile_size);
            if (profile) {
                // If profile opened, test basic operations
                cmsProfileClassSignature device_class = cmsGetDeviceClass(profile);
                cmsColorSpaceSignature color_space = cmsGetColorSpace(profile);
                cmsColorSpaceSignature pcs = cmsGetPCS(profile);
                
                // Test writing the profile back (may trigger validation)
                cmsUInt32Number output_size = 0;
                if (cmsSaveProfileToMem(profile, NULL, &output_size)) {
                    if (output_size > 0 && output_size < 10 * 1024 * 1024) {
                        uint8_t* output_buffer = malloc(output_size);
                        if (output_buffer) {
                            cmsSaveProfileToMem(profile, output_buffer, &output_size);
                            free(output_buffer);
                        }
                    }
                }
                
                cmsCloseProfile(profile);
            }
            
            free(test_profile);
        }
    }
    
    // Test 2: Fuzz-generated device class values
    while (offset + 4 <= size) {
        uint32_t fuzz_device_class = *(uint32_t*)(data + offset);
        offset += 4;
        
        size_t profile_size;
        uint8_t* fuzz_profile = create_test_profile_with_device_class(fuzz_device_class, &profile_size);
        
        if (fuzz_profile) {
            cmsHPROFILE profile = cmsOpenProfileFromMem(fuzz_profile, (cmsUInt32Number)profile_size);
            if (profile) {
                // Test device class retrieval
                cmsProfileClassSignature retrieved_class = cmsGetDeviceClass(profile);
                
                // Test profile operations that depend on device class
                if (retrieved_class == cmsSigLinkClass) {
                    // Device link specific operations
                    cmsColorSpaceSignature input_cs = cmsGetColorSpace(profile);
                    cmsColorSpaceSignature output_cs = cmsGetPCS(profile);
                } else if (retrieved_class == cmsSigNamedColorClass) {
                    // Named color specific operations
                    cmsUInt32Number named_color_count = cmsNamedColorCount(profile);
                } else if (retrieved_class == cmsSigDisplayClass || 
                          retrieved_class == cmsSigInputClass ||
                          retrieved_class == cmsSigOutputClass) {
                    // Standard profile operations
                    if (cmsIsTag(profile, cmsSigRedColorantTag)) {
                        cmsReadTag(profile, cmsSigRedColorantTag);
                    }
                }
                
                cmsCloseProfile(profile);
            }
            
            free(fuzz_profile);
        }
        
        // Test edge cases if we have more data
        if (offset + 4 <= size) {
            uint32_t edge_case = *(uint32_t*)(data + offset) % 10;
            offset += 4;
            
            switch (edge_case) {
                case 0: // Test with corrupted header but valid device class
                    if (size >= 128) {
                        uint8_t* corrupted = malloc(128);
                        memcpy(corrupted, data, 128);
                        // Set valid device class
                        *(uint32_t*)(corrupted + 12) = 0x6D6E7472; // 'mntr'
                        cmsHPROFILE prof = cmsOpenProfileFromMem(corrupted, 128);
                        if (prof) cmsCloseProfile(prof);
                        free(corrupted);
                    }
                    break;
                case 1: // Test byte-swapped device class (endianness issues)
                    {
                        uint32_t swapped = ((fuzz_device_class & 0xFF) << 24) |
                                         (((fuzz_device_class >> 8) & 0xFF) << 16) |
                                         (((fuzz_device_class >> 16) & 0xFF) << 8) |
                                         ((fuzz_device_class >> 24) & 0xFF);
                        size_t prof_size;
                        uint8_t* swap_prof = create_test_profile_with_device_class(swapped, &prof_size);
                        if (swap_prof) {
                            cmsHPROFILE prof = cmsOpenProfileFromMem(swap_prof, (cmsUInt32Number)prof_size);
                            if (prof) cmsCloseProfile(prof);
                            free(swap_prof);
                        }
                    }
                    break;
                case 2: // Test with null bytes in device class
                    {
                        uint32_t null_class = fuzz_device_class & 0x00FFFFFF;
                        size_t prof_size;
                        uint8_t* null_prof = create_test_profile_with_device_class(null_class, &prof_size);
                        if (null_prof) {
                            cmsHPROFILE prof = cmsOpenProfileFromMem(null_prof, (cmsUInt32Number)prof_size);
                            if (prof) cmsCloseProfile(prof);
                            free(null_prof);
                        }
                    }
                    break;
                case 3: // Test high-bit set variations
                    {
                        uint32_t high_bit_class = fuzz_device_class | 0x80000000;
                        size_t prof_size;
                        uint8_t* high_prof = create_test_profile_with_device_class(high_bit_class, &prof_size);
                        if (high_prof) {
                            cmsHPROFILE prof = cmsOpenProfileFromMem(high_prof, (cmsUInt32Number)prof_size);
                            if (prof) cmsCloseProfile(prof);
                            free(high_prof);
                        }
                    }
                    break;
                default:
                    break;
            }
        }
    }
    
    // Test 3: Direct profile parsing with device class in input data
    if (size >= 16) {
        // Try to use input data as profile, modifying device class field
        uint8_t* modified_data = malloc(size);
        if (modified_data) {
            memcpy(modified_data, data, size);
            
            // If data is large enough, modify device class field (offset 12-15)
            if (size >= 16) {
                uint32_t test_device_class = *(uint32_t*)(data);
                modified_data[12] = (test_device_class >> 24) & 0xFF;
                modified_data[13] = (test_device_class >> 16) & 0xFF;
                modified_data[14] = (test_device_class >> 8) & 0xFF;
                modified_data[15] = test_device_class & 0xFF;
                
                cmsHPROFILE profile = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                if (profile) {
                    cmsProfileClassSignature device_class = cmsGetDeviceClass(profile);
                    cmsCloseProfile(profile);
                }
            }
            
            free(modified_data);
        }
    }
    
    cmsDeleteContext(ctx);
    return 0;
}
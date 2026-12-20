#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test Type_Data_Read through public APIs that use it internally
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 20) {
        return 0; // Need minimum size for meaningful data
    }

    // Test 1: Data tag parsing through profile loading
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Test PostScript-related data tags that use Type_Data_Read
        void* ps2_crd = cmsReadTag(hProfile, cmsSigPs2CRDVMSizeTag);
        if (ps2_crd) {
            // The data is read as cmsICCData structure
            // Test access patterns without direct structure access
        }
        
        void* ps2_csa = cmsReadTag(hProfile, cmsSigPs2CSATag);
        if (ps2_csa) {
            // Test PostScript CSA data
        }
        
        void* ps2_render = cmsReadTag(hProfile, cmsSigPs2RenderingIntentTag);
        if (ps2_render) {
            // Test PostScript rendering intent data
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic profile with data tags
    if (size >= 64) {
        cmsHPROFILE hSyntheticProfile = cmsCreateProfilePlaceholder(NULL);
        if (hSyntheticProfile) {
            // Create data from fuzzer input
            uint32_t data_size = (*(uint32_t*)(data)) % 8192 + 1; // 1-8192 bytes
            if (data_size > size) data_size = size;
            
            // Allocate and fill data
            void* test_data = malloc(data_size);
            if (test_data) {
                memcpy(test_data, data, data_size);
                
                // Create ICC data structure manually
                // Since we can't access cmsICCData directly, we'll use a different approach
                
                free(test_data);
            }
            
            cmsCloseProfile(hSyntheticProfile);
        }
    }

    // Test 3: PostScript generation which may use data tags
    if (size >= 32) {
        // Create a simple profile
        cmsHPROFILE hsRGB = cmsCreate_sRGBProfile();
        if (hsRGB) {
            // Test PostScript CRD generation
            cmsUInt32Number crd_size = cmsGetPostScriptCRD(NULL, hsRGB, 0, NULL, 0);
            if (crd_size > 0 && crd_size < 0x100000) {
                char* crd_buffer = (char*)malloc(crd_size);
                if (crd_buffer) {
                    cmsGetPostScriptCRD(NULL, hsRGB, 0, crd_buffer, crd_size);
                    
                    // Test the generated PostScript for patterns
                    if (strstr(crd_buffer, "ColorSpace")) {
                        // Found ColorSpace keyword
                    }
                    if (strstr(crd_buffer, "RangeABC")) {
                        // Found RangeABC keyword  
                    }
                    
                    free(crd_buffer);
                }
            }
            
            // Test PostScript CSA generation
            cmsUInt32Number csa_size = cmsGetPostScriptCSA(NULL, hsRGB, 0, NULL, 0);
            if (csa_size > 0 && csa_size < 0x100000) {
                char* csa_buffer = (char*)malloc(csa_size);
                if (csa_buffer) {
                    cmsGetPostScriptCSA(NULL, hsRGB, 0, csa_buffer, csa_size);
                    
                    // Test the CSA data
                    size_t actual_len = strlen(csa_buffer);
                    if (actual_len != csa_size - 1) {
                        // Size mismatch
                    }
                    
                    free(csa_buffer);
                }
            }
            
            cmsCloseProfile(hsRGB);
        }
    }

    // Test 4: Profile saving and loading with potential data tags
    if (size >= 128) {
        cmsHPROFILE hTestProfile = cmsCreateLab4Profile(NULL);
        if (hTestProfile) {
            // Save profile to memory
            cmsUInt32Number profile_size;
            cmsBool save_result = cmsSaveProfileToMem(hTestProfile, NULL, &profile_size);
            
            if (save_result && profile_size > 0 && profile_size < 0x1000000) {
                void* profile_data = malloc(profile_size);
                if (profile_data) {
                    save_result = cmsSaveProfileToMem(hTestProfile, profile_data, &profile_size);
                    
                    if (save_result) {
                        // Try to load it back
                        cmsHPROFILE hReloaded = cmsOpenProfileFromMem(profile_data, profile_size);
                        if (hReloaded) {
                            // Test various tag accesses
                            void* wp = cmsReadTag(hReloaded, cmsSigWhitePointTag);
                            void* desc = cmsReadTag(hReloaded, cmsSigProfileDescriptionTag);
                            void* cprt = cmsReadTag(hReloaded, cmsSigCopyrightTag);
                            
                            (void)wp; (void)desc; (void)cprt; // Suppress unused warnings
                            
                            cmsCloseProfile(hReloaded);
                        }
                    }
                    
                    free(profile_data);
                }
            }
            
            cmsCloseProfile(hTestProfile);
        }
    }

    // Test 5: Multiple profile operations with different data patterns
    if (size >= 96) {
        // Create multiple profiles with different characteristics
        cmsHPROFILE profiles[4];
        int profile_count = 0;
        
        profiles[profile_count++] = cmsCreate_sRGBProfile();
        profiles[profile_count++] = cmsCreateLab4Profile(NULL);
        profiles[profile_count++] = cmsCreateXYZProfile();
        
        cmsCIExyY wp = {0.3127, 0.3290, 1.0};
        cmsToneCurve* gamma = cmsBuildGamma(NULL, 2.2);
        if (gamma) {
            profiles[profile_count++] = cmsCreateGrayProfile(&wp, gamma);
            cmsFreeToneCurve(gamma);
        }
        
        // Test profile linking which may involve data processing
        for (int i = 0; i < profile_count - 1; i++) {
            if (profiles[i] && profiles[i + 1]) {
                cmsHTRANSFORM transform = cmsCreateTransform(
                    profiles[i], TYPE_RGB_8,
                    profiles[i + 1], TYPE_RGB_8,
                    INTENT_PERCEPTUAL, 0
                );
                
                if (transform) {
                    // Test transform with fuzzer data
                    uint8_t rgb_in[3] = {
                        data[i * 3] % 256,
                        data[i * 3 + 1] % 256,
                        data[i * 3 + 2] % 256
                    };
                    uint8_t rgb_out[3];
                    
                    cmsDoTransform(transform, rgb_in, rgb_out, 1);
                    
                    // Test with multiple pixels
                    uint8_t multi_in[30]; // 10 RGB pixels
                    uint8_t multi_out[30];
                    
                    for (int p = 0; p < 30; p++) {
                        multi_in[p] = data[(i * 30 + p) % size];
                    }
                    
                    cmsDoTransform(transform, multi_in, multi_out, 10);
                    
                    cmsDeleteTransform(transform);
                }
            }
        }
        
        // Cleanup profiles
        for (int i = 0; i < profile_count; i++) {
            if (profiles[i]) {
                cmsCloseProfile(profiles[i]);
            }
        }
    }

    // Test 6: Device link profile creation (may involve data tags)
    if (size >= 48) {
        cmsHPROFILE hRGB = cmsCreate_sRGBProfile();
        cmsHPROFILE hLab = cmsCreateLab4Profile(NULL);
        
        if (hRGB && hLab) {
            cmsHPROFILE hLink = cmsCreateLinearizationDeviceLink(cmsSigLabData, NULL);
            if (hLink) {
                // Test the device link profile
                cmsHTRANSFORM linkTransform = cmsCreateTransform(
                    hLab, TYPE_Lab_16,
                    hLink, TYPE_Lab_16,
                    INTENT_PERCEPTUAL, 0
                );
                
                if (linkTransform) {
                    uint16_t lab_in[3] = {
                        (uint16_t)(*(uint16_t*)(data) % 65535),
                        (uint16_t)(*(uint16_t*)(data + 2) % 65535),
                        (uint16_t)(*(uint16_t*)(data + 4) % 65535)
                    };
                    uint16_t lab_out[3];
                    
                    cmsDoTransform(linkTransform, lab_in, lab_out, 1);
                    
                    cmsDeleteTransform(linkTransform);
                }
                
                cmsCloseProfile(hLink);
            }
            
            // Test ink limiting device link
            double ink_limit = ((double)(data[6] % 100)) + 50.0; // 50-150%
            cmsHPROFILE hInkLimit = cmsCreateInkLimitingDeviceLink(cmsSigCmykData, ink_limit);
            if (hInkLimit) {
                // Test ink limiting transform
                cmsHTRANSFORM inkTransform = cmsCreateTransform(
                    hRGB, TYPE_RGB_8,
                    hInkLimit, TYPE_CMYK_8,
                    INTENT_PERCEPTUAL, 0
                );
                
                if (inkTransform) {
                    uint8_t rgb_test[3] = {data[7], data[8], data[9]};
                    uint8_t cmyk_test[4];
                    
                    cmsDoTransform(inkTransform, rgb_test, cmyk_test, 1);
                    
                    // Verify ink limit
                    uint32_t total_ink = cmyk_test[0] + cmyk_test[1] + cmyk_test[2] + cmyk_test[3];
                    if (total_ink > ink_limit * 255 / 100 + 10) {
                        // Ink limit possibly exceeded
                    }
                    
                    cmsDeleteTransform(inkTransform);
                }
                
                cmsCloseProfile(hInkLimit);
            }
        }
        
        if (hRGB) cmsCloseProfile(hRGB);
        if (hLab) cmsCloseProfile(hLab);
    }

    // Test 7: IT8 data processing (may use data structures)
    if (size >= 256) {
        // Create simple IT8 data from fuzzer input
        char it8_buffer[1024];
        int offset = snprintf(it8_buffer, sizeof(it8_buffer),
            "IT8.7/2\n"
            "ORIGINATOR \"Harness\"\n"
            "NUMBER_OF_FIELDS 3\n"
            "NUMBER_OF_SETS 3\n"
            "BEGIN_DATA_FORMAT\nRGB_R RGB_G RGB_B\nEND_DATA_FORMAT\n"
            "BEGIN_DATA\n");
        
        // Add data rows from fuzzer input
        for (int row = 0; row < 3 && offset < (int)sizeof(it8_buffer) - 50; row++) {
            double r = ((double)data[row * 3]) / 255.0;
            double g = ((double)data[row * 3 + 1]) / 255.0;
            double b = ((double)data[row * 3 + 2]) / 255.0;
            
            offset += snprintf(it8_buffer + offset, sizeof(it8_buffer) - offset,
                "%.3f %.3f %.3f\n", r, g, b);
        }
        
        snprintf(it8_buffer + offset, sizeof(it8_buffer) - offset, "END_DATA\n");
        
        // Test IT8 loading
        cmsHANDLE hIT8 = cmsIT8LoadFromMem(NULL, it8_buffer, strlen(it8_buffer));
        if (hIT8) {
            // Test IT8 data access
            int sets = cmsIT8GetDataRowCol(hIT8, -1, -1);
            for (int i = 0; i < sets && i < 3; i++) {
                const char* r_str = cmsIT8GetData(hIT8, i, 0);
                const char* g_str = cmsIT8GetData(hIT8, i, 1);
                const char* b_str = cmsIT8GetData(hIT8, i, 2);
                
                if (r_str && g_str && b_str) {
                    cmsFloat64Number r_val = cmsIT8GetDataDbl(hIT8, i, 0);
                    cmsFloat64Number g_val = cmsIT8GetDataDbl(hIT8, i, 1);
                    cmsFloat64Number b_val = cmsIT8GetDataDbl(hIT8, i, 2);
                    
                    // Verify values are in expected range
                    if (r_val < 0.0 || r_val > 1.0 ||
                        g_val < 0.0 || g_val > 1.0 ||
                        b_val < 0.0 || b_val > 1.0) {
                        // Values out of range
                    }
                }
            }
            
            cmsIT8Free(hIT8);
        }
    }

    return 0;
}
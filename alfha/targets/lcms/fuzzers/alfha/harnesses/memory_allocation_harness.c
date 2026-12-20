#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test _cmsCalloc for integer overflow vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) {
        return 0;
    }

    // Test 1: Direct memory allocation stress testing
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Force memory allocations by reading all tags
        cmsInt32Number i, n;
        cmsTagSignature sig;
        
        n = cmsGetTagCount(hProfile);
        for (i = 0; i < n && i < 50; i++) { // Limit iterations
            sig = cmsGetTagSignature(hProfile, i);
            void* tagData = cmsReadTag(hProfile, sig);
            // Reading tags triggers various memory allocations via _cmsCalloc
        }
        
        // Test large profile info requests (triggers _cmsMalloc)
        wchar_t* text;
        cmsInt32Number len;
        cmsContext id = NULL;
        
        len = cmsGetProfileInfo(hProfile, cmsInfoDescription, "en", "US", NULL, 0);
        if (len > 0 && len < 0x10000) { // Reasonable size check
            text = (wchar_t*)_cmsMalloc(id, len);
            if (text != NULL) {
                cmsGetProfileInfo(hProfile, cmsInfoDescription, "en", "US", text, len);
                _cmsFree(id, text);
            }
        }
        
        // Test PostScript generation which allocates large buffers
        cmsUInt32Number psSize = cmsGetPostScriptCSA(NULL, hProfile, 0, 0, NULL, 0);
        if (psSize > 0 && psSize < 0x100000) { // Reasonable size check
            char* psBuffer = (char*)_cmsMalloc(NULL, psSize);
            if (psBuffer) {
                cmsGetPostScriptCSA(NULL, hProfile, 0, 0, psBuffer, psSize);
                _cmsFree(NULL, psBuffer);
            }
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic data to trigger allocation edge cases
    if (size >= 256) {
        uint8_t *modified_data = malloc(size);
        if (modified_data) {
            memcpy(modified_data, data, size);
            
            // Test with manipulated tag table to trigger large allocations
            if (size >= 132) {
                // Modify tag count (bytes 128-131)
                modified_data[128] = 0x00;
                modified_data[129] = 0x00;
                modified_data[130] = 0x00;
                modified_data[131] = 0x10; // 16 tags - reasonable number
                
                cmsHPROFILE hMod1 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                if (hMod1) cmsCloseProfile(hMod1);
                
                // Test with maximum reasonable tag count
                modified_data[128] = 0x00;
                modified_data[129] = 0x00;
                modified_data[130] = 0x00;
                modified_data[131] = 0xFF; // 255 tags - large but not overflow
                
                cmsHPROFILE hMod2 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                if (hMod2) cmsCloseProfile(hMod2);
            }
            
            // Look for and modify tag entries to test size-based allocations
            for (size_t i = 132; i < size - 12; i += 12) { // Tag entries are 12 bytes each
                if (i + 12 <= size) {
                    // Modify tag data size (bytes 8-11 of tag entry)
                    uint32_t original_size = (modified_data[i+8] << 24) |
                                           (modified_data[i+9] << 16) |
                                           (modified_data[i+10] << 8) |
                                           modified_data[i+11];
                    
                    // Test with moderate size increase
                    modified_data[i+8] = 0x00;
                    modified_data[i+9] = 0x01;
                    modified_data[i+10] = 0x00;
                    modified_data[i+11] = 0x00; // 64KB
                    
                    cmsHPROFILE hMod3 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                    if (hMod3) cmsCloseProfile(hMod3);
                    
                    // Restore original size
                    modified_data[i+8] = (original_size >> 24) & 0xFF;
                    modified_data[i+9] = (original_size >> 16) & 0xFF;
                    modified_data[i+10] = (original_size >> 8) & 0xFF;
                    modified_data[i+11] = original_size & 0xFF;
                }
            }
            
            free(modified_data);
        }
    }

    // Test 3: Test transform creation which heavily uses memory allocation
    if (size >= 128) {
        cmsHPROFILE hProfile1 = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
        if (hProfile1) {
            // Create a simple sRGB profile for transformation
            cmsHPROFILE hsRGB = cmsCreate_sRGBProfile();
            if (hsRGB) {
                // Test various color space combinations
                cmsColorSpaceSignature cs = cmsGetColorSpace(hProfile1);
                
                if (cs == cmsSigRgbData || cs == cmsSigCmykData || cs == cmsSigLabData || cs == cmsSigXYZData) {
                    // Create transform - this allocates significant memory
                    cmsHTRANSFORM hTransform = cmsCreateTransform(
                        hProfile1, TYPE_RGB_8,
                        hsRGB, TYPE_RGB_8,
                        INTENT_PERCEPTUAL,
                        0);
                    
                    if (hTransform) {
                        // Test transform with some data
                        uint8_t input[3] = {128, 128, 128};
                        uint8_t output[3];
                        cmsDoTransform(hTransform, input, output, 1);
                        cmsDeleteTransform(hTransform);
                    }
                    
                    // Test multiprofile transform which allocates more memory
                    cmsHPROFILE profiles[3] = {hProfile1, hsRGB, NULL};
                    cmsHTRANSFORM hMultiTransform = cmsCreateMultiprofileTransform(
                        profiles, 2,
                        TYPE_RGB_8, TYPE_RGB_8,
                        INTENT_PERCEPTUAL, 0);
                    
                    if (hMultiTransform) {
                        uint8_t input[3] = {64, 128, 192};
                        uint8_t output[3];
                        cmsDoTransform(hMultiTransform, input, output, 1);
                        cmsDeleteTransform(hMultiTransform);
                    }
                }
                
                cmsCloseProfile(hsRGB);
            }
            cmsCloseProfile(hProfile1);
        }
    }

    return 0;
}
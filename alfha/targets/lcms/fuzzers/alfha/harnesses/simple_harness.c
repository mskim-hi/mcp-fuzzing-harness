#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Simple harness that focuses on basic profile parsing - less dependencies
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128) {
        return 0;
    }

    // Test basic profile opening and tag reading
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Read basic header information
        cmsFloat64Number version = cmsGetProfileVersion(hProfile);
        cmsColorSpaceSignature colorSpace = cmsGetColorSpace(hProfile);
        cmsColorSpaceSignature pcs = cmsGetPCS(hProfile);
        cmsProfileClassSignature deviceClass = cmsGetDeviceClass(hProfile);
        
        // Get tag count and read some tags
        cmsInt32Number tagCount = cmsGetTagCount(hProfile);
        for (cmsInt32Number i = 0; i < tagCount && i < 20; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            if (sig != 0) {
                // Try to read the tag
                void* tagData = cmsReadTag(hProfile, sig);
                // tagData is automatically freed when profile is closed
            }
        }
        
        // Test profile info retrieval
        wchar_t* text;
        cmsInt32Number len = cmsGetProfileInfo(hProfile, cmsInfoDescription, "en", "US", NULL, 0);
        if (len > 0 && len < 0x1000) {
            text = (wchar_t*)malloc(len);
            if (text) {
                cmsGetProfileInfo(hProfile, cmsInfoDescription, "en", "US", text, len);
                free(text);
            }
        }
        
        // Test transform creation if possible
        cmsHPROFILE hsRGB = cmsCreate_sRGBProfile();
        if (hsRGB) {
            if (colorSpace == cmsSigRgbData) {
                cmsHTRANSFORM hTransform = cmsCreateTransform(
                    hProfile, TYPE_RGB_8,
                    hsRGB, TYPE_RGB_8,
                    INTENT_PERCEPTUAL, 0);
                
                if (hTransform) {
                    // Test the transform
                    uint8_t input[3] = {128, 128, 128};
                    uint8_t output[3];
                    cmsDoTransform(hTransform, input, output, 1);
                    cmsDeleteTransform(hTransform);
                }
            }
            cmsCloseProfile(hsRGB);
        }
        
        // Use variables to avoid warnings
        (void)version; (void)colorSpace; (void)pcs; (void)deviceClass;
        
        cmsCloseProfile(hProfile);
    }

    return 0;
}
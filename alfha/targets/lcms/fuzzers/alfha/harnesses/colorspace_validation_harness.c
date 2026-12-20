#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <lcms2.h>

// External function that we want to test (declared as extern since it's static)
extern cmsBool GetXFormColorSpaces(cmsUInt32Number nProfiles, cmsHPROFILE hProfiles[], 
                                   cmsColorSpaceSignature* Input, cmsColorSpaceSignature* Output);

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 16) return 0;
    
    cmsContext ctx = cmsCreateContext(NULL, NULL);
    if (!ctx) return 0;
    
    // We'll create profiles and test type confusion scenarios
    cmsHPROFILE profiles[32];
    memset(profiles, 0, sizeof(profiles));
    int profile_count = 0;
    
    size_t offset = 0;
    uint32_t num_profiles = *(uint32_t*)(data + offset) % 16 + 1; // 1-16 profiles
    offset += 4;
    
    // Create various profile types based on input data
    for (uint32_t i = 0; i < num_profiles && i < 32 && offset + 8 <= size; i++) {
        uint32_t profile_type = *(uint32_t*)(data + offset) % 8;
        uint32_t colorspace_data = *(uint32_t*)(data + offset + 4);
        offset += 8;
        
        cmsHPROFILE profile = NULL;
        
        switch (profile_type) {
            case 0: // sRGB profile
                profile = cmsCreate_sRGBProfile();
                break;
            case 1: // Lab profile  
                profile = cmsCreateLab4Profile(NULL);
                break;
            case 2: // XYZ profile
                profile = cmsCreateXYZProfile();
                break;
            case 3: // Gray profile
                {
                    cmsToneCurve* gamma = cmsBuildGamma(ctx, 2.2);
                    if (gamma) {
                        profile = cmsCreateGrayProfile(cmsD50_whitePoint(), gamma);
                        cmsFreeToneCurve(gamma);
                    }
                }
                break;
            case 4: // CMYK profile
                profile = cmsCreateInkLimitingDeviceLink(cmsSigCmykData, 100.0);
                break;
            case 5: // Named color profile
                {
                    cmsNAMEDCOLORLIST* nc = cmsAllocNamedColorList(ctx, 10, 4, "Test", "Test");
                    if (nc) {
                        profile = cmsCreateNamedColorDeviceLinkTHR(ctx, nc, 0, 0);
                        cmsFreeNamedColorList(nc);
                    }
                }
                break;
            case 6: // Device link profile
                profile = cmsCreateInkLimitingDeviceLink(cmsSigRgbData, 95.0);
                break;
            case 7: // Try to create from fuzz data (may fail)
                if (offset + 128 <= size) {
                    profile = cmsOpenProfileFromMem(data + offset, 128);
                    offset += 128;
                }
                break;
        }
        
        if (profile) {
            profiles[profile_count++] = profile;
            
            // Test individual profile properties that GetXFormColorSpaces uses
            cmsColorSpaceSignature colorSpace = cmsGetColorSpace(profile);
            cmsColorSpaceSignature pcs = cmsGetPCS(profile);
            cmsProfileClassSignature deviceClass = cmsGetDeviceClass(profile);
            
            // Corrupt profile signatures if we have more data
            if (offset < size) {
                uint8_t corruption_type = data[offset++] % 4;
                switch (corruption_type) {
                    case 0: // Test with invalid color space
                        // Note: We can't directly corrupt the profile, but we can test edge cases
                        break;
                    case 1: // Test device class edge cases
                        break;
                    case 2: // Test PCS edge cases
                        break;
                    case 3: // Test colorspace edge cases
                        break;
                }
            }
        }
    }
    
    if (profile_count == 0) {
        // Create at least one valid profile
        profiles[0] = cmsCreate_sRGBProfile();
        profile_count = 1;
    }
    
    // Now test GetXFormColorSpaces with various scenarios
    cmsColorSpaceSignature input_cs, output_cs;
    
    // Test 1: Normal case
    cmsBool result = GetXFormColorSpaces(profile_count, profiles, &input_cs, &output_cs);
    
    // Test 2: Edge cases with profile array
    if (profile_count > 1) {
        // Test with NULL in the middle of array
        cmsHPROFILE saved_profile = profiles[profile_count / 2];
        profiles[profile_count / 2] = NULL;
        GetXFormColorSpaces(profile_count, profiles, &input_cs, &output_cs);
        profiles[profile_count / 2] = saved_profile;
        
        // Test with partial array
        GetXFormColorSpaces(profile_count / 2, profiles, &input_cs, &output_cs);
    }
    
    // Test 3: Boundary conditions
    GetXFormColorSpaces(0, profiles, &input_cs, &output_cs); // Should return FALSE
    GetXFormColorSpaces(1, profiles, &input_cs, &output_cs);
    
    // Test 4: NULL array
    GetXFormColorSpaces(profile_count, NULL, &input_cs, &output_cs);
    
    // Test 5: NULL output parameters (potential crash)
    GetXFormColorSpaces(profile_count, profiles, NULL, &output_cs);
    GetXFormColorSpaces(profile_count, profiles, &input_cs, NULL);
    GetXFormColorSpaces(profile_count, profiles, NULL, NULL);
    
    // Test 6: Very large profile count
    GetXFormColorSpaces(0xFFFFFFFF, profiles, &input_cs, &output_cs);
    GetXFormColorSpaces(0x80000000, profiles, &input_cs, &output_cs);
    
    // Test 7: Mixed profile types to trigger type confusion
    if (profile_count >= 2) {
        // Swap profiles to create unusual combinations
        for (int i = 0; i < profile_count - 1; i += 2) {
            cmsHPROFILE temp = profiles[i];
            profiles[i] = profiles[i + 1];
            profiles[i + 1] = temp;
            
            GetXFormColorSpaces(profile_count, profiles, &input_cs, &output_cs);
            
            // Restore
            temp = profiles[i];
            profiles[i] = profiles[i + 1];
            profiles[i + 1] = temp;
        }
    }
    
    // Test 8: Create transform to test actual colorspace compatibility
    if (result && profile_count >= 2) {
        cmsHTRANSFORM transform = cmsCreateTransform(profiles[0], TYPE_RGB_8, 
                                                     profiles[profile_count - 1], TYPE_RGB_8,
                                                     INTENT_PERCEPTUAL, 0);
        if (transform) {
            uint8_t input_pixel[3] = {128, 128, 128};
            uint8_t output_pixel[3];
            cmsDoTransform(transform, input_pixel, output_pixel, 1);
            cmsDeleteTransform(transform);
        }
    }
    
    // Test 9: Stress test with rapid profile changes
    for (int iterations = 0; iterations < 10 && offset < size; iterations++) {
        if (profile_count > 2 && offset < size) {
            uint8_t swap_idx = data[offset++] % profile_count;
            // Temporary replacement with different profile type
            cmsHPROFILE temp_profile = cmsCreateLab4Profile(NULL);
            cmsHPROFILE original = profiles[swap_idx];
            profiles[swap_idx] = temp_profile;
            
            GetXFormColorSpaces(profile_count, profiles, &input_cs, &output_cs);
            
            profiles[swap_idx] = original;
            if (temp_profile) cmsCloseProfile(temp_profile);
        }
    }
    
    // Cleanup
    for (int i = 0; i < profile_count; i++) {
        if (profiles[i]) {
            cmsCloseProfile(profiles[i]);
        }
    }
    
    cmsDeleteContext(ctx);
    return 0;
}
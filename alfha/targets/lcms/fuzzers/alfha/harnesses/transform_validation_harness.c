#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test cmsCreateExtendedTransform and cmsCreateMultiprofileTransform for parameter validation vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 32) {
        return 0;
    }

    // Test 1: Basic extended transform creation with fuzzing parameters
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        cmsHPROFILE hsRGB = cmsCreate_sRGBProfile();
        cmsHPROFILE hLab = cmsCreateLab4Profile(NULL);
        
        if (hsRGB && hLab) {
            // Extract parameters from fuzz data
            cmsUInt32Number dwInputFormat = TYPE_RGB_8;
            cmsUInt32Number dwOutputFormat = TYPE_RGB_8;
            cmsUInt32Number dwIntent = data[0] % 16; // 0-15 (valid intents are 0-3)
            cmsUInt32Number dwFlags = (data[1] << 24) | (data[2] << 16) | (data[3] << 8) | data[4];
            
            // Test extended transforms with various combinations
            cmsColorSpaceSignature inputCS = cmsGetColorSpace(hProfile);
            cmsColorSpaceSignature outputCS = cmsSigRgbData;
            
            // Determine appropriate formats based on color space
            if (inputCS == cmsSigRgbData) {
                dwInputFormat = TYPE_RGB_8;
            } else if (inputCS == cmsSigCmykData) {
                dwInputFormat = TYPE_CMYK_8;
            } else if (inputCS == cmsSigLabData) {
                dwInputFormat = TYPE_Lab_8;
            } else if (inputCS == cmsSigXYZData) {
                dwInputFormat = TYPE_XYZ_16;
            } else {
                dwInputFormat = TYPE_RGB_8; // Fallback
            }
            
            // Test 1: Basic extended transform
            cmsHTRANSFORM hTransform1 = cmsCreateExtendedTransform(
                NULL, // Context
                1,    // Number of profiles
                &hProfile,
                NULL, // BPC array
                &dwIntent,
                &dwInputFormat,
                &dwOutputFormat,
                &outputCS,
                dwFlags
            );
            
            if (hTransform1) {
                // Test the transform with some data
                uint8_t input[16] = {0};
                uint8_t output[16] = {0};
                
                // Use fuzz data as input
                for (int i = 0; i < 16 && i < size; i++) {
                    input[i] = data[i % size];
                }
                
                cmsDoTransform(hTransform1, input, output, 1);
                cmsDeleteTransform(hTransform1);
            }
            
            // Test 2: Extended transform with multiple profiles
            if (size >= 64) {
                cmsHPROFILE profiles[3] = {hProfile, hsRGB, hLab};
                cmsUInt32Number intents[3] = {dwIntent, dwIntent, dwIntent};
                cmsUInt32Number inputFormats[3] = {dwInputFormat, TYPE_RGB_8, TYPE_Lab_8};
                cmsUInt32Number outputFormats[3] = {TYPE_RGB_8, TYPE_Lab_8, TYPE_RGB_8};
                cmsColorSpaceSignature outputCSArray[3] = {cmsSigRgbData, cmsSigLabData, cmsSigRgbData};
                cmsBool bpc[3] = {FALSE, FALSE, FALSE};
                
                // Extract BPC values from fuzz data
                for (int i = 0; i < 3 && i < size; i++) {
                    bpc[i] = (data[i + 8] & 1) ? TRUE : FALSE;
                }
                
                cmsHTRANSFORM hTransform2 = cmsCreateExtendedTransform(
                    NULL,
                    3,
                    profiles,
                    bpc,
                    intents,
                    inputFormats,
                    outputFormats,
                    outputCSArray,
                    dwFlags
                );
                
                if (hTransform2) {
                    uint8_t input[16] = {0};
                    uint8_t output[16] = {0};
                    
                    for (int i = 0; i < 16 && i + 16 < size; i++) {
                        input[i] = data[i + 16];
                    }
                    
                    cmsDoTransform(hTransform2, input, output, 1);
                    cmsDeleteTransform(hTransform2);
                }
            }
            
            // Test 3: Transform with extreme parameters
            cmsUInt32Number extremeFormats[] = {
                TYPE_GRAY_8, TYPE_GRAY_16, TYPE_GRAYA_8, TYPE_GRAYA_16,
                TYPE_RGB_8, TYPE_RGB_16, TYPE_RGBA_8, TYPE_RGBA_16,
                TYPE_ARGB_8, TYPE_ARGB_16, TYPE_BGR_8, TYPE_BGR_16,
                TYPE_CMYK_8, TYPE_CMYK_16, TYPE_CMYKA_8, TYPE_CMYKA_16,
                TYPE_Lab_8, TYPE_Lab_16, TYPE_ALab_8, TYPE_ALab_16,
                TYPE_XYZ_16, TYPE_XYZ_DBL, TYPE_Lab_DBL, TYPE_GRAY_DBL,
                TYPE_RGB_DBL, TYPE_CMYK_DBL
            };
            
            size_t numFormats = sizeof(extremeFormats) / sizeof(extremeFormats[0]);
            
            for (size_t i = 0; i < 5 && i < numFormats; i++) { // Test subset
                cmsUInt32Number inFormat = extremeFormats[data[i] % numFormats];
                cmsUInt32Number outFormat = extremeFormats[data[i + 8] % numFormats];
                
                cmsHTRANSFORM hTransform3 = cmsCreateExtendedTransform(
                    NULL, 1, &hsRGB, NULL, &dwIntent, &inFormat, &outFormat, &outputCS, 0
                );
                
                if (hTransform3) {
                    cmsDeleteTransform(hTransform3);
                }
            }
            
            // Test 4: Invalid parameter combinations
            cmsUInt32Number invalidIntent = 0xFFFFFFFF;
            cmsHTRANSFORM hInvalid1 = cmsCreateExtendedTransform(
                NULL, 1, &hsRGB, NULL, &invalidIntent, &dwInputFormat, &dwOutputFormat, &outputCS, 0
            );
            if (hInvalid1) cmsDeleteTransform(hInvalid1);
            
            // Zero profiles
            cmsHTRANSFORM hInvalid2 = cmsCreateExtendedTransform(
                NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL, 0
            );
            if (hInvalid2) cmsDeleteTransform(hInvalid2);
            
            // Huge number of profiles
            cmsUInt32Number hugeCount = data[16] << 24 | data[17] << 16 | data[18] << 8 | data[19];
            cmsHTRANSFORM hInvalid3 = cmsCreateExtendedTransform(
                NULL, hugeCount, &hsRGB, NULL, &dwIntent, &dwInputFormat, &dwOutputFormat, &outputCS, 0
            );
            if (hInvalid3) cmsDeleteTransform(hInvalid3);
        }
        
        if (hsRGB) cmsCloseProfile(hsRGB);
        if (hLab) cmsCloseProfile(hLab);
        cmsCloseProfile(hProfile);
    }

    // Test 5: Multiprofile transform testing
    if (size >= 48) {
        // Create multiple test profiles
        cmsHPROFILE hsRGB = cmsCreate_sRGBProfile();
        cmsHPROFILE hLab = cmsCreateLab4Profile(NULL);
        cmsHPROFILE hXYZ = cmsCreateXYZProfile();
        
        if (hsRGB && hLab && hXYZ) {
            // Test 1: Basic multiprofile transform
            cmsHPROFILE profiles2[2] = {hsRGB, hLab};
            cmsUInt32Number dwIntent = data[0] % 4; // Valid intents 0-3
            cmsUInt32Number dwFlags = (data[1] << 8) | data[2];
            
            cmsHTRANSFORM hMulti1 = cmsCreateMultiprofileTransform(
                profiles2, 2,
                TYPE_RGB_8, TYPE_Lab_8,
                dwIntent, dwFlags
            );
            
            if (hMulti1) {
                uint8_t input[3] = {data[3], data[4], data[5]};
                uint8_t output[3];
                cmsDoTransform(hMulti1, input, output, 1);
                cmsDeleteTransform(hMulti1);
            }
            
            // Test 2: Three-profile chain
            cmsHPROFILE profiles3[3] = {hsRGB, hXYZ, hLab};
            cmsHTRANSFORM hMulti2 = cmsCreateMultiprofileTransform(
                profiles3, 3,
                TYPE_RGB_8, TYPE_Lab_8,
                dwIntent, dwFlags
            );
            
            if (hMulti2) {
                uint8_t input[3] = {data[6], data[7], data[8]};
                uint8_t output[3];
                cmsDoTransform(hMulti2, input, output, 1);
                cmsDeleteTransform(hMulti2);
            }
            
            // Test 3: Large profile chain
            cmsHPROFILE largeChain[8];
            int numProfiles = (data[9] % 8) + 1; // 1-8 profiles
            
            for (int i = 0; i < numProfiles; i++) {
                if (i % 3 == 0) largeChain[i] = hsRGB;
                else if (i % 3 == 1) largeChain[i] = hLab;
                else largeChain[i] = hXYZ;
            }
            
            cmsHTRANSFORM hMulti3 = cmsCreateMultiprofileTransform(
                largeChain, numProfiles,
                TYPE_RGB_8, TYPE_RGB_8,
                dwIntent, dwFlags
            );
            
            if (hMulti3) {
                uint8_t input[3] = {data[10], data[11], data[12]};
                uint8_t output[3];
                cmsDoTransform(hMulti3, input, output, 1);
                cmsDeleteTransform(hMulti3);
            }
            
            // Test 4: Invalid multiprofile parameters
            // NULL profiles
            cmsHTRANSFORM hInvalid4 = cmsCreateMultiprofileTransform(
                NULL, 2, TYPE_RGB_8, TYPE_Lab_8, dwIntent, dwFlags
            );
            if (hInvalid4) cmsDeleteTransform(hInvalid4);
            
            // Zero profiles
            cmsHTRANSFORM hInvalid5 = cmsCreateMultiprofileTransform(
                profiles2, 0, TYPE_RGB_8, TYPE_Lab_8, dwIntent, dwFlags
            );
            if (hInvalid5) cmsDeleteTransform(hInvalid5);
            
            // Huge profile count
            cmsUInt32Number hugeCount = data[13] << 16 | data[14] << 8 | data[15];
            cmsHTRANSFORM hInvalid6 = cmsCreateMultiprofileTransform(
                profiles2, hugeCount, TYPE_RGB_8, TYPE_Lab_8, dwIntent, dwFlags
            );
            if (hInvalid6) cmsDeleteTransform(hInvalid6);
            
            // Test 5: Mismatched color spaces
            if (size >= 64) {
                // Try to create transforms with incompatible profiles
                cmsHPROFILE mismatch[2] = {hsRGB, hLab}; // RGB -> Lab
                
                // Test various format mismatches
                cmsUInt32Number formats[][2] = {
                    {TYPE_CMYK_8, TYPE_RGB_8},    // CMYK input to RGB profile
                    {TYPE_RGB_16, TYPE_GRAY_8},   // RGB input to different output
                    {TYPE_Lab_DBL, TYPE_CMYK_16}, // Lab input to different output
                    {TYPE_XYZ_16, TYPE_RGBA_8}    // XYZ input to different output
                };
                
                for (int i = 0; i < 4; i++) {
                    cmsHTRANSFORM hMismatch = cmsCreateMultiprofileTransform(
                        mismatch, 2,
                        formats[i][0], formats[i][1],
                        dwIntent, dwFlags
                    );
                    if (hMismatch) cmsDeleteTransform(hMismatch);
                }
            }
            
            // Test 6: Extreme flags
            if (size >= 32) {
                cmsUInt32Number extremeFlags[] = {
                    0xFFFFFFFF,                    // All flags set
                    cmsFLAGS_NOCACHE,              // No cache
                    cmsFLAGS_NOOPTIMIZE,           // No optimize
                    cmsFLAGS_NULLTRANSFORM,        // Null transform
                    cmsFLAGS_GAMUTCHECK,           // Gamut check
                    cmsFLAGS_BLACKPOINTCOMPENSATION, // BPC
                    cmsFLAGS_NOWHITEONWHITEFIXUP,  // No white fixup
                    cmsFLAGS_HIGHRESPRECALC        // High res precalc
                };
                
                for (int i = 0; i < 8 && i < size - 32; i++) {
                    cmsHTRANSFORM hFlags = cmsCreateMultiprofileTransform(
                        profiles2, 2,
                        TYPE_RGB_8, TYPE_Lab_8,
                        dwIntent, extremeFlags[i]
                    );
                    if (hFlags) {
                        // Test with this flag combination
                        uint8_t input[3] = {data[i + 16], data[i + 17], data[i + 18]};
                        uint8_t output[3];
                        cmsDoTransform(hFlags, input, output, 1);
                        cmsDeleteTransform(hFlags);
                    }
                }
            }
        }
        
        if (hsRGB) cmsCloseProfile(hsRGB);
        if (hLab) cmsCloseProfile(hLab);
        if (hXYZ) cmsCloseProfile(hXYZ);
    }

    // Test 6: Profile from fuzz data with transform creation
    if (size >= 128) {
        cmsHPROFILE hFuzzProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
        if (hFuzzProfile) {
            cmsHPROFILE hsRGB = cmsCreate_sRGBProfile();
            if (hsRGB) {
                cmsColorSpaceSignature fuzzCS = cmsGetColorSpace(hFuzzProfile);
                cmsUInt32Number inputFormat = TYPE_RGB_8;
                
                // Determine format from color space
                switch (fuzzCS) {
                    case cmsSigRgbData: inputFormat = TYPE_RGB_8; break;
                    case cmsSigCmykData: inputFormat = TYPE_CMYK_8; break;
                    case cmsSigLabData: inputFormat = TYPE_Lab_8; break;
                    case cmsSigXYZData: inputFormat = TYPE_XYZ_16; break;
                    case cmsSigGrayData: inputFormat = TYPE_GRAY_8; break;
                    default: inputFormat = TYPE_RGB_8; break;
                }
                
                // Try both extended and multiprofile with fuzzed profile
                cmsHTRANSFORM hFuzzTrans1 = cmsCreateTransform(
                    hFuzzProfile, inputFormat,
                    hsRGB, TYPE_RGB_8,
                    INTENT_PERCEPTUAL, 0
                );
                
                if (hFuzzTrans1) {
                    uint8_t input[16] = {0};
                    uint8_t output[16] = {0};
                    
                    // Use part of fuzz data as transform input
                    size_t channels = T_CHANNELS(inputFormat);
                    if (channels <= 16) {
                        for (size_t i = 0; i < channels && i < size; i++) {
                            input[i] = data[i % size];
                        }
                        cmsDoTransform(hFuzzTrans1, input, output, 1);
                    }
                    
                    cmsDeleteTransform(hFuzzTrans1);
                }
                
                // Test multiprofile with fuzzed profile
                cmsHPROFILE fuzzChain[2] = {hFuzzProfile, hsRGB};
                cmsHTRANSFORM hFuzzTrans2 = cmsCreateMultiprofileTransform(
                    fuzzChain, 2,
                    inputFormat, TYPE_RGB_8,
                    INTENT_PERCEPTUAL, 0
                );
                
                if (hFuzzTrans2) {
                    uint8_t input[16] = {0};
                    uint8_t output[16] = {0};
                    
                    size_t channels = T_CHANNELS(inputFormat);
                    if (channels <= 16) {
                        for (size_t i = 0; i < channels && i < size; i++) {
                            input[i] = data[(i + 32) % size];
                        }
                        cmsDoTransform(hFuzzTrans2, input, output, 1);
                    }
                    
                    cmsDeleteTransform(hFuzzTrans2);
                }
                
                cmsCloseProfile(hsRGB);
            }
            cmsCloseProfile(hFuzzProfile);
        }
    }

    return 0;
}
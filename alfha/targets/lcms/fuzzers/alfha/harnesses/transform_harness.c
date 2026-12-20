#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test cmsCreateExtendedTransform and cmsCreateMultiprofileTransform for parameter validation vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Create transforms using input profile data
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        cmsColorSpaceSignature inputCS = cmsGetColorSpace(hProfile);
        cmsColorSpaceSignature pcs = cmsGetPCS(hProfile);
        
        // Create a standard sRGB profile for testing
        cmsHPROFILE hsRGB = cmsCreate_sRGBProfile();
        if (hsRGB) {
            // Test various transform combinations based on colorspace
            
            // Test 1: Basic transform creation
            cmsUInt32Number inputFormat = TYPE_RGB_8;
            cmsUInt32Number outputFormat = TYPE_RGB_8;
            
            // Adjust formats based on actual color space
            switch (inputCS) {
                case cmsSigRgbData:
                    inputFormat = TYPE_RGB_8;
                    break;
                case cmsSigCmykData:
                    inputFormat = TYPE_CMYK_8;
                    break;
                case cmsSigGrayData:
                    inputFormat = TYPE_GRAY_8;
                    break;
                case cmsSigLabData:
                    inputFormat = TYPE_Lab_8;
                    break;
                case cmsSigXYZData:
                    inputFormat = TYPE_XYZ_16;
                    break;
                default:
                    inputFormat = TYPE_RGB_8;
                    break;
            }
            
            // Test various rendering intents
            cmsUInt32Number intents[] = {
                INTENT_PERCEPTUAL,
                INTENT_RELATIVE_COLORIMETRIC,
                INTENT_SATURATION,
                INTENT_ABSOLUTE_COLORIMETRIC
            };
            
            for (int i = 0; i < 4; i++) {
                cmsHTRANSFORM hTransform = cmsCreateTransform(
                    hProfile, inputFormat,
                    hsRGB, TYPE_RGB_8,
                    intents[i], 0);
                
                if (hTransform) {
                    // Test transform with some data
                    cmsUInt8Number input[16] = {128, 128, 128, 128, 64, 192, 255, 0};
                    cmsUInt8Number output[16];
                    
                    cmsDoTransform(hTransform, input, output, 1);
                    cmsDeleteTransform(hTransform);
                }
            }
            
            // Test 2: Extended transform creation with various flags
            cmsUInt32Number flags[] = {
                cmsFLAGS_NOCACHE,
                cmsFLAGS_NOOPTIMIZE,
                cmsFLAGS_NULLTRANSFORM,
                cmsFLAGS_GAMUTCHECK,
                cmsFLAGS_SOFTPROOFING,
                cmsFLAGS_BLACKPOINTCOMPENSATION,
                cmsFLAGS_NOWHITEONWHITEFIXUP,
                cmsFLAGS_HIGHRESPRECALC,
                cmsFLAGS_LOWRESPRECALC
            };
            
            for (int i = 0; i < 9; i++) {
                cmsHTRANSFORM hTransform = cmsCreateExtendedTransform(
                    NULL, 1, &hProfile, &hProfile, &inputFormat, &outputFormat,
                    INTENT_PERCEPTUAL, &intents[0], NULL, NULL, 0, flags[i]);
                
                if (hTransform) {
                    cmsDeleteTransform(hTransform);
                }
            }
            
            // Test 3: Multi-profile transform
            cmsHPROFILE profiles[5] = {hProfile, hsRGB, NULL, NULL, NULL};
            
            // Create Lab profile for testing
            cmsHPROFILE hLab = cmsCreateLab4Profile(NULL);
            if (hLab) {
                profiles[2] = hLab;
                
                // Test 2-profile chain
                cmsHTRANSFORM hMulti = cmsCreateMultiprofileTransform(
                    profiles, 2, inputFormat, TYPE_RGB_8, INTENT_PERCEPTUAL, 0);
                if (hMulti) {
                    cmsDeleteTransform(hMulti);
                }
                
                // Test 3-profile chain
                hMulti = cmsCreateMultiprofileTransform(
                    profiles, 3, inputFormat, TYPE_RGB_8, INTENT_PERCEPTUAL, 0);
                if (hMulti) {
                    cmsDeleteTransform(hMulti);
                }
                
                cmsCloseProfile(hLab);
            }
            
            cmsCloseProfile(hsRGB);
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic profiles to test edge cases
    if (size >= 128) {
        // Create profiles with extreme parameters derived from input data
        cmsCIExyY whitePoint;
        cmsCIExyY primaries[3];
        
        // Extract values from input data
        uint16_t raw_values[8];
        for (int i = 0; i < 8 && i * 2 < size; i++) {
            raw_values[i] = (data[i*2] << 8) | data[i*2 + 1];
        }
        
        // Convert to reasonable chromaticity values
        whitePoint.x = (cmsFloat64Number)raw_values[0] / 65535.0;
        whitePoint.y = (cmsFloat64Number)raw_values[1] / 65535.0;
        whitePoint.Y = 1.0;
        
        // Clamp to reasonable values
        if (whitePoint.x < 0.1) whitePoint.x = 0.3127; // D65 default
        if (whitePoint.x > 0.9) whitePoint.x = 0.3127;
        if (whitePoint.y < 0.1) whitePoint.y = 0.3290;
        if (whitePoint.y > 0.9) whitePoint.y = 0.3290;
        
        for (int i = 0; i < 3; i++) {
            primaries[i].x = (cmsFloat64Number)raw_values[2+i*2] / 65535.0;
            primaries[i].y = (cmsFloat64Number)raw_values[3+i*2] / 65535.0;
            primaries[i].Y = 1.0;
            
            // Clamp primaries to reasonable values
            if (primaries[i].x < 0.0) primaries[i].x = 0.64 + i * 0.1; // Reasonable defaults
            if (primaries[i].x > 1.0) primaries[i].x = 0.64 + i * 0.1;
            if (primaries[i].y < 0.0) primaries[i].y = 0.33 + i * 0.1;
            if (primaries[i].y > 1.0) primaries[i].y = 0.33 + i * 0.1;
        }
        
        // Create gamma curves from input data
        cmsToneCurve* curves[3];
        cmsFloat64Number gamma_values[3];
        for (int i = 0; i < 3; i++) {
            gamma_values[i] = 1.0 + (cmsFloat64Number)raw_values[i] / 32768.0;
            if (gamma_values[i] < 0.1) gamma_values[i] = 2.2;
            if (gamma_values[i] > 10.0) gamma_values[i] = 2.2;
            curves[i] = cmsBuildGamma(NULL, gamma_values[i]);
        }
        
        if (curves[0] && curves[1] && curves[2]) {
            // Create RGB profile with custom parameters
            cmsHPROFILE hCustom = cmsCreateRGBProfile(&whitePoint, primaries, curves);
            if (hCustom) {
                // Test transforms with this custom profile
                cmsHPROFILE hsRGB = cmsCreate_sRGBProfile();
                if (hsRGB) {
                    // Test various format combinations
                    cmsUInt32Number formats[] = {
                        TYPE_RGB_8, TYPE_RGB_16, TYPE_RGB_FLT,
                        TYPE_BGR_8, TYPE_BGR_16, TYPE_BGR_FLT,
                        TYPE_RGBA_8, TYPE_RGBA_16, TYPE_RGBA_FLT,
                        TYPE_ARGB_8, TYPE_ARGB_16, TYPE_ARGB_FLT
                    };
                    
                    for (int i = 0; i < 12; i++) {
                        cmsHTRANSFORM hTransform = cmsCreateTransform(
                            hCustom, formats[i],
                            hsRGB, TYPE_RGB_8,
                            INTENT_PERCEPTUAL, 0);
                        
                        if (hTransform) {
                            // Test with various data patterns
                            cmsUInt8Number testData[64];
                            cmsUInt8Number outputData[64];
                            
                            // Fill test data from input
                            for (int j = 0; j < 64 && j < size; j++) {
                                testData[j] = data[j];
                            }
                            
                            cmsDoTransform(hTransform, testData, outputData, 1);
                            cmsDeleteTransform(hTransform);
                        }
                    }
                    
                    cmsCloseProfile(hsRGB);
                }
                
                cmsCloseProfile(hCustom);
            }
        }
        
        // Clean up curves
        for (int i = 0; i < 3; i++) {
            if (curves[i]) cmsFreeToneCurve(curves[i]);
        }
    }

    // Test 3: Proofing transforms
    if (size >= 32) {
        cmsHPROFILE hsRGB = cmsCreate_sRGBProfile();
        cmsHPROFILE hLab = cmsCreateLab4Profile(NULL);
        
        if (hsRGB && hLab) {
            // Extract intent and flags from input data
            cmsUInt32Number intent = INTENT_PERCEPTUAL + (data[0] % 4);
            cmsUInt32Number proofIntent = INTENT_PERCEPTUAL + (data[1] % 4);
            cmsUInt32Number flags = (data[2] << 24) | (data[3] << 16) | (data[4] << 8) | data[5];
            
            // Mask flags to valid values only
            flags &= (cmsFLAGS_SOFTPROOFING | cmsFLAGS_GAMUTCHECK | 
                     cmsFLAGS_BLACKPOINTCOMPENSATION | cmsFLAGS_NOOPTIMIZE);
            flags |= cmsFLAGS_SOFTPROOFING; // Always enable softproofing
            
            cmsHTRANSFORM hProofTransform = cmsCreateProofingTransform(
                hsRGB, TYPE_RGB_8,
                hsRGB, TYPE_RGB_8,
                hLab, // Proofing profile
                intent, proofIntent, flags);
            
            if (hProofTransform) {
                // Test proofing transform
                cmsUInt8Number input[3] = {data[6], data[7], data[8]};
                cmsUInt8Number output[3];
                cmsDoTransform(hProofTransform, input, output, 1);
                cmsDeleteTransform(hProofTransform);
            }
            
            // Test extended proofing transform
            cmsHPROFILE profiles[2] = {hsRGB, hsRGB};
            cmsUInt32Number formats[2] = {TYPE_RGB_8, TYPE_RGB_8};
            cmsUInt32Number intents[2] = {intent, proofIntent};
            cmsFloat64Number adaptationStates[2] = {1.0, 1.0};
            
            if (size >= 16) {
                adaptationStates[0] = (cmsFloat64Number)data[10] / 255.0;
                adaptationStates[1] = (cmsFloat64Number)data[11] / 255.0;
            }
            
            cmsHTRANSFORM hExtProofTransform = cmsCreateExtendedTransform(
                NULL, 2, profiles, profiles, formats, formats,
                intent, intents, adaptationStates, &hLab, 1, flags);
            
            if (hExtProofTransform) {
                cmsDeleteTransform(hExtProofTransform);
            }
        }
        
        if (hsRGB) cmsCloseProfile(hsRGB);
        if (hLab) cmsCloseProfile(hLab);
    }

    return 0;
}
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "lcms2.h"

// Test cmsCreateProfilePlaceholder for profile initialization vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 32) {
        return 0;
    }

    // Test 1: Basic placeholder creation with various parameters
    cmsContext ctx = cmsCreateContext(NULL, NULL);
    if (ctx) {
        // Test placeholder creation
        cmsHPROFILE hPlaceholder = cmsCreateProfilePlaceholder(ctx);
        if (hPlaceholder) {
            // Test basic operations on placeholder
            cmsColorSpaceSignature cs = cmsGetColorSpace(hPlaceholder);
            cmsFloat64Number version = cmsGetProfileVersion(hPlaceholder);
            cmsProfileClassSignature deviceClass = cmsGetDeviceClass(hPlaceholder);
            cmsInt32Number tagCount = cmsGetTagCount(hPlaceholder);
            
            // Test writing to placeholder profile
            if (size >= 12) {
                cmsCIEXYZ whitePoint;
                memcpy(&whitePoint, data, sizeof(whitePoint));
                // Normalize values
                whitePoint.X = (whitePoint.X < 0) ? 0.95047 : (whitePoint.X > 2.0 ? 0.95047 : whitePoint.X);
                whitePoint.Y = (whitePoint.Y < 0) ? 1.0 : (whitePoint.Y > 2.0 ? 1.0 : whitePoint.Y);
                whitePoint.Z = (whitePoint.Z < 0) ? 1.08883 : (whitePoint.Z > 2.0 ? 1.08883 : whitePoint.Z);
                
                cmsBool result = cmsWriteTag(hPlaceholder, cmsSigWhitePointTag, &whitePoint);
            }
            
            // Test writing text data
            if (size >= 20) {
                char text[64];
                size_t textLen = data[12] % 50;
                if (textLen > 0 && textLen + 20 <= size) {
                    memcpy(text, data + 13, textLen);
                    text[textLen] = '\0';
                    cmsWriteTag(hPlaceholder, cmsSigProfileDescriptionTag, text);
                }
            }
            
            cmsCloseProfile(hPlaceholder);
        }
        
        cmsDeleteContext(ctx);
    }

    // Test 2: Create multiple placeholders with different contexts
    if (size >= 64) {
        const int numContexts = 5;
        cmsContext contexts[numContexts];
        cmsHPROFILE placeholders[numContexts];
        
        // Create multiple contexts and placeholders
        for (int i = 0; i < numContexts; i++) {
            contexts[i] = cmsCreateContext(NULL, NULL);
            placeholders[i] = NULL;
            
            if (contexts[i]) {
                placeholders[i] = cmsCreateProfilePlaceholder(contexts[i]);
            }
        }
        
        // Test operations on multiple placeholders
        for (int i = 0; i < numContexts; i++) {
            if (placeholders[i]) {
                // Set different device classes based on fuzz data
                switch ((data[i] % 7)) {
                    case 0: cmsSetDeviceClass(placeholders[i], cmsSigDisplayClass); break;
                    case 1: cmsSetDeviceClass(placeholders[i], cmsSigInputClass); break;
                    case 2: cmsSetDeviceClass(placeholders[i], cmsSigOutputClass); break;
                    case 3: cmsSetDeviceClass(placeholders[i], cmsSigLinkClass); break;
                    case 4: cmsSetDeviceClass(placeholders[i], cmsSigColorSpaceClass); break;
                    case 5: cmsSetDeviceClass(placeholders[i], cmsSigAbstractClass); break;
                    case 6: cmsSetDeviceClass(placeholders[i], cmsSigNamedColorClass); break;
                }
                
                // Set color spaces based on fuzz data
                switch ((data[i + 5] % 5)) {
                    case 0: cmsSetColorSpace(placeholders[i], cmsSigRgbData); break;
                    case 1: cmsSetColorSpace(placeholders[i], cmsSigCmykData); break;
                    case 2: cmsSetColorSpace(placeholders[i], cmsSigLabData); break;
                    case 3: cmsSetColorSpace(placeholders[i], cmsSigXYZData); break;
                    case 4: cmsSetColorSpace(placeholders[i], cmsSigGrayData); break;
                }
                
                // Set PCS based on fuzz data
                if (data[i + 10] % 2 == 0) {
                    cmsSetPCS(placeholders[i], cmsSigXYZData);
                } else {
                    cmsSetPCS(placeholders[i], cmsSigLabData);
                }
                
                // Test reading back the settings
                cmsProfileClassSignature deviceClass = cmsGetDeviceClass(placeholders[i]);
                cmsColorSpaceSignature colorSpace = cmsGetColorSpace(placeholders[i]);
                cmsColorSpaceSignature pcs = cmsGetPCS(placeholders[i]);
            }
        }
        
        // Clean up
        for (int i = 0; i < numContexts; i++) {
            if (placeholders[i]) {
                cmsCloseProfile(placeholders[i]);
            }
            if (contexts[i]) {
                cmsDeleteContext(contexts[i]);
            }
        }
    }

    // Test 3: Test placeholder with extreme profile header values
    if (size >= 32) {
        cmsHPROFILE hExtreme = cmsCreateProfilePlaceholder(NULL);
        if (hExtreme) {
            // Test setting extreme version numbers
            if (size >= 4) {
                cmsFloat64Number extremeVersion = data[0] + (data[1] / 255.0);
                cmsSetProfileVersion(hExtreme, extremeVersion);
                
                // Read back and verify
                cmsFloat64Number readVersion = cmsGetProfileVersion(hExtreme);
            }
            
            // Test header attributes
            cmsUInt32Number flags = (data[2] << 24) | (data[3] << 16) | (data[4] << 8) | data[5];
            cmsSetHeaderFlags(hExtreme, flags);
            
            cmsUInt32Number attributes = (data[6] << 24) | (data[7] << 16) | (data[8] << 8) | data[9];
            cmsSetHeaderAttributes(hExtreme, attributes);
            
            // Test rendering intent
            cmsUInt32Number intent = data[10] % 16; // 0-15
            cmsSetHeaderRenderingIntent(hExtreme, intent);
            
            // Read back header values
            cmsUInt32Number readFlags = cmsGetHeaderFlags(hExtreme);
            cmsUInt32Number readAttributes = cmsGetHeaderAttributes(hExtreme);
            cmsUInt32Number readIntent = cmsGetHeaderRenderingIntent(hExtreme);
            
            cmsCloseProfile(hExtreme);
        }
    }

    // Test 4: Test placeholder profile with various tag combinations
    if (size >= 128) {
        cmsHPROFILE hTagTest = cmsCreateProfilePlaceholder(NULL);
        if (hTagTest) {
            // Set up as RGB display profile
            cmsSetDeviceClass(hTagTest, cmsSigDisplayClass);
            cmsSetColorSpace(hTagTest, cmsSigRgbData);
            cmsSetPCS(hTagTest, cmsSigXYZData);
            
            // Add various required and optional tags
            
            // Required tags for RGB display profile
            if (size >= 48) {
                // White point
                cmsCIEXYZ whitePoint = {0.95047, 1.0, 1.08883};
                cmsWriteTag(hTagTest, cmsSigWhitePointTag, &whitePoint);
                
                // Colorants
                cmsCIEXYZ red, green, blue;
                memcpy(&red, data, sizeof(cmsCIEXYZ));
                memcpy(&green, data + sizeof(cmsCIEXYZ), sizeof(cmsCIEXYZ));
                memcpy(&blue, data + 2 * sizeof(cmsCIEXYZ), sizeof(cmsCIEXYZ));
                
                // Normalize colorant values
                red.X = (red.X < 0) ? 0.4124 : (red.X > 1.0 ? 0.4124 : red.X);
                red.Y = (red.Y < 0) ? 0.2126 : (red.Y > 1.0 ? 0.2126 : red.Y);
                red.Z = (red.Z < 0) ? 0.0193 : (red.Z > 1.0 ? 0.0193 : red.Z);
                
                green.X = (green.X < 0) ? 0.3576 : (green.X > 1.0 ? 0.3576 : green.X);
                green.Y = (green.Y < 0) ? 0.7152 : (green.Y > 1.0 ? 0.7152 : green.Y);
                green.Z = (green.Z < 0) ? 0.1192 : (green.Z > 1.0 ? 0.1192 : green.Z);
                
                blue.X = (blue.X < 0) ? 0.1805 : (blue.X > 1.0 ? 0.1805 : blue.X);
                blue.Y = (blue.Y < 0) ? 0.0722 : (blue.Y > 1.0 ? 0.0722 : blue.Y);
                blue.Z = (blue.Z < 0) ? 0.9505 : (blue.Z > 1.0 ? 0.9505 : blue.Z);
                
                cmsWriteTag(hTagTest, cmsSigRedColorantTag, &red);
                cmsWriteTag(hTagTest, cmsSigGreenColorantTag, &green);
                cmsWriteTag(hTagTest, cmsSigBlueColorantTag, &blue);
                
                // TRC curves
                double gamma = 1.8 + (data[48] / 255.0) * 1.4; // 1.8 to 3.2
                cmsToneCurve* curve = cmsBuildGamma(NULL, gamma);
                if (curve) {
                    cmsWriteTag(hTagTest, cmsSigRedTRCTag, curve);
                    cmsWriteTag(hTagTest, cmsSigGreenTRCTag, curve);
                    cmsWriteTag(hTagTest, cmsSigBlueTRCTag, curve);
                    cmsFreeToneCurve(curve);
                }
            }
            
            // Optional tags
            if (size >= 80) {
                // Profile description
                char desc[64];
                size_t descLen = data[49] % 50;
                if (descLen > 0 && descLen + 50 <= size) {
                    memcpy(desc, data + 50, descLen);
                    desc[descLen] = '\0';
                    cmsWriteTag(hTagTest, cmsSigProfileDescriptionTag, desc);
                }
                
                // Copyright
                char copyright[64] = "Copyright test";
                cmsWriteTag(hTagTest, cmsSigCopyrightTag, copyright);
                
                // Technology
                cmsUInt32Number tech = (data[80] << 24) | (data[81] << 16) | (data[82] << 8) | data[83];
                cmsWriteTag(hTagTest, cmsSigTechnologyTag, &tech);
            }
            
            // Test the completed profile
            cmsInt32Number finalTagCount = cmsGetTagCount(hTagTest);
            
            // Verify all tags can be read
            for (cmsInt32Number i = 0; i < finalTagCount; i++) {
                cmsTagSignature sig = cmsGetTagSignature(hTagTest, i);
                if (sig != 0) {
                    void* tagData = cmsReadTag(hTagTest, sig);
                }
            }
            
            // Test profile validation
            cmsBool isValid = cmsIsIntentSupported(hTagTest, INTENT_PERCEPTUAL, LCMS_USED_AS_INPUT);
            
            cmsCloseProfile(hTagTest);
        }
    }

    // Test 5: Test placeholder serialization
    if (size >= 64) {
        cmsHPROFILE hSerialize = cmsCreateProfilePlaceholder(NULL);
        if (hSerialize) {
            // Set up minimal valid profile
            cmsSetDeviceClass(hSerialize, cmsSigDisplayClass);
            cmsSetColorSpace(hSerialize, cmsSigRgbData);
            cmsSetPCS(hSerialize, cmsSigXYZData);
            
            // Add minimum required tags
            cmsCIEXYZ whitePoint = {0.95047, 1.0, 1.08883};
            cmsWriteTag(hSerialize, cmsSigWhitePointTag, &whitePoint);
            
            char desc[] = "Test placeholder profile";
            cmsWriteTag(hSerialize, cmsSigProfileDescriptionTag, desc);
            
            // Test serialization to memory
            cmsUInt32Number profileSize = 0;
            cmsBool sizeResult = cmsSaveProfileToMem(hSerialize, NULL, &profileSize);
            
            if (sizeResult && profileSize > 0 && profileSize < 0x1000000) {
                void* profileBuffer = malloc(profileSize);
                if (profileBuffer) {
                    cmsBool saveResult = cmsSaveProfileToMem(hSerialize, profileBuffer, &profileSize);
                    
                    if (saveResult) {
                        // Try to parse the serialized placeholder
                        cmsHPROFILE hParsed = cmsOpenProfileFromMem(profileBuffer, profileSize);
                        if (hParsed) {
                            // Verify the placeholder was serialized correctly
                            cmsProfileClassSignature parsedClass = cmsGetDeviceClass(hParsed);
                            cmsColorSpaceSignature parsedCS = cmsGetColorSpace(hParsed);
                            cmsColorSpaceSignature parsedPCS = cmsGetPCS(hParsed);
                            
                            void* parsedWP = cmsReadTag(hParsed, cmsSigWhitePointTag);
                            void* parsedDesc = cmsReadTag(hParsed, cmsSigProfileDescriptionTag);
                            
                            cmsCloseProfile(hParsed);
                        }
                    }
                    
                    free(profileBuffer);
                }
            }
            
            cmsCloseProfile(hSerialize);
        }
    }

    // Test 6: Test placeholder with invalid combinations
    if (size >= 32) {
        cmsHPROFILE hInvalid = cmsCreateProfilePlaceholder(NULL);
        if (hInvalid) {
            // Test invalid device class/color space combinations
            
            // Set invalid device class
            cmsSetDeviceClass(hInvalid, (cmsProfileClassSignature)(data[0] << 24 | data[1] << 16 | data[2] << 8 | data[3]));
            
            // Set invalid color space
            cmsSetColorSpace(hInvalid, (cmsColorSpaceSignature)(data[4] << 24 | data[5] << 16 | data[6] << 8 | data[7]));
            
            // Set invalid PCS
            cmsSetPCS(hInvalid, (cmsColorSpaceSignature)(data[8] << 24 | data[9] << 16 | data[10] << 8 | data[11]));
            
            // Test operations on invalid profile
            cmsProfileClassSignature readClass = cmsGetDeviceClass(hInvalid);
            cmsColorSpaceSignature readCS = cmsGetColorSpace(hInvalid);
            cmsColorSpaceSignature readPCS = cmsGetPCS(hInvalid);
            
            // Try to write tags to invalid profile
            cmsCIEXYZ xyz = {1.0, 1.0, 1.0};
            cmsBool writeResult = cmsWriteTag(hInvalid, cmsSigWhitePointTag, &xyz);
            
            cmsCloseProfile(hInvalid);
        }
    }

    // Test 7: Test placeholder profile transformation
    if (size >= 50) {
        cmsHPROFILE hTransformTest = cmsCreateProfilePlaceholder(NULL);
        if (hTransformTest) {
            // Set up as complete RGB profile for transform testing
            cmsSetDeviceClass(hTransformTest, cmsSigDisplayClass);
            cmsSetColorSpace(hTransformTest, cmsSigRgbData);
            cmsSetPCS(hTransformTest, cmsSigXYZData);
            
            // Add all required tags
            cmsCIEXYZ whitePoint = {0.95047, 1.0, 1.08883};
            cmsCIEXYZ red = {0.4361, 0.2225, 0.0139};
            cmsCIEXYZ green = {0.3851, 0.7169, 0.0971};  
            cmsCIEXYZ blue = {0.1431, 0.0606, 0.7141};
            
            cmsWriteTag(hTransformTest, cmsSigWhitePointTag, &whitePoint);
            cmsWriteTag(hTransformTest, cmsSigRedColorantTag, &red);
            cmsWriteTag(hTransformTest, cmsSigGreenColorantTag, &green);
            cmsWriteTag(hTransformTest, cmsSigBlueColorantTag, &blue);
            
            // Add gamma curves
            double gamma = 2.2;
            cmsToneCurve* gammaCurve = cmsBuildGamma(NULL, gamma);
            if (gammaCurve) {
                cmsWriteTag(hTransformTest, cmsSigRedTRCTag, gammaCurve);
                cmsWriteTag(hTransformTest, cmsSigGreenTRCTag, gammaCurve);
                cmsWriteTag(hTransformTest, cmsSigBlueTRCTag, gammaCurve);
                cmsFreeToneCurve(gammaCurve);
            }
            
            // Try to create transform with placeholder profile
            cmsHPROFILE hsRGB = cmsCreate_sRGBProfile();
            if (hsRGB) {
                cmsHTRANSFORM hTransform = cmsCreateTransform(
                    hTransformTest, TYPE_RGB_8,
                    hsRGB, TYPE_RGB_8,
                    INTENT_PERCEPTUAL, 0);
                
                if (hTransform) {
                    // Test transform with fuzz data
                    uint8_t input[3] = {data[0], data[1], data[2]};
                    uint8_t output[3];
                    
                    cmsDoTransform(hTransform, input, output, 1);
                    cmsDeleteTransform(hTransform);
                }
                
                cmsCloseProfile(hsRGB);
            }
            
            cmsCloseProfile(hTransformTest);
        }
    }

    return 0;
}
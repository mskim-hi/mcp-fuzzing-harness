#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test Type_XYZ_Read through public APIs that internally use it
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 32) {
        return 0; // Need minimum size for ICC profile structure
    }

    // Test 1: XYZ tag parsing through profile loading (triggers Type_XYZ_Read internally)
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Test various XYZ tags that use Type_XYZ_Read internally
        cmsCIEXYZ* whitePoint = (cmsCIEXYZ*)cmsReadTag(hProfile, cmsSigWhitePointTag);
        if (whitePoint) {
            // Validate XYZ values for potential overflow/underflow
            double magnitude = whitePoint->X * whitePoint->X + 
                             whitePoint->Y * whitePoint->Y + 
                             whitePoint->Z * whitePoint->Z;
            if (magnitude > 100.0) {
                // Potentially invalid large values
            }
            
            // Test numerical edge cases
            if (whitePoint->X != whitePoint->X || // NaN check
                whitePoint->Y != whitePoint->Y ||
                whitePoint->Z != whitePoint->Z) {
                // NaN values detected
            }
        }

        cmsCIEXYZ* blackPoint = (cmsCIEXYZ*)cmsReadTag(hProfile, cmsSigBlackPointTag);
        if (blackPoint) {
            // Test black point validation
            if (blackPoint->X < 0 || blackPoint->Y < 0 || blackPoint->Z < 0) {
                // Invalid negative values
            }
        }

        // Test RGB colorant XYZ tags
        cmsCIEXYZ* redColorant = (cmsCIEXYZ*)cmsReadTag(hProfile, cmsSigRedColorantTag);
        cmsCIEXYZ* greenColorant = (cmsCIEXYZ*)cmsReadTag(hProfile, cmsSigGreenColorantTag);
        cmsCIEXYZ* blueColorant = (cmsCIEXYZ*)cmsReadTag(hProfile, cmsSigBlueColorantTag);

        if (redColorant && greenColorant && blueColorant) {
            // Test matrix determinant calculation (potential overflow)
            double det = redColorant->X * (greenColorant->Y * blueColorant->Z - 
                                         greenColorant->Z * blueColorant->Y) -
                        redColorant->Y * (greenColorant->X * blueColorant->Z - 
                                         greenColorant->Z * blueColorant->X) +
                        redColorant->Z * (greenColorant->X * blueColorant->Y - 
                                         greenColorant->Y * blueColorant->X);
            
            if (det == 0.0) {
                // Singular matrix - potential division by zero
            }
            
            // Test colorant sum for white point estimation
            double sumX = redColorant->X + greenColorant->X + blueColorant->X;
            double sumY = redColorant->Y + greenColorant->Y + blueColorant->Y;
            double sumZ = redColorant->Z + greenColorant->Z + blueColorant->Z;
            
            if (sumX > 10.0 || sumY > 10.0 || sumZ > 10.0) {
                // Potentially excessive colorant values
            }
        }

        // Test luminance tag
        cmsCIEXYZ* luminance = (cmsCIEXYZ*)cmsReadTag(hProfile, cmsSigLuminanceTag);
        if (luminance) {
            // Luminance should be positive and reasonable
            if (luminance->Y <= 0 || luminance->Y > 1000000) {
                // Invalid luminance values
            }
        }

        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic ICC profile with various XYZ configurations
    if (size >= 48) {
        cmsHPROFILE hSyntheticProfile = cmsCreateProfilePlaceholder(NULL);
        if (hSyntheticProfile) {
            // Extract values from fuzzer data with bounds checking
            uint32_t raw_x = *(uint32_t*)(data);
            uint32_t raw_y = *(uint32_t*)(data + 4);
            uint32_t raw_z = *(uint32_t*)(data + 8);
            
            // Convert to reasonable XYZ ranges
            cmsCIEXYZ testXYZ;
            testXYZ.X = (double)raw_x / (double)UINT32_MAX * 2.0; // 0.0 to 2.0
            testXYZ.Y = (double)raw_y / (double)UINT32_MAX * 2.0;
            testXYZ.Z = (double)raw_z / (double)UINT32_MAX * 2.0;
            
            // Test edge cases with extreme values
            if (size >= 52) {
                uint32_t mode = *(uint32_t*)(data + 48) % 8;
                switch (mode) {
                    case 0: // Very small values
                        testXYZ.X = testXYZ.X / 1000000.0;
                        testXYZ.Y = testXYZ.Y / 1000000.0;
                        testXYZ.Z = testXYZ.Z / 1000000.0;
                        break;
                    case 1: // Very large values
                        testXYZ.X = testXYZ.X * 1000.0;
                        testXYZ.Y = testXYZ.Y * 1000.0;
                        testXYZ.Z = testXYZ.Z * 1000.0;
                        break;
                    case 2: // Zero values
                        testXYZ.X = 0.0;
                        testXYZ.Y = 0.0;
                        testXYZ.Z = 0.0;
                        break;
                    case 3: // One component zero
                        testXYZ.X = 0.0;
                        break;
                    case 4: // Equal values
                        testXYZ.Y = testXYZ.X;
                        testXYZ.Z = testXYZ.X;
                        break;
                    case 5: // Standard illuminant values
                        testXYZ.X = 0.9642;
                        testXYZ.Y = 1.0000;
                        testXYZ.Z = 0.8249;
                        break;
                    case 6: // Negative values (invalid but test robustness)
                        testXYZ.X = -testXYZ.X;
                        testXYZ.Y = -testXYZ.Y;
                        testXYZ.Z = -testXYZ.Z;
                        break;
                    default: // Use as-is
                        break;
                }
            }
            
            // Test writing and reading XYZ tags
            if (cmsWriteTag(hSyntheticProfile, cmsSigWhitePointTag, &testXYZ)) {
                cmsCIEXYZ* readBack = (cmsCIEXYZ*)cmsReadTag(hSyntheticProfile, cmsSigWhitePointTag);
                if (readBack) {
                    // Check for data corruption or precision loss
                    double diffX = readBack->X - testXYZ.X;
                    double diffY = readBack->Y - testXYZ.Y;
                    double diffZ = readBack->Z - testXYZ.Z;
                    
                    if (diffX * diffX + diffY * diffY + diffZ * diffZ > 0.001) {
                        // Significant difference in round-trip
                    }
                }
            }
            
            // Test multiple XYZ tags
            if (size >= 84) {
                cmsCIEXYZ colorants[3];
                for (int i = 0; i < 3; i++) {
                    uint32_t offset = 12 + i * 12;
                    colorants[i].X = ((double)*(uint32_t*)(data + offset) / UINT32_MAX) * 1.5;
                    colorants[i].Y = ((double)*(uint32_t*)(data + offset + 4) / UINT32_MAX) * 1.5;
                    colorants[i].Z = ((double)*(uint32_t*)(data + offset + 8) / UINT32_MAX) * 1.5;
                }
                
                cmsWriteTag(hSyntheticProfile, cmsSigRedColorantTag, &colorants[0]);
                cmsWriteTag(hSyntheticProfile, cmsSigGreenColorantTag, &colorants[1]);
                cmsWriteTag(hSyntheticProfile, cmsSigBlueColorantTag, &colorants[2]);
                
                // Read them back and verify
                cmsCIEXYZ* red = (cmsCIEXYZ*)cmsReadTag(hSyntheticProfile, cmsSigRedColorantTag);
                cmsCIEXYZ* green = (cmsCIEXYZ*)cmsReadTag(hSyntheticProfile, cmsSigGreenColorantTag);
                cmsCIEXYZ* blue = (cmsCIEXYZ*)cmsReadTag(hSyntheticProfile, cmsSigBlueColorantTag);
                
                if (red && green && blue) {
                    // Test matrix operations with these colorants
                    double matrix[9] = {
                        red->X, green->X, blue->X,
                        red->Y, green->Y, blue->Y,
                        red->Z, green->Z, blue->Z
                    };
                    
                    // Test determinant for numerical stability
                    double det = matrix[0] * (matrix[4] * matrix[8] - matrix[5] * matrix[7]) -
                                matrix[1] * (matrix[3] * matrix[8] - matrix[5] * matrix[6]) +
                                matrix[2] * (matrix[3] * matrix[7] - matrix[4] * matrix[6]);
                    
                    if (det != 0.0 && det < 1e-10) {
                        // Near-singular matrix - numerical precision issues
                    }
                }
            }
            
            cmsCloseProfile(hSyntheticProfile);
        }
    }

    // Test 3: XYZ conversion functions with edge cases
    if (size >= 32) {
        cmsCIEXYZ xyz;
        cmsCIELab lab;
        
        // Use fuzzer data for XYZ input
        uint32_t xyz_data[3];
        memcpy(xyz_data, data + size - 12, 12);
        
        xyz.X = (double)xyz_data[0] / UINT32_MAX * 2.0;
        xyz.Y = (double)xyz_data[1] / UINT32_MAX * 2.0;
        xyz.Z = (double)xyz_data[2] / UINT32_MAX * 2.0;
        
        // Test XYZ to Lab conversion with various white points
        cmsCIEXYZ whitePoints[] = {
            {0.9642, 1.0000, 0.8249}, // D50
            {0.9504, 1.0000, 1.0888}, // D65
            {1.0000, 1.0000, 1.0000}, // Equal energy
            {xyz.X, xyz.Y, xyz.Z}     // Custom from fuzzer
        };
        
        for (int wp = 0; wp < 4; wp++) {
            // Ensure white point is valid
            if (whitePoints[wp].X > 0 && whitePoints[wp].Y > 0 && whitePoints[wp].Z > 0) {
                cmsXYZ2Lab(&whitePoints[wp], &lab, &xyz);
                
                // Check Lab values for validity
                if (lab.L < 0 || lab.L > 100 || 
                    lab.a < -200 || lab.a > 200 ||
                    lab.b < -200 || lab.b > 200) {
                    // Lab values out of typical range
                }
                
                // Test round-trip conversion
                cmsCIEXYZ xyz_back;
                cmsLab2XYZ(&whitePoints[wp], &xyz_back, &lab);
                
                // Check for significant precision loss
                double error = (xyz_back.X - xyz.X) * (xyz_back.X - xyz.X) +
                              (xyz_back.Y - xyz.Y) * (xyz_back.Y - xyz.Y) +
                              (xyz_back.Z - xyz.Z) * (xyz_back.Z - xyz.Z);
                
                if (error > 0.01) {
                    // High conversion error
                }
            }
        }
    }

    // Test 4: Profile creation with custom XYZ primaries
    if (size >= 64) {
        cmsCIExyY whitePoint;
        cmsCIExyYTRIPLE primaries;
        
        // Extract xyY values from fuzzer data
        uint16_t* xy_data = (uint16_t*)(data + size - 32);
        
        whitePoint.x = (double)xy_data[0] / 65535.0;
        whitePoint.y = (double)xy_data[1] / 65535.0;
        whitePoint.Y = 1.0;
        
        // Clamp to reasonable chromaticity values
        if (whitePoint.x < 0.1) whitePoint.x = 0.1;
        if (whitePoint.x > 0.8) whitePoint.x = 0.8;
        if (whitePoint.y < 0.1) whitePoint.y = 0.1;
        if (whitePoint.y > 0.8) whitePoint.y = 0.8;
        
        // RGB primaries
        primaries.Red.x = (double)xy_data[2] / 65535.0 * 0.8;
        primaries.Red.y = (double)xy_data[3] / 65535.0 * 0.8;
        primaries.Red.Y = 1.0;
        
        primaries.Green.x = (double)xy_data[4] / 65535.0 * 0.8;
        primaries.Green.y = (double)xy_data[5] / 65535.0 * 0.8;
        primaries.Green.Y = 1.0;
        
        primaries.Blue.x = (double)xy_data[6] / 65535.0 * 0.8;
        primaries.Blue.y = (double)xy_data[7] / 65535.0 * 0.8;
        primaries.Blue.Y = 1.0;
        
        // Create RGB profile (internally converts xyY to XYZ and uses Type_XYZ_Read/Write)
        cmsHPROFILE hRGBProfile = cmsCreateRGBProfile(&whitePoint, &primaries, NULL);
        if (hRGBProfile) {
            // Test the created profile's XYZ tags
            cmsCIEXYZ* wp_xyz = (cmsCIEXYZ*)cmsReadTag(hRGBProfile, cmsSigWhitePointTag);
            cmsCIEXYZ* r_xyz = (cmsCIEXYZ*)cmsReadTag(hRGBProfile, cmsSigRedColorantTag);
            cmsCIEXYZ* g_xyz = (cmsCIEXYZ*)cmsReadTag(hRGBProfile, cmsSigGreenColorantTag);
            cmsCIEXYZ* b_xyz = (cmsCIEXYZ*)cmsReadTag(hRGBProfile, cmsSigBlueColorantTag);
            
            if (wp_xyz && r_xyz && g_xyz && b_xyz) {
                // Verify the matrix is reasonable
                double total_Y = r_xyz->Y + g_xyz->Y + b_xyz->Y;
                if (total_Y < 0.5 || total_Y > 2.0) {
                    // Unusual luminance distribution
                }
                
                // Test color transform using this profile
                cmsHPROFILE hsRGB = cmsCreate_sRGBProfile();
                if (hsRGB) {
                    cmsHTRANSFORM transform = cmsCreateTransform(
                        hRGBProfile, TYPE_RGB_8,
                        hsRGB, TYPE_RGB_8,
                        INTENT_PERCEPTUAL, 0
                    );
                    
                    if (transform) {
                        // Test transformation with some RGB values
                        uint8_t rgb_in[3] = {128, 128, 128};
                        uint8_t rgb_out[3];
                        
                        cmsDoTransform(transform, rgb_in, rgb_out, 1);
                        
                        cmsDeleteTransform(transform);
                    }
                    
                    cmsCloseProfile(hsRGB);
                }
            }
            
            cmsCloseProfile(hRGBProfile);
        }
    }

    return 0;
}
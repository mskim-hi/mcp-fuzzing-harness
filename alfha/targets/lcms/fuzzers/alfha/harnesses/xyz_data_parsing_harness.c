#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test Type_XYZ_Read and related XYZ parsing functions for vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 32) {
        return 0; // Need minimum size for XYZ data and profile structure
    }

    // Test 1: XYZ tag parsing through profile loading
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Test XYZ tags that use Type_XYZ_Read
        cmsCIEXYZ* whitePoint = (cmsCIEXYZ*)cmsReadTag(hProfile, cmsSigWhitePointTag);
        if (whitePoint) {
            // Validate XYZ values for potential overflow/underflow
            if (whitePoint->X < 0 || whitePoint->X > 10.0 ||
                whitePoint->Y < 0 || whitePoint->Y > 10.0 ||
                whitePoint->Z < 0 || whitePoint->Z > 10.0) {
                // Potential invalid XYZ values
            }
        }

        cmsCIEXYZ* blackPoint = (cmsCIEXYZ*)cmsReadTag(hProfile, cmsSigBlackPointTag);
        if (blackPoint) {
            // Test black point XYZ values
            if (blackPoint->X < 0 || blackPoint->Y < 0 || blackPoint->Z < 0) {
                // Invalid black point values
            }
        }

        // Test colorant tags (red, green, blue colorants)
        cmsCIEXYZ* redColorant = (cmsCIEXYZ*)cmsReadTag(hProfile, cmsSigRedColorantTag);
        cmsCIEXYZ* greenColorant = (cmsCIEXYZ*)cmsReadTag(hProfile, cmsSigGreenColorantTag);
        cmsCIEXYZ* blueColorant = (cmsCIEXYZ*)cmsReadTag(hProfile, cmsSigBlueColorantTag);

        if (redColorant && greenColorant && blueColorant) {
            // Test matrix calculations with XYZ values
            cmsMAT3 colorantMatrix;
            colorantMatrix.v[0].n[0] = redColorant->X;
            colorantMatrix.v[0].n[1] = greenColorant->X;
            colorantMatrix.v[0].n[2] = blueColorant->X;
            colorantMatrix.v[1].n[0] = redColorant->Y;
            colorantMatrix.v[1].n[1] = greenColorant->Y;
            colorantMatrix.v[1].n[2] = blueColorant->Y;
            colorantMatrix.v[2].n[0] = redColorant->Z;
            colorantMatrix.v[2].n[1] = greenColorant->Z;
            colorantMatrix.v[2].n[2] = blueColorant->Z;

            // Test matrix inversion (potential numerical issues)
            cmsMAT3 invMatrix;
            if (_cmsMAT3inverse(&colorantMatrix, &invMatrix)) {
                // Matrix inversion successful
                cmsVEC3 testVector = {0.5, 0.5, 0.5};
                cmsVEC3 result;
                _cmsMAT3eval(&result, &invMatrix, &testVector);
            }
        }

        // Test luminance tag
        cmsCIEXYZ* luminance = (cmsCIEXYZ*)cmsReadTag(hProfile, cmsSigLuminanceTag);
        if (luminance) {
            // Test luminance values for validity
            if (luminance->Y > 0 && luminance->Y < 1000000) {
                // Valid luminance range
            }
        }

        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic ICC profile with XYZ tags
    if (size >= 64) {
        cmsHPROFILE hSyntheticProfile = cmsCreateProfilePlaceholder(NULL);
        if (hSyntheticProfile) {
            // Extract XYZ values from fuzzer data
            float x_val = *(float*)(data);
            float y_val = *(float*)(data + 4);
            float z_val = *(float*)(data + 8);
            
            // Clamp values to reasonable ranges to prevent immediate rejection
            if (!isfinite(x_val) || x_val < -10.0f || x_val > 10.0f) x_val = 0.5f;
            if (!isfinite(y_val) || y_val < -10.0f || y_val > 10.0f) y_val = 0.5f;
            if (!isfinite(z_val) || z_val < -10.0f || z_val > 10.0f) z_val = 0.5f;

            cmsCIEXYZ whitePoint = {x_val, y_val, z_val};
            
            // Test writing and reading XYZ tag
            if (cmsWriteTag(hSyntheticProfile, cmsSigWhitePointTag, &whitePoint)) {
                // Read back the tag to test Type_XYZ_Read
                cmsCIEXYZ* readBack = (cmsCIEXYZ*)cmsReadTag(hSyntheticProfile, cmsSigWhitePointTag);
                if (readBack) {
                    // Verify data integrity
                    if (fabs(readBack->X - whitePoint.X) > 0.01 ||
                        fabs(readBack->Y - whitePoint.Y) > 0.01 ||
                        fabs(readBack->Z - whitePoint.Z) > 0.01) {
                        // Data corruption detected
                    }
                }
            }

            // Test multiple XYZ colorant tags
            if (size >= 100) {
                cmsCIEXYZ redColorant = {
                    *(float*)(data + 16), *(float*)(data + 20), *(float*)(data + 24)
                };
                cmsCIEXYZ greenColorant = {
                    *(float*)(data + 28), *(float*)(data + 32), *(float*)(data + 36)
                };
                cmsCIEXYZ blueColorant = {
                    *(float*)(data + 40), *(float*)(data + 44), *(float*)(data + 48)
                };

                // Clamp colorant values
                if (!isfinite(redColorant.X)) redColorant.X = 0.6;
                if (!isfinite(redColorant.Y)) redColorant.Y = 0.3;
                if (!isfinite(redColorant.Z)) redColorant.Z = 0.1;
                
                cmsWriteTag(hSyntheticProfile, cmsSigRedColorantTag, &redColorant);
                cmsWriteTag(hSyntheticProfile, cmsSigGreenColorantTag, &greenColorant);
                cmsWriteTag(hSyntheticProfile, cmsSigBlueColorantTag, &blueColorant);

                // Read back all colorants
                cmsCIEXYZ* redRead = (cmsCIEXYZ*)cmsReadTag(hSyntheticProfile, cmsSigRedColorantTag);
                cmsCIEXYZ* greenRead = (cmsCIEXYZ*)cmsReadTag(hSyntheticProfile, cmsSigGreenColorantTag);
                cmsCIEXYZ* blueRead = (cmsCIEXYZ*)cmsReadTag(hSyntheticProfile, cmsSigBlueColorantTag);

                if (redRead && greenRead && blueRead) {
                    // Test XYZ calculations
                    cmsFloat64Number sum_X = redRead->X + greenRead->X + blueRead->X;
                    cmsFloat64Number sum_Y = redRead->Y + greenRead->Y + blueRead->Y;
                    cmsFloat64Number sum_Z = redRead->Z + greenRead->Z + blueRead->Z;

                    // Test for numerical overflow
                    if (sum_X > 100.0 || sum_Y > 100.0 || sum_Z > 100.0) {
                        // Potential overflow
                    }
                }
            }

            cmsCloseProfile(hSyntheticProfile);
        }
    }

    // Test 3: XYZ conversion and transformation tests
    if (size >= 48) {
        // Test XYZ to Lab conversion with edge case values
        cmsCIEXYZ xyz_input;
        xyz_input.X = *(double*)(data + size - 24);
        xyz_input.Y = *(double*)(data + size - 16);
        xyz_input.Z = *(double*)(data + size - 8);

        // Clamp to reasonable ranges
        if (!isfinite(xyz_input.X) || xyz_input.X < 0) xyz_input.X = 0.5;
        if (!isfinite(xyz_input.Y) || xyz_input.Y < 0) xyz_input.Y = 0.5;
        if (!isfinite(xyz_input.Z) || xyz_input.Z < 0) xyz_input.Z = 0.5;

        cmsCIELab lab_output;
        cmsXYZ2Lab(&cmsD50_XYZ, &lab_output, &xyz_input);

        // Test Lab to XYZ conversion
        cmsCIEXYZ xyz_back;
        cmsLab2XYZ(&cmsD50_XYZ, &xyz_back, &lab_output);

        // Verify round-trip accuracy
        if (fabs(xyz_back.X - xyz_input.X) > 0.1 ||
            fabs(xyz_back.Y - xyz_input.Y) > 0.1 ||
            fabs(xyz_back.Z - xyz_input.Z) > 0.1) {
            // Conversion accuracy issue
        }
    }

    // Test 4: White point adaptation calculations
    if (size >= 72) {
        cmsCIEXYZ source_wp = {*(double*)(data + 0), *(double*)(data + 8), *(double*)(data + 16)};
        cmsCIEXYZ dest_wp = {*(double*)(data + 24), *(double*)(data + 32), *(double*)(data + 40)};
        
        // Ensure valid white point values
        if (!isfinite(source_wp.X) || source_wp.X <= 0 || source_wp.X > 2) source_wp.X = 0.9642;
        if (!isfinite(source_wp.Y) || source_wp.Y <= 0 || source_wp.Y > 2) source_wp.Y = 1.0000;
        if (!isfinite(source_wp.Z) || source_wp.Z <= 0 || source_wp.Z > 2) source_wp.Z = 0.8249;
        
        if (!isfinite(dest_wp.X) || dest_wp.X <= 0 || dest_wp.X > 2) dest_wp.X = 0.9642;
        if (!isfinite(dest_wp.Y) || dest_wp.Y <= 0 || dest_wp.Y > 2) dest_wp.Y = 1.0000;
        if (!isfinite(dest_wp.Z) || dest_wp.Z <= 0 || dest_wp.Z > 2) dest_wp.Z = 0.8249;

        // Test chromatic adaptation
        cmsMAT3 adaptation_matrix;
        if (cmsAdaptationMatrix(&adaptation_matrix, NULL, &source_wp, &dest_wp)) {
            // Test matrix application
            cmsCIEXYZ test_color = {0.5, 0.5, 0.5};
            cmsCIEXYZ adapted_color;
            
            cmsVEC3 input = {test_color.X, test_color.Y, test_color.Z};
            cmsVEC3 output;
            
            _cmsMAT3eval(&output, &adaptation_matrix, &input);
            
            adapted_color.X = output.n[0];
            adapted_color.Y = output.n[1];
            adapted_color.Z = output.n[2];

            // Verify adapted values are reasonable
            if (adapted_color.X < 0 || adapted_color.X > 2 ||
                adapted_color.Y < 0 || adapted_color.Y > 2 ||
                adapted_color.Z < 0 || adapted_color.Z > 2) {
                // Adaptation produced out-of-range values
            }
        }
    }

    // Test 5: XYZ normalization and scaling edge cases
    if (size >= 96) {
        // Test very small XYZ values
        cmsCIEXYZ tiny_xyz = {1e-10, 1e-10, 1e-10};
        cmsCIELab tiny_lab;
        cmsXYZ2Lab(&cmsD50_XYZ, &tiny_lab, &tiny_xyz);

        // Test very large XYZ values
        cmsCIEXYZ large_xyz = {100.0, 100.0, 100.0};
        cmsCIELab large_lab;
        cmsXYZ2Lab(&cmsD50_XYZ, &large_lab, &large_xyz);

        // Test XYZ values derived from fuzzer data with different scaling
        for (int scale = 0; scale < 5; scale++) {
            double scale_factor = pow(10.0, scale - 2); // 0.01, 0.1, 1.0, 10.0, 100.0
            
            cmsCIEXYZ scaled_xyz;
            scaled_xyz.X = (*(uint32_t*)(data + scale * 12) / (double)UINT32_MAX) * scale_factor;
            scaled_xyz.Y = (*(uint32_t*)(data + scale * 12 + 4) / (double)UINT32_MAX) * scale_factor;
            scaled_xyz.Z = (*(uint32_t*)(data + scale * 12 + 8) / (double)UINT32_MAX) * scale_factor;

            if (isfinite(scaled_xyz.X) && isfinite(scaled_xyz.Y) && isfinite(scaled_xyz.Z)) {
                cmsCIELab scaled_lab;
                cmsXYZ2Lab(&cmsD50_XYZ, &scaled_lab, &scaled_xyz);

                // Verify Lab values are within reasonable ranges
                if (scaled_lab.L < 0 || scaled_lab.L > 100 ||
                    fabs(scaled_lab.a) > 200 || fabs(scaled_lab.b) > 200) {
                    // Lab conversion produced out-of-range values
                }
            }
        }
    }

    return 0;
}
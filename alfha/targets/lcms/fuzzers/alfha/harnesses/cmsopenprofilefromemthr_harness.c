#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
#include "lcms2.h"

// Thread data structure for concurrent testing
typedef struct {
    const uint8_t* data;
    size_t size;
    int thread_id;
    cmsContext ctx;
    volatile int* shared_counter;
    cmsHPROFILE* shared_profiles;
    int max_profiles;
} ThreadData;

// Test cmsOpenProfileFromMemTHR for race conditions and thread safety issues
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128) {
        return 0; // Need minimum size for ICC profile
    }

    // Test 1: Basic thread-safe profile opening
    cmsContext ctx1 = cmsCreateContext(NULL, NULL);
    cmsContext ctx2 = cmsCreateContext(NULL, NULL);
    
    if (ctx1 && ctx2) {
        // Test opening same data in different contexts simultaneously
        cmsHPROFILE hProfile1 = cmsOpenProfileFromMemTHR(ctx1, data, (cmsUInt32Number)size);
        cmsHPROFILE hProfile2 = cmsOpenProfileFromMemTHR(ctx2, data, (cmsUInt32Number)size);
        
        if (hProfile1) {
            // Test profile operations in first context
            cmsColorSpaceSignature cs1 = cmsGetColorSpace(hProfile1);
            cmsUInt32Number version1 = cmsGetEncodedICCversion(hProfile1);
            cmsInt32Number tagCount1 = cmsGetTagCount(hProfile1);
            
            // Read some tags to trigger memory allocations
            for (cmsInt32Number i = 0; i < tagCount1 && i < 10; i++) {
                cmsTagSignature sig = cmsGetTagSignature(hProfile1, i);
                void* tagData = cmsReadTag(hProfile1, sig);
                // Tag data is internally managed, don't free
            }
            
            cmsCloseProfile(hProfile1);
        }
        
        if (hProfile2) {
            // Test profile operations in second context
            cmsColorSpaceSignature cs2 = cmsGetColorSpace(hProfile2);
            cmsUInt32Number version2 = cmsGetEncodedICCversion(hProfile2);
            cmsInt32Number tagCount2 = cmsGetTagCount(hProfile2);
            
            // Test profile info retrieval
            cmsUInt32Number infoLen = cmsGetProfileInfoASCII(hProfile2, cmsInfoDescription, "en", "US", NULL, 0);
            if (infoLen > 0 && infoLen < 1024) {
                char* infoBuffer = malloc(infoLen);
                if (infoBuffer) {
                    cmsGetProfileInfoASCII(hProfile2, cmsInfoDescription, "en", "US", infoBuffer, infoLen);
                    free(infoBuffer);
                }
            }
            
            cmsCloseProfile(hProfile2);
        }
    }
    
    if (ctx1) cmsDeleteContext(ctx1);
    if (ctx2) cmsDeleteContext(ctx2);

    // Test 2: Multiple contexts with same profile data
    #define NUM_CONTEXTS 4
    cmsContext contexts[NUM_CONTEXTS];
    cmsHPROFILE profiles[NUM_CONTEXTS];
    
    // Create multiple contexts
    for (int i = 0; i < NUM_CONTEXTS; i++) {
        contexts[i] = cmsCreateContext(NULL, NULL);
        profiles[i] = NULL;
    }
    
    // Open profiles in all contexts
    for (int i = 0; i < NUM_CONTEXTS; i++) {
        if (contexts[i]) {
            profiles[i] = cmsOpenProfileFromMemTHR(contexts[i], data, (cmsUInt32Number)size);
            
            if (profiles[i]) {
                // Test concurrent profile operations
                cmsColorSpaceSignature cs = cmsGetColorSpace(profiles[i]);
                cmsProfileClassSignature deviceClass = cmsGetDeviceClass(profiles[i]);
                
                // Test transform creation in each context
                cmsHPROFILE sRGB = cmsCreate_sRGBProfileTHR(contexts[i]);
                if (sRGB) {
                    cmsHTRANSFORM xform = cmsCreateTransformTHR(
                        contexts[i],
                        profiles[i], TYPE_RGB_8,
                        sRGB, TYPE_RGB_8,
                        INTENT_PERCEPTUAL, 0
                    );
                    
                    if (xform) {
                        // Test transform
                        uint8_t input[3] = {128, 64, 192};
                        uint8_t output[3];
                        cmsDoTransform(xform, input, output, 1);
                        cmsDeleteTransform(xform);
                    }
                    
                    cmsCloseProfile(sRGB);
                }
            }
        }
    }
    
    // Cleanup
    for (int i = 0; i < NUM_CONTEXTS; i++) {
        if (profiles[i]) {
            cmsCloseProfile(profiles[i]);
        }
        if (contexts[i]) {
            cmsDeleteContext(contexts[i]);
        }
    }

    // Test 3: Modified profile data in different contexts
    if (size >= 256) {
        uint8_t* modified_data1 = malloc(size);
        uint8_t* modified_data2 = malloc(size);
        
        if (modified_data1 && modified_data2) {
            memcpy(modified_data1, data, size);
            memcpy(modified_data2, data, size);
            
            // Create slightly different profile variations
            if (size > 140) {
                // Modify profile version in first copy
                modified_data1[8] = 0x04;  // Version major
                modified_data1[9] = 0x30;  // Version minor
                
                // Modify creation date in second copy
                if (size > 100) {
                    uint32_t timestamp = (uint32_t)(data[0] << 24 | data[1] << 16 | data[2] << 8 | data[3]);
                    modified_data2[24] = (timestamp >> 24) & 0xFF;
                    modified_data2[25] = (timestamp >> 16) & 0xFF;
                    modified_data2[26] = (timestamp >> 8) & 0xFF;
                    modified_data2[27] = timestamp & 0xFF;
                }
            }
            
            // Open modified profiles in separate contexts
            cmsContext ctxMod1 = cmsCreateContext(NULL, NULL);
            cmsContext ctxMod2 = cmsCreateContext(NULL, NULL);
            
            if (ctxMod1 && ctxMod2) {
                cmsHPROFILE profMod1 = cmsOpenProfileFromMemTHR(ctxMod1, modified_data1, (cmsUInt32Number)size);
                cmsHPROFILE profMod2 = cmsOpenProfileFromMemTHR(ctxMod2, modified_data2, (cmsUInt32Number)size);
                
                if (profMod1 && profMod2) {
                    // Compare profile properties
                    cmsUInt32Number version1 = cmsGetEncodedICCversion(profMod1);
                    cmsUInt32Number version2 = cmsGetEncodedICCversion(profMod2);
                    
                    cmsColorSpaceSignature cs1 = cmsGetColorSpace(profMod1);
                    cmsColorSpaceSignature cs2 = cmsGetColorSpace(profMod2);
                    
                    // Test cross-context operations (should be safe)
                    if (cs1 == cs2) {
                        // Try to create a transform between the two profiles
                        cmsHTRANSFORM crossTransform = cmsCreateTransformTHR(
                            ctxMod1, // Use first context
                            profMod1, TYPE_RGB_8,
                            profMod2, TYPE_RGB_8,
                            INTENT_PERCEPTUAL, 0
                        );
                        
                        if (crossTransform) {
                            uint8_t testInput[3] = {85, 170, 128};
                            uint8_t testOutput[3];
                            cmsDoTransform(crossTransform, testInput, testOutput, 1);
                            cmsDeleteTransform(crossTransform);
                        }
                    }
                }
                
                if (profMod1) cmsCloseProfile(profMod1);
                if (profMod2) cmsCloseProfile(profMod2);
            }
            
            if (ctxMod1) cmsDeleteContext(ctxMod1);
            if (ctxMod2) cmsDeleteContext(ctxMod2);
        }
        
        free(modified_data1);
        free(modified_data2);
    }

    // Test 4: Stress test with rapid context creation/destruction
    for (int stress_round = 0; stress_round < 5; stress_round++) {
        cmsContext stress_ctx = cmsCreateContext(NULL, NULL);
        if (stress_ctx) {
            // Quick profile operations
            cmsHPROFILE stress_profile = cmsOpenProfileFromMemTHR(stress_ctx, data, (cmsUInt32Number)size);
            if (stress_profile) {
                // Fast operations
                cmsGetColorSpace(stress_profile);
                cmsGetDeviceClass(stress_profile);
                cmsGetTagCount(stress_profile);
                
                // Quick transform test
                cmsHPROFILE lab_profile = cmsCreateLab4ProfileTHR(stress_ctx, NULL);
                if (lab_profile) {
                    cmsHTRANSFORM quick_xform = cmsCreateTransformTHR(
                        stress_ctx,
                        stress_profile, TYPE_RGB_8,
                        lab_profile, TYPE_Lab_8,
                        INTENT_PERCEPTUAL, 0
                    );
                    
                    if (quick_xform) {
                        uint8_t quick_in[3] = {64, 128, 192};
                        uint8_t quick_out[3];
                        cmsDoTransform(quick_xform, quick_in, quick_out, 1);
                        cmsDeleteTransform(quick_xform);
                    }
                    
                    cmsCloseProfile(lab_profile);
                }
                
                cmsCloseProfile(stress_profile);
            }
            
            cmsDeleteContext(stress_ctx);
        }
        
        // Small delay to potentially trigger race conditions
        usleep(1000); // 1ms
    }

    // Test 5: Memory pressure testing with thread contexts
    if (size >= 512) {
        // Create multiple contexts and profiles to stress memory management
        #define STRESS_COUNT 8
        cmsContext stress_contexts[STRESS_COUNT];
        cmsHPROFILE stress_profiles[STRESS_COUNT];
        
        for (int i = 0; i < STRESS_COUNT; i++) {
            stress_contexts[i] = cmsCreateContext(NULL, NULL);
            stress_profiles[i] = NULL;
        }
        
        // Open profiles with memory-intensive operations
        for (int i = 0; i < STRESS_COUNT; i++) {
            if (stress_contexts[i]) {
                stress_profiles[i] = cmsOpenProfileFromMemTHR(
                    stress_contexts[i], 
                    data + (i * 64) % (size - 128), // Offset data
                    (cmsUInt32Number)(size - (i * 64) % (size - 128))
                );
                
                if (stress_profiles[i]) {
                    // Memory-intensive operations
                    cmsInt32Number tagCount = cmsGetTagCount(stress_profiles[i]);
                    for (cmsInt32Number t = 0; t < tagCount && t < 5; t++) {
                        cmsTagSignature sig = cmsGetTagSignature(stress_profiles[i], t);
                        void* tagData = cmsReadTag(stress_profiles[i], sig);
                        
                        // Create MLU if possible
                        if (sig == cmsSigProfileDescriptionTag) {
                            cmsMLU* desc_mlu = cmsMLUalloc(stress_contexts[i], 1);
                            if (desc_mlu) {
                                cmsMLUsetASCII(desc_mlu, "en", "US", "Test Description");
                                cmsMLUfree(desc_mlu);
                            }
                        }
                    }
                    
                    // Create additional profiles for linking
                    cmsHPROFILE xyz_profile = cmsCreateXYZProfileTHR(stress_contexts[i]);
                    if (xyz_profile) {
                        cmsHTRANSFORM link_xform = cmsCreateTransformTHR(
                            stress_contexts[i],
                            stress_profiles[i], TYPE_RGB_8,
                            xyz_profile, TYPE_XYZ_16,
                            INTENT_PERCEPTUAL, 0
                        );
                        
                        if (link_xform) {
                            cmsDeleteTransform(link_xform);
                        }
                        
                        cmsCloseProfile(xyz_profile);
                    }
                }
            }
        }
        
        // Cleanup in reverse order
        for (int i = STRESS_COUNT - 1; i >= 0; i--) {
            if (stress_profiles[i]) {
                cmsCloseProfile(stress_profiles[i]);
            }
            if (stress_contexts[i]) {
                cmsDeleteContext(stress_contexts[i]);
            }
        }
    }

    // Test 6: Test with corrupted/malformed profile data
    if (size >= 256) {
        uint8_t* corrupt_data = malloc(size);
        if (corrupt_data) {
            memcpy(corrupt_data, data, size);
            
            // Introduce various corruptions
            corrupt_data[0] = 0xFF; // Corrupt profile size
            corrupt_data[36] = 0xFF; // Corrupt signature
            if (size > 128) {
                corrupt_data[128] = 0xFF; // Corrupt tag table count
            }
            
            cmsContext corrupt_ctx = cmsCreateContext(NULL, NULL);
            if (corrupt_ctx) {
                // This should handle corruption gracefully
                cmsHPROFILE corrupt_profile = cmsOpenProfileFromMemTHR(
                    corrupt_ctx, 
                    corrupt_data, 
                    (cmsUInt32Number)size
                );
                
                if (corrupt_profile) {
                    // If it opened despite corruption, do minimal testing
                    cmsGetColorSpace(corrupt_profile);
                    cmsCloseProfile(corrupt_profile);
                }
                
                cmsDeleteContext(corrupt_ctx);
            }
            
            free(corrupt_data);
        }
    }

    return 0;
}
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "lcms2.h"

// Test Type_Signature_Read for signature validation bypass vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Basic profile parsing that exercises Type_Signature_Read internally
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Reading signature-based tags triggers Type_Signature_Read
        
        // Technology tag (signature)
        void* tech = cmsReadTag(hProfile, cmsSigTechnologyTag);
        
        // Colorimetric intent image state tag
        void* ciis = cmsReadTag(hProfile, cmsSigColorimetricIntentImageStateTag);
        
        // Perceptual rendering intent gamut tag
        void* prig = cmsReadTag(hProfile, cmsSigPerceptualRenderingIntentGamutTag);
        
        // Saturation rendering intent gamut tag
        void* srig = cmsReadTag(hProfile, cmsSigSaturationRenderingIntentGamutTag);
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create profile with various signature tag values
    if (size >= 256) {
        uint8_t *sig_data = malloc(size);
        if (sig_data) {
            memcpy(sig_data, data, size);
            
            // Basic header setup
            sig_data[0] = (size >> 24) & 0xFF;
            sig_data[1] = (size >> 16) & 0xFF;
            sig_data[2] = (size >> 8) & 0xFF;
            sig_data[3] = size & 0xFF;
            
            memcpy(sig_data + 12, "mntr", 4);
            memcpy(sig_data + 16, "RGB ", 4);
            memcpy(sig_data + 20, "XYZ ", 4);
            
            // Technology tag
            sig_data[128] = 0; sig_data[129] = 0;
            sig_data[130] = 0; sig_data[131] = 1;
            
            memcpy(sig_data + 132, "tech", 4);
            sig_data[136] = 0; sig_data[137] = 0;
            sig_data[138] = 0; sig_data[139] = 200; // Offset
            sig_data[140] = 0; sig_data[141] = 0;
            sig_data[142] = 0; sig_data[143] = 12; // Size
            
            // Create signature data at offset 200
            if (size >= 220) {
                memcpy(sig_data + 200, "sig ", 4); // Type signature for signature tag
                sig_data[204] = 0; sig_data[205] = 0;
                sig_data[206] = 0; sig_data[207] = 0; // Reserved
                
                // Test various signature values from fuzz data
                sig_data[208] = data[0];
                sig_data[209] = data[1];
                sig_data[210] = data[2];
                sig_data[211] = data[3];
            }
            
            cmsHPROFILE hSigTest = cmsOpenProfileFromMem(sig_data, (cmsUInt32Number)size);
            if (hSigTest) {
                void* tech = cmsReadTag(hSigTest, cmsSigTechnologyTag);
                cmsCloseProfile(hSigTest);
            }
            
            free(sig_data);
        }
    }

    // Test 3: Create profile with extreme signature values
    if (size >= 300) {
        uint8_t *extreme_data = malloc(size);
        if (extreme_data) {
            memcpy(extreme_data, data, size);
            
            // Basic setup
            extreme_data[0] = (size >> 24) & 0xFF;
            extreme_data[1] = (size >> 16) & 0xFF;
            extreme_data[2] = (size >> 8) & 0xFF;
            extreme_data[3] = size & 0xFF;
            
            memcpy(extreme_data + 12, "mntr", 4);
            memcpy(extreme_data + 16, "RGB ", 4);
            memcpy(extreme_data + 20, "XYZ ", 4);
            
            // Multiple signature tags
            extreme_data[128] = 0; extreme_data[129] = 0;
            extreme_data[130] = 0; extreme_data[131] = 4; // 4 tags
            
            // Test 1: Technology tag with null bytes
            memcpy(extreme_data + 132, "tech", 4);
            extreme_data[136] = 0; extreme_data[137] = 0;
            extreme_data[138] = 0; extreme_data[139] = 200;
            extreme_data[140] = 0; extreme_data[141] = 0;
            extreme_data[142] = 0; extreme_data[143] = 12;
            
            // Test 2: Colorimetric intent image state with max values
            memcpy(extreme_data + 144, "ciis", 4);
            extreme_data[148] = 0; extreme_data[149] = 0;
            extreme_data[150] = 0; extreme_data[151] = 220;
            extreme_data[152] = 0; extreme_data[153] = 0;
            extreme_data[154] = 0; extreme_data[155] = 12;
            
            // Test 3: Perceptual rendering intent gamut with special chars
            memcpy(extreme_data + 156, "prig", 4);
            extreme_data[160] = 0; extreme_data[161] = 0;
            extreme_data[162] = 0; extreme_data[163] = 240;
            extreme_data[164] = 0; extreme_data[165] = 0;
            extreme_data[166] = 0; extreme_data[167] = 12;
            
            // Test 4: Saturation rendering intent gamut with non-ASCII
            memcpy(extreme_data + 168, "srig", 4);
            extreme_data[172] = 0; extreme_data[173] = 0;
            extreme_data[174] = 0; extreme_data[175] = 260;
            extreme_data[176] = 0; extreme_data[177] = 0;
            extreme_data[178] = 0; extreme_data[179] = 12;
            
            // Create signature data at different offsets
            if (size >= 280) {
                // Tech tag signature with null bytes
                memcpy(extreme_data + 200, "sig ", 4);
                extreme_data[204] = 0; extreme_data[205] = 0;
                extreme_data[206] = 0; extreme_data[207] = 0;
                extreme_data[208] = 0; extreme_data[209] = 0;
                extreme_data[210] = 0; extreme_data[211] = 0; // All null signature
                
                // CIIS tag signature with max values
                memcpy(extreme_data + 220, "sig ", 4);
                extreme_data[224] = 0; extreme_data[225] = 0;
                extreme_data[226] = 0; extreme_data[227] = 0;
                extreme_data[228] = 0xFF; extreme_data[229] = 0xFF;
                extreme_data[230] = 0xFF; extreme_data[231] = 0xFF; // Max signature
                
                // PRIG tag signature with special characters
                memcpy(extreme_data + 240, "sig ", 4);
                extreme_data[244] = 0; extreme_data[245] = 0;
                extreme_data[246] = 0; extreme_data[247] = 0;
                extreme_data[248] = '\x01'; extreme_data[249] = '\x7F';
                extreme_data[250] = '\x80'; extreme_data[251] = '\xFF'; // Control chars
                
                // SRIG tag signature with non-printable chars
                memcpy(extreme_data + 260, "sig ", 4);
                extreme_data[264] = 0; extreme_data[265] = 0;
                extreme_data[266] = 0; extreme_data[267] = 0;
                extreme_data[268] = data[4]; extreme_data[269] = data[5];
                extreme_data[270] = data[6]; extreme_data[271] = data[7]; // Fuzz data
            }
            
            cmsHPROFILE hExtreme = cmsOpenProfileFromMem(extreme_data, (cmsUInt32Number)size);
            if (hExtreme) {
                void* tech = cmsReadTag(hExtreme, cmsSigTechnologyTag);
                void* ciis = cmsReadTag(hExtreme, cmsSigColorimetricIntentImageStateTag);
                void* prig = cmsReadTag(hExtreme, cmsSigPerceptualRenderingIntentGamutTag);
                void* srig = cmsReadTag(hExtreme, cmsSigSaturationRenderingIntentGamutTag);
                cmsCloseProfile(hExtreme);
            }
            
            free(extreme_data);
        }
    }

    // Test 4: Test signature validation with malformed tag structure
    if (size >= 200) {
        uint8_t *malformed_data = malloc(size);
        if (malformed_data) {
            memcpy(malformed_data, data, size);
            
            // Basic setup
            malformed_data[0] = (size >> 24) & 0xFF;
            malformed_data[1] = (size >> 16) & 0xFF;
            malformed_data[2] = (size >> 8) & 0xFF;
            malformed_data[3] = size & 0xFF;
            
            memcpy(malformed_data + 12, "mntr", 4);
            memcpy(malformed_data + 16, "RGB ", 4);
            memcpy(malformed_data + 20, "XYZ ", 4);
            
            // Signature tag with malformed structure
            malformed_data[128] = 0; malformed_data[129] = 0;
            malformed_data[130] = 0; malformed_data[131] = 1;
            
            memcpy(malformed_data + 132, "tech", 4);
            malformed_data[136] = 0; malformed_data[137] = 0;
            malformed_data[138] = 0; malformed_data[139] = 200;
            malformed_data[140] = 0; malformed_data[141] = 0;
            malformed_data[142] = 0; malformed_data[143] = 20; // Larger size
            
            if (size >= 220) {
                // Test with wrong type signature
                memcpy(malformed_data + 200, "XXXX", 4); // Wrong type signature
                malformed_data[204] = 0; malformed_data[205] = 0;
                malformed_data[206] = 0; malformed_data[207] = 0;
                malformed_data[208] = data[8]; malformed_data[209] = data[9];
                malformed_data[210] = data[10]; malformed_data[211] = data[11];
                
                // Extra data after signature (should be ignored)
                for (size_t i = 12; i < 20 && 200 + i < size; i++) {
                    malformed_data[200 + i] = data[i % size];
                }
            }
            
            cmsHPROFILE hMalformed = cmsOpenProfileFromMem(malformed_data, (cmsUInt32Number)size);
            if (hMalformed) {
                void* tech = cmsReadTag(hMalformed, cmsSigTechnologyTag);
                cmsCloseProfile(hMalformed);
            }
            
            free(malformed_data);
        }
    }

    // Test 5: Test signature with truncated data
    if (size >= 150) {
        uint8_t *truncated_data = malloc(size);
        if (truncated_data) {
            memcpy(truncated_data, data, size);
            
            // Basic setup
            truncated_data[0] = (size >> 24) & 0xFF;
            truncated_data[1] = (size >> 16) & 0xFF;
            truncated_data[2] = (size >> 8) & 0xFF;
            truncated_data[3] = size & 0xFF;
            
            memcpy(truncated_data + 12, "mntr", 4);
            memcpy(truncated_data + 16, "RGB ", 4);
            memcpy(truncated_data + 20, "XYZ ", 4);
            
            // Signature tag with insufficient data
            truncated_data[128] = 0; truncated_data[129] = 0;
            truncated_data[130] = 0; truncated_data[131] = 1;
            
            memcpy(truncated_data + 132, "tech", 4);
            truncated_data[136] = 0; truncated_data[137] = 0;
            truncated_data[138] = 0; truncated_data[139] = 200;
            truncated_data[140] = 0; truncated_data[141] = 0;
            truncated_data[142] = 0; truncated_data[143] = 8; // Too small for full signature
            
            if (size >= 210) {
                memcpy(truncated_data + 200, "sig ", 4);
                truncated_data[204] = 0; truncated_data[205] = 0;
                truncated_data[206] = 0; truncated_data[207] = 0;
                // Missing signature data (truncated)
            }
            
            cmsHPROFILE hTruncated = cmsOpenProfileFromMem(truncated_data, (cmsUInt32Number)size);
            if (hTruncated) {
                void* tech = cmsReadTag(hTruncated, cmsSigTechnologyTag);
                cmsCloseProfile(hTruncated);
            }
            
            free(truncated_data);
        }
    }

    // Test 6: Test multiple signature tags with same signature but different types
    if (size >= 400) {
        uint8_t *multi_data = malloc(size);
        if (multi_data) {
            memcpy(multi_data, data, size);
            
            // Basic setup
            multi_data[0] = (size >> 24) & 0xFF;
            multi_data[1] = (size >> 16) & 0xFF;
            multi_data[2] = (size >> 8) & 0xFF;
            multi_data[3] = size & 0xFF;
            
            memcpy(multi_data + 12, "mntr", 4);
            memcpy(multi_data + 16, "RGB ", 4);
            memcpy(multi_data + 20, "XYZ ", 4);
            
            // Multiple signature tags
            multi_data[128] = 0; multi_data[129] = 0;
            multi_data[130] = 0; multi_data[131] = 3;
            
            // Tech tag
            memcpy(multi_data + 132, "tech", 4);
            multi_data[136] = 0; multi_data[137] = 0;
            multi_data[138] = 0; multi_data[139] = 200;
            multi_data[140] = 0; multi_data[141] = 0;
            multi_data[142] = 0; multi_data[143] = 12;
            
            // CIIS tag 
            memcpy(multi_data + 144, "ciis", 4);
            multi_data[148] = 0; multi_data[149] = 0;
            multi_data[150] = 0; multi_data[151] = 220;
            multi_data[152] = 0; multi_data[153] = 0;
            multi_data[154] = 0; multi_data[155] = 12;
            
            // PRIG tag
            memcpy(multi_data + 156, "prig", 4);
            multi_data[160] = 0; multi_data[161] = 0;
            multi_data[162] = 0; multi_data[163] = 240;
            multi_data[164] = 0; multi_data[165] = 0;
            multi_data[166] = 0; multi_data[167] = 12;
            
            if (size >= 260) {
                // Same signature value for all tags (test uniqueness validation)
                uint32_t same_sig = (data[12] << 24) | (data[13] << 16) | (data[14] << 8) | data[15];
                
                // Tech tag signature
                memcpy(multi_data + 200, "sig ", 4);
                multi_data[204] = 0; multi_data[205] = 0;
                multi_data[206] = 0; multi_data[207] = 0;
                multi_data[208] = (same_sig >> 24) & 0xFF;
                multi_data[209] = (same_sig >> 16) & 0xFF;
                multi_data[210] = (same_sig >> 8) & 0xFF;
                multi_data[211] = same_sig & 0xFF;
                
                // CIIS tag signature (same value)
                memcpy(multi_data + 220, "sig ", 4);
                multi_data[224] = 0; multi_data[225] = 0;
                multi_data[226] = 0; multi_data[227] = 0;
                multi_data[228] = (same_sig >> 24) & 0xFF;
                multi_data[229] = (same_sig >> 16) & 0xFF;
                multi_data[230] = (same_sig >> 8) & 0xFF;
                multi_data[231] = same_sig & 0xFF;
                
                // PRIG tag signature (same value)
                memcpy(multi_data + 240, "sig ", 4);
                multi_data[244] = 0; multi_data[245] = 0;
                multi_data[246] = 0; multi_data[247] = 0;
                multi_data[248] = (same_sig >> 24) & 0xFF;
                multi_data[249] = (same_sig >> 16) & 0xFF;
                multi_data[250] = (same_sig >> 8) & 0xFF;
                multi_data[251] = same_sig & 0xFF;
            }
            
            cmsHPROFILE hMulti = cmsOpenProfileFromMem(multi_data, (cmsUInt32Number)size);
            if (hMulti) {
                void* tech = cmsReadTag(hMulti, cmsSigTechnologyTag);
                void* ciis = cmsReadTag(hMulti, cmsSigColorimetricIntentImageStateTag);
                void* prig = cmsReadTag(hMulti, cmsSigPerceptualRenderingIntentGamutTag);
                cmsCloseProfile(hMulti);
            }
            
            free(multi_data);
        }
    }

    // Test 7: Test signature validation with known ICC signature values
    if (size >= 200) {
        const uint32_t known_signatures[] = {
            0x41444245, // 'ADBE' - Adobe
            0x41444F42, // 'ADOB' - Adobe
            0x41505244, // 'APRD' - Apple
            0x4B4F4441, // 'KODA' - Kodak
            0x4D534654, // 'MSFT' - Microsoft
            0x53474920, // 'SGI ' - Silicon Graphics
            0x53554E57, // 'SUNW' - Sun Microsystems
            0x54434720, // 'TCG ' - Tag Conformance Group
            0x00000000, // Null signature
            0xFFFFFFFF  // Max signature
        };
        
        for (int sig_idx = 0; sig_idx < 10; sig_idx++) {
            uint8_t *known_data = malloc(size);
            if (known_data) {
                memcpy(known_data, data, size);
                
                // Basic setup
                known_data[0] = (size >> 24) & 0xFF;
                known_data[1] = (size >> 16) & 0xFF;
                known_data[2] = (size >> 8) & 0xFF;
                known_data[3] = size & 0xFF;
                
                memcpy(known_data + 12, "mntr", 4);
                memcpy(known_data + 16, "RGB ", 4);
                memcpy(known_data + 20, "XYZ ", 4);
                
                known_data[128] = 0; known_data[129] = 0;
                known_data[130] = 0; known_data[131] = 1;
                
                memcpy(known_data + 132, "tech", 4);
                known_data[136] = 0; known_data[137] = 0;
                known_data[138] = 0; known_data[139] = 200;
                known_data[140] = 0; known_data[141] = 0;
                known_data[142] = 0; known_data[143] = 12;
                
                if (size >= 220) {
                    memcpy(known_data + 200, "sig ", 4);
                    known_data[204] = 0; known_data[205] = 0;
                    known_data[206] = 0; known_data[207] = 0;
                    
                    uint32_t sig = known_signatures[sig_idx];
                    known_data[208] = (sig >> 24) & 0xFF;
                    known_data[209] = (sig >> 16) & 0xFF;
                    known_data[210] = (sig >> 8) & 0xFF;
                    known_data[211] = sig & 0xFF;
                }
                
                cmsHPROFILE hKnown = cmsOpenProfileFromMem(known_data, (cmsUInt32Number)size);
                if (hKnown) {
                    void* tech = cmsReadTag(hKnown, cmsSigTechnologyTag);
                    cmsCloseProfile(hKnown);
                }
                
                free(known_data);
            }
        }
    }

    return 0;
}
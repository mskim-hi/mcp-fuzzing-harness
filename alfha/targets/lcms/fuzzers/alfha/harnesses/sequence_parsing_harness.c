#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test Type_ProfileSequenceDesc_Read for profile sequence description parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Basic profile opening to trigger sequence description parsing
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Read tag that contains profile sequence description
        void* seqDesc = cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
        void* pseq = cmsReadTag(hProfile, cmsSigProfileSequenceTag);
        
        // Test all tags to find potential sequence structures
        cmsInt32Number tagCount = cmsGetTagCount(hProfile);
        for (cmsInt32Number i = 0; i < tagCount && i < 50; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            
            // These tags may contain sequence data
            if (sig == cmsSigProfileSequenceDescTag || sig == cmsSigProfileSequenceTag) {
                void* tagData = cmsReadTag(hProfile, sig);
                // Reading triggers Type_ProfileSequenceDesc_Read
            }
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic profile sequence description data
    if (size >= 512) {
        uint8_t *crafted_data = malloc(size);
        if (crafted_data) {
            memcpy(crafted_data, data, size);
            
            // Create basic ICC profile header
            if (size >= 128) {
                // Set profile size
                crafted_data[0] = (size >> 24) & 0xFF;
                crafted_data[1] = (size >> 16) & 0xFF;
                crafted_data[2] = (size >> 8) & 0xFF;
                crafted_data[3] = size & 0xFF;
                
                // Set device class and color spaces
                memcpy(crafted_data + 12, "mntr", 4);
                memcpy(crafted_data + 16, "RGB ", 4);
                memcpy(crafted_data + 20, "XYZ ", 4);
                
                // Add tag table with profile sequence description
                if (size >= 200) {
                    // Set tag count to 1
                    crafted_data[128] = 0; crafted_data[129] = 0;
                    crafted_data[130] = 0; crafted_data[131] = 1;
                    
                    // Add profile sequence description tag
                    memcpy(crafted_data + 132, "pseq", 4);
                    crafted_data[136] = 0; crafted_data[137] = 0;
                    crafted_data[138] = 0; crafted_data[139] = 200; // Offset
                    crafted_data[140] = (size - 200) >> 24;
                    crafted_data[141] = (size - 200) >> 16;
                    crafted_data[142] = (size - 200) >> 8;
                    crafted_data[143] = (size - 200) & 0xFF; // Size
                    
                    // Create profile sequence description data at offset 200
                    if (size > 300) {
                        memcpy(crafted_data + 200, "pseq", 4); // Type signature
                        crafted_data[204] = 0; crafted_data[205] = 0;
                        crafted_data[206] = 0; crafted_data[207] = 0; // Reserved
                        
                        // Number of profile descriptions - extract from fuzz data
                        uint32_t desc_count = (data[0] % 16) + 1; // 1-16 descriptions
                        crafted_data[208] = (desc_count >> 24) & 0xFF;
                        crafted_data[209] = (desc_count >> 16) & 0xFF;
                        crafted_data[210] = (desc_count >> 8) & 0xFF;
                        crafted_data[211] = desc_count & 0xFF;
                        
                        // Add profile descriptions
                        size_t desc_offset = 212;
                        
                        for (uint32_t i = 0; i < desc_count && desc_offset + 84 <= size; i++) {
                            // Device manufacturer (4 bytes)
                            crafted_data[desc_offset] = data[(i * 32) % size];
                            crafted_data[desc_offset + 1] = data[(i * 32 + 1) % size];
                            crafted_data[desc_offset + 2] = data[(i * 32 + 2) % size];
                            crafted_data[desc_offset + 3] = data[(i * 32 + 3) % size];
                            
                            // Device model (4 bytes)
                            crafted_data[desc_offset + 4] = data[(i * 32 + 4) % size];
                            crafted_data[desc_offset + 5] = data[(i * 32 + 5) % size];
                            crafted_data[desc_offset + 6] = data[(i * 32 + 6) % size];
                            crafted_data[desc_offset + 7] = data[(i * 32 + 7) % size];
                            
                            // Device attributes (8 bytes)
                            for (int j = 0; j < 8; j++) {
                                crafted_data[desc_offset + 8 + j] = data[(i * 32 + 8 + j) % size];
                            }
                            
                            // Technology signature (4 bytes)
                            crafted_data[desc_offset + 16] = data[(i * 32 + 16) % size];
                            crafted_data[desc_offset + 17] = data[(i * 32 + 17) % size];
                            crafted_data[desc_offset + 18] = data[(i * 32 + 18) % size];
                            crafted_data[desc_offset + 19] = data[(i * 32 + 19) % size];
                            
                            // Device manufacturer description (MLU - 4 byte offset)
                            uint32_t mfg_desc_offset = desc_offset + 84 + i * 100; // Spread them out
                            crafted_data[desc_offset + 20] = (mfg_desc_offset >> 24) & 0xFF;
                            crafted_data[desc_offset + 21] = (mfg_desc_offset >> 16) & 0xFF;
                            crafted_data[desc_offset + 22] = (mfg_desc_offset >> 8) & 0xFF;
                            crafted_data[desc_offset + 23] = mfg_desc_offset & 0xFF;
                            
                            // Device model description (MLU - 4 byte offset)
                            uint32_t model_desc_offset = mfg_desc_offset + 50;
                            crafted_data[desc_offset + 24] = (model_desc_offset >> 24) & 0xFF;
                            crafted_data[desc_offset + 25] = (model_desc_offset >> 16) & 0xFF;
                            crafted_data[desc_offset + 26] = (model_desc_offset >> 8) & 0xFF;
                            crafted_data[desc_offset + 27] = model_desc_offset & 0xFF;
                            
                            desc_offset += 28; // Each description is 28 bytes
                        }
                        
                        // Add some MLU data for the descriptions if space allows
                        size_t mlu_offset = desc_offset + 84;
                        for (uint32_t i = 0; i < desc_count && mlu_offset + 50 < size; i++) {
                            // Simple MLU structure
                            if (mlu_offset + 32 < size) {
                                memcpy(crafted_data + mlu_offset, "mluc", 4);
                                crafted_data[mlu_offset + 4] = 0; // Reserved
                                crafted_data[mlu_offset + 5] = 0;
                                crafted_data[mlu_offset + 6] = 0;
                                crafted_data[mlu_offset + 7] = 0;
                                
                                // 1 record
                                crafted_data[mlu_offset + 8] = 0;
                                crafted_data[mlu_offset + 9] = 0;
                                crafted_data[mlu_offset + 10] = 0;
                                crafted_data[mlu_offset + 11] = 1;
                                
                                // Record size 12
                                crafted_data[mlu_offset + 12] = 0;
                                crafted_data[mlu_offset + 13] = 0;
                                crafted_data[mlu_offset + 14] = 0;
                                crafted_data[mlu_offset + 15] = 12;
                                
                                // Language/Country
                                crafted_data[mlu_offset + 16] = 'e';
                                crafted_data[mlu_offset + 17] = 'n';
                                crafted_data[mlu_offset + 18] = 'U';
                                crafted_data[mlu_offset + 19] = 'S';
                                
                                // String length
                                crafted_data[mlu_offset + 20] = 0;
                                crafted_data[mlu_offset + 21] = 0;
                                crafted_data[mlu_offset + 22] = 0;
                                crafted_data[mlu_offset + 23] = 10;
                                
                                // String offset
                                crafted_data[mlu_offset + 24] = 0;
                                crafted_data[mlu_offset + 25] = 0;
                                crafted_data[mlu_offset + 26] = 0;
                                crafted_data[mlu_offset + 27] = 30;
                                
                                // String data "Test\0\0\0\0\0"
                                if (mlu_offset + 40 < size) {
                                    memcpy(crafted_data + mlu_offset + 30, "Test", 4);
                                    crafted_data[mlu_offset + 34] = 0;
                                    crafted_data[mlu_offset + 35] = 0;
                                    crafted_data[mlu_offset + 36] = 0;
                                    crafted_data[mlu_offset + 37] = 0;
                                    crafted_data[mlu_offset + 38] = 0;
                                    crafted_data[mlu_offset + 39] = 0;
                                }
                                
                                mlu_offset += 100; // Space for next MLU
                            }
                        }
                    }
                }
            }
            
            // Test the crafted profile
            cmsHPROFILE hCrafted = cmsOpenProfileFromMem(crafted_data, (cmsUInt32Number)size);
            if (hCrafted) {
                void* pseq = cmsReadTag(hCrafted, cmsSigProfileSequenceTag);
                cmsCloseProfile(hCrafted);
            }
            
            free(crafted_data);
        }
    }

    // Test 3: Corrupt profile sequence structures to test bounds checking
    if (size >= 256) {
        uint8_t *modified_data = malloc(size);
        if (modified_data) {
            memcpy(modified_data, data, size);
            
            // Look for profile sequence type signatures
            for (size_t i = 0; i < size - 12; i++) {
                if (modified_data[i] == 'p' && modified_data[i+1] == 's' &&
                    modified_data[i+2] == 'e' && modified_data[i+3] == 'q') {
                    
                    // Found profile sequence, test corruptions
                    if (i + 12 < size) {
                        // Test 1: Corrupt number of descriptions (bytes 8-11)
                        uint32_t original_count = (modified_data[i+8] << 24) |
                                                (modified_data[i+9] << 16) |
                                                (modified_data[i+10] << 8) |
                                                modified_data[i+11];
                        
                        // Test with extremely large count
                        modified_data[i+8] = 0xFF;
                        modified_data[i+9] = 0xFF;
                        modified_data[i+10] = 0xFF;
                        modified_data[i+11] = 0xFF;
                        cmsHPROFILE hMod1 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod1) cmsCloseProfile(hMod1);
                        
                        // Test with zero count
                        memcpy(modified_data, data, size);
                        modified_data[i+8] = 0x00;
                        modified_data[i+9] = 0x00;
                        modified_data[i+10] = 0x00;
                        modified_data[i+11] = 0x00;
                        cmsHPROFILE hMod2 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod2) cmsCloseProfile(hMod2);
                        
                        // Test with moderate large count
                        memcpy(modified_data, data, size);
                        modified_data[i+8] = 0x00;
                        modified_data[i+9] = 0x00;
                        modified_data[i+10] = 0x01;
                        modified_data[i+11] = 0x00; // 256 descriptions
                        cmsHPROFILE hMod3 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod3) cmsCloseProfile(hMod3);
                        
                        // Test 2: Corrupt MLU offsets in descriptions if there's space
                        if (i + 40 < size && original_count > 0) {
                            memcpy(modified_data, data, size);
                            
                            // Corrupt device manufacturer description offset (bytes 20-23)
                            modified_data[i+20] = 0xFF;
                            modified_data[i+21] = 0xFF;
                            modified_data[i+22] = 0xFF;
                            modified_data[i+23] = 0xFF;
                            cmsHPROFILE hMod4 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod4) cmsCloseProfile(hMod4);
                            
                            // Corrupt device model description offset (bytes 24-27)
                            memcpy(modified_data, data, size);
                            modified_data[i+24] = 0xFF;
                            modified_data[i+25] = 0xFF;
                            modified_data[i+26] = 0xFF;
                            modified_data[i+27] = 0xFF;
                            cmsHPROFILE hMod5 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod5) cmsCloseProfile(hMod5);
                            
                            // Test 3: Corrupt device attributes
                            memcpy(modified_data, data, size);
                            for (int j = 0; j < 8 && i + 8 + j < size; j++) {
                                modified_data[i + 8 + j] = 0xFF;
                            }
                            cmsHPROFILE hMod6 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod6) cmsCloseProfile(hMod6);
                        }
                    }
                    
                    break; // Only test first sequence found
                }
            }
            
            free(modified_data);
        }
    }

    // Test 4: Create profile sequence programmatically with extreme values
    if (size >= 128) {
        cmsHPROFILE hTestProfile = cmsCreateProfilePlaceholder(NULL);
        if (hTestProfile) {
            // Extract number of sequences from fuzz data
            cmsUInt32Number seqCount = (data[0] % 8) + 1; // 1-8 sequences
            
            cmsSEQ* seq = cmsAllocProfileSequenceDescription(NULL, seqCount);
            if (seq) {
                // Fill sequence descriptions with fuzz data
                for (cmsUInt32Number i = 0; i < seqCount && i * 64 < size; i++) {
                    // Device manufacturer signature
                    seq->seq[i].deviceMfg = (data[i * 64] << 24) |
                                           (data[i * 64 + 1] << 16) |
                                           (data[i * 64 + 2] << 8) |
                                           data[i * 64 + 3];
                    
                    // Device model signature
                    seq->seq[i].deviceModel = (data[i * 64 + 4] << 24) |
                                             (data[i * 64 + 5] << 16) |
                                             (data[i * 64 + 6] << 8) |
                                             data[i * 64 + 7];
                    
                    // Device attributes
                    seq->seq[i].attributes = ((cmsUInt64Number)data[i * 64 + 8] << 56) |
                                           ((cmsUInt64Number)data[i * 64 + 9] << 48) |
                                           ((cmsUInt64Number)data[i * 64 + 10] << 40) |
                                           ((cmsUInt64Number)data[i * 64 + 11] << 32) |
                                           ((cmsUInt64Number)data[i * 64 + 12] << 24) |
                                           ((cmsUInt64Number)data[i * 64 + 13] << 16) |
                                           ((cmsUInt64Number)data[i * 64 + 14] << 8) |
                                           (cmsUInt64Number)data[i * 64 + 15];
                    
                    // Technology signature
                    seq->seq[i].technology = (data[i * 64 + 16] << 24) |
                                           (data[i * 64 + 17] << 16) |
                                           (data[i * 64 + 18] << 8) |
                                           data[i * 64 + 19];
                    
                    // Create MLU descriptions from fuzz data
                    seq->seq[i].Manufacturer = cmsMLUalloc(NULL, 1);
                    if (seq->seq[i].Manufacturer) {
                        wchar_t mfgText[64];
                        size_t textLen = (data[i * 64 + 20] % 32) + 1;
                        
                        for (size_t j = 0; j < textLen && j < 63; j++) {
                            wchar_t wc = (wchar_t)data[i * 64 + 21 + j];
                            if (wc == 0) wc = L'M';
                            if (wc > 0xD7FF && wc < 0xE000) wc = L'N';
                            if (wc > 0xFFFD) wc = L'O';
                            mfgText[j] = wc;
                        }
                        mfgText[textLen] = L'\0';
                        
                        cmsMLUsetWide(seq->seq[i].Manufacturer, "en", "US", mfgText);
                    }
                    
                    seq->seq[i].Model = cmsMLUalloc(NULL, 1);
                    if (seq->seq[i].Model) {
                        wchar_t modelText[64];
                        size_t textLen = (data[i * 64 + 54] % 32) + 1;
                        
                        for (size_t j = 0; j < textLen && j < 63 && i * 64 + 55 + j < size; j++) {
                            wchar_t wc = (wchar_t)data[i * 64 + 55 + j];
                            if (wc == 0) wc = L'P';
                            if (wc > 0xD7FF && wc < 0xE000) wc = L'Q';
                            if (wc > 0xFFFD) wc = L'R';
                            modelText[j] = wc;
                        }
                        modelText[textLen] = L'\0';
                        
                        cmsMLUsetWide(seq->seq[i].Model, "en", "US", modelText);
                    }
                }
                
                // Write sequence to profile
                cmsWriteTag(hTestProfile, cmsSigProfileSequenceDescTag, seq);
                
                // Try to read it back to trigger parsing
                void* readBack = cmsReadTag(hTestProfile, cmsSigProfileSequenceDescTag);
                
                cmsFreeProfileSequenceDescription(seq);
            }
            
            cmsCloseProfile(hTestProfile);
        }
    }

    return 0;
}
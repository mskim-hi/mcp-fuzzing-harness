#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test Type_Text_Read and Type_MLU_Read for string handling vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 32) {
        return 0;
    }

    // Test 1: Basic profile opening to trigger string parsing
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Read tags that commonly contain text/string data
        cmsInt32Number i, n;
        cmsTagSignature sig;
        
        n = cmsGetTagCount(hProfile);
        for (i = 0; i < n && i < 50; i++) { // Limit iterations
            sig = cmsGetTagSignature(hProfile, i);
            
            // These tags commonly contain text or multilingual text
            if (sig == cmsSigProfileDescriptionTag || sig == cmsSigDeviceMfgDescTag ||
                sig == cmsSigDeviceModelDescTag || sig == cmsSigCopyrightTag ||
                sig == cmsSigCharTargetTag || sig == cmsSigViewingCondDescTag ||
                sig == cmsSigMeasurementTag || sig == cmsSigTechnologyTag ||
                sig == cmsSigColorantTableTag || sig == cmsSigColorantTableOutTag) {
                
                void* tagData = cmsReadTag(hProfile, sig);
                // Reading these tags triggers Type_Text_Read or Type_MLU_Read
            }
        }
        
        // Test profile info retrieval which exercises string handling
        wchar_t* text;
        cmsInt32Number len;
        cmsContext id = NULL;
        
        // Test various info types
        cmsInfoType infoTypes[] = {
            cmsInfoDescription, cmsInfoManufacturer, cmsInfoModel,
            cmsInfoCopyright, cmsInfoTechnology
        };
        
        for (int j = 0; j < 5; j++) {
            len = cmsGetProfileInfo(hProfile, infoTypes[j], "en", "US", NULL, 0);
            if (len > 0 && len < 0x10000) { // Reasonable size check
                text = (wchar_t*)_cmsMalloc(id, len);
                if (text != NULL) {
                    cmsGetProfileInfo(hProfile, infoTypes[j], "en", "US", text, len);
                    _cmsFree(id, text);
                }
            }
            
            // Test with different language codes
            len = cmsGetProfileInfo(hProfile, infoTypes[j], "de", "DE", NULL, 0);
            if (len > 0 && len < 0x10000) {
                text = (wchar_t*)_cmsMalloc(id, len);
                if (text != NULL) {
                    cmsGetProfileInfo(hProfile, infoTypes[j], "de", "DE", text, len);
                    _cmsFree(id, text);
                }
            }
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic text data to test edge cases
    if (size >= 128) {
        uint8_t *modified_data = malloc(size);
        if (modified_data) {
            memcpy(modified_data, data, size);
            
            // Look for 'text' signatures (simple text type)
            for (size_t i = 0; i < size - 12; i++) {
                if (modified_data[i] == 't' && modified_data[i+1] == 'e' &&
                    modified_data[i+2] == 'x' && modified_data[i+3] == 't') {
                    
                    // Test text parsing by modifying the text data
                    if (i + 12 < size) {
                        // Text starts at byte 8 (after type signature and reserved)
                        size_t text_start = i + 8;
                        size_t remaining = size - text_start;
                        
                        if (remaining > 0) {
                            // Test 1: Insert null bytes in the middle
                            memcpy(modified_data, data, size);
                            if (text_start + 10 < size) {
                                modified_data[text_start + 5] = 0x00;
                                cmsHPROFILE hMod1 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                                if (hMod1) cmsCloseProfile(hMod1);
                            }
                            
                            // Test 2: Use non-ASCII characters
                            memcpy(modified_data, data, size);
                            for (size_t j = text_start; j < text_start + 20 && j < size; j++) {
                                modified_data[j] = 0x80 + (j % 128); // High-bit characters
                            }
                            cmsHPROFILE hMod2 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod2) cmsCloseProfile(hMod2);
                            
                            // Test 3: Very long strings (within reason)
                            memcpy(modified_data, data, size);
                            for (size_t j = text_start; j < text_start + 100 && j < size; j++) {
                                modified_data[j] = 'A' + (j % 26);
                            }
                            if (text_start + 99 < size) {
                                modified_data[text_start + 99] = 0x00; // Null terminate
                            }
                            cmsHPROFILE hMod3 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod3) cmsCloseProfile(hMod3);
                        }
                    }
                    
                    break; // Only test first text tag found
                }
            }
            
            // Look for 'mluc' signatures (multi-localized Unicode)
            for (size_t i = 0; i < size - 20; i++) {
                if (modified_data[i] == 'm' && modified_data[i+1] == 'l' &&
                    modified_data[i+2] == 'u' && modified_data[i+3] == 'c') {
                    
                    // Test MLU parsing
                    if (i + 20 < size) {
                        // Number of records is at bytes 8-11
                        uint32_t original_records = (modified_data[i+8] << 24) |
                                                  (modified_data[i+9] << 16) |
                                                  (modified_data[i+10] << 8) |
                                                  modified_data[i+11];
                        
                        // Test with extreme record count
                        memcpy(modified_data, data, size);
                        modified_data[i+8] = 0x00;
                        modified_data[i+9] = 0x00;
                        modified_data[i+10] = 0x01;
                        modified_data[i+11] = 0x00; // 256 records
                        cmsHPROFILE hMod4 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod4) cmsCloseProfile(hMod4);
                        
                        // Test with zero records
                        memcpy(modified_data, data, size);
                        modified_data[i+8] = 0x00;
                        modified_data[i+9] = 0x00;
                        modified_data[i+10] = 0x00;
                        modified_data[i+11] = 0x00;
                        cmsHPROFILE hMod5 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod5) cmsCloseProfile(hMod5);
                        
                        // Record size is at bytes 12-15
                        uint32_t original_rec_size = (modified_data[i+12] << 24) |
                                                   (modified_data[i+13] << 16) |
                                                   (modified_data[i+14] << 8) |
                                                   modified_data[i+15];
                        
                        // Test with extreme record size
                        memcpy(modified_data, data, size);
                        modified_data[i+12] = 0x00;
                        modified_data[i+13] = 0x01;
                        modified_data[i+14] = 0x00;
                        modified_data[i+15] = 0x00; // 64KB per record
                        cmsHPROFILE hMod6 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod6) cmsCloseProfile(hMod6);
                        
                        // Test corruption of individual records if space allows
                        if (i + 28 < size && original_records > 0 && original_rec_size >= 12) {
                            memcpy(modified_data, data, size);
                            
                            // Corrupt language code (first 2 bytes of record)
                            if (i + 16 + 2 < size) {
                                modified_data[i+16] = 0xFF;
                                modified_data[i+17] = 0xFF;
                                cmsHPROFILE hMod7 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                                if (hMod7) cmsCloseProfile(hMod7);
                            }
                            
                            // Corrupt country code (next 2 bytes)
                            memcpy(modified_data, data, size);
                            if (i + 18 + 2 < size) {
                                modified_data[i+18] = 0xFF;
                                modified_data[i+19] = 0xFF;
                                cmsHPROFILE hMod8 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                                if (hMod8) cmsCloseProfile(hMod8);
                            }
                            
                            // Corrupt string length (bytes 20-23)
                            memcpy(modified_data, data, size);
                            if (i + 20 + 4 < size) {
                                modified_data[i+20] = 0xFF;
                                modified_data[i+21] = 0xFF;
                                modified_data[i+22] = 0xFF;
                                modified_data[i+23] = 0xFF;
                                cmsHPROFILE hMod9 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                                if (hMod9) cmsCloseProfile(hMod9);
                            }
                            
                            // Corrupt string offset (bytes 24-27)
                            memcpy(modified_data, data, size);
                            if (i + 24 + 4 < size) {
                                modified_data[i+24] = 0xFF;
                                modified_data[i+25] = 0xFF;
                                modified_data[i+26] = 0xFF;
                                modified_data[i+27] = 0xFF;
                                cmsHPROFILE hMod10 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                                if (hMod10) cmsCloseProfile(hMod10);
                            }
                        }
                    }
                    
                    break; // Only test first MLU tag found
                }
            }
            
            free(modified_data);
        }
    }

    // Test 3: Create profiles with synthetic string data
    cmsHPROFILE testProfile = cmsCreateProfilePlaceholder(NULL);
    if (testProfile) {
        // Use input data to create various text strings
        if (size >= 64) {
            wchar_t testString[256];
            char tempString[256];
            
            // Convert input bytes to text (avoiding control characters)
            size_t textLen = size < 200 ? size : 200;
            for (size_t i = 0; i < textLen; i++) {
                char c = data[i];
                // Replace control characters and high-bit chars with printable ones
                if (c < 32 || c > 126) {
                    c = 'A' + (c % 26);
                }
                tempString[i] = c;
            }
            tempString[textLen] = '\0';
            
            // Convert to wide string
            for (size_t i = 0; i <= textLen; i++) {
                testString[i] = (wchar_t)tempString[i];
            }
            
            // Test setting profile description
            cmsMLU* mlu = cmsMLUalloc(NULL, 1);
            if (mlu) {
                cmsBool result = cmsMLUsetWide(mlu, "en", "US", testString);
                if (result) {
                    cmsWriteTag(testProfile, cmsSigProfileDescriptionTag, mlu);
                    
                    // Test reading back the description
                    wchar_t* readBack;
                    cmsInt32Number len = cmsGetProfileInfo(testProfile, cmsInfoDescription, "en", "US", NULL, 0);
                    if (len > 0 && len < 0x10000) {
                        readBack = (wchar_t*)_cmsMalloc(NULL, len);
                        if (readBack) {
                            cmsGetProfileInfo(testProfile, cmsInfoDescription, "en", "US", readBack, len);
                            _cmsFree(NULL, readBack);
                        }
                    }
                }
                cmsMLUfree(mlu);
            }
            
            // Test with multiple languages
            mlu = cmsMLUalloc(NULL, 3);
            if (mlu) {
                cmsMLUsetWide(mlu, "en", "US", testString);
                cmsMLUsetWide(mlu, "de", "DE", testString);
                cmsMLUsetWide(mlu, "fr", "FR", testString);
                
                cmsWriteTag(testProfile, cmsSigDeviceMfgDescTag, mlu);
                cmsMLUfree(mlu);
            }
        }
        
        cmsCloseProfile(testProfile);
    }

    return 0;
}
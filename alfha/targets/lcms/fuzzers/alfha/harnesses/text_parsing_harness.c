#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test Type_Text_Read for text tag parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Basic profile opening to trigger text parsing
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Read tags that commonly contain text data
        void* description = cmsReadTag(hProfile, cmsSigProfileDescriptionTag);
        void* copyright = cmsReadTag(hProfile, cmsSigCopyrightTag);
        void* deviceMfgDesc = cmsReadTag(hProfile, cmsSigDeviceMfgDescTag);
        void* deviceModelDesc = cmsReadTag(hProfile, cmsSigDeviceModelDescTag);
        void* viewingCondDesc = cmsReadTag(hProfile, cmsSigViewingCondDescTag);
        
        // Test reading all tags to find text structures
        cmsInt32Number tagCount = cmsGetTagCount(hProfile);
        for (cmsInt32Number i = 0; i < tagCount && i < 50; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            
            // These tags commonly contain text data that triggers Type_Text_Read
            if (sig == cmsSigProfileDescriptionTag || sig == cmsSigCopyrightTag ||
                sig == cmsSigDeviceMfgDescTag || sig == cmsSigDeviceModelDescTag ||
                sig == cmsSigViewingCondDescTag || sig == cmsSigCharTargetTag ||
                sig == cmsSigScreeningDescTag || sig == cmsSigTechnologyTag) {
                
                void* tagData = cmsReadTag(hProfile, sig);
                // Reading triggers Type_Text_Read or Type_MLU_Read
            }
        }
        
        // Test profile info functions that parse text
        wchar_t* infoText;
        cmsInt32Number len;
        
        const cmsInfoType infoTypes[] = {
            cmsInfoDescription,
            cmsInfoManufacturer,
            cmsInfoModel,
            cmsInfoCopyright
        };
        
        for (int i = 0; i < 4; i++) {
            len = cmsGetProfileInfo(hProfile, infoTypes[i], "en", "US", NULL, 0);
            if (len > 0 && len < 0x10000) {
                infoText = (wchar_t*)malloc(len);
                if (infoText) {
                    cmsGetProfileInfo(hProfile, infoTypes[i], "en", "US", infoText, len);
                    free(infoText);
                }
            }
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic text tag data
    if (size >= 256) {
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
                
                // Add tag table with text tags
                if (size >= 200) {
                    // Set tag count to 3
                    crafted_data[128] = 0; crafted_data[129] = 0;
                    crafted_data[130] = 0; crafted_data[131] = 3;
                    
                    // Tag 1: Description (MLU type)
                    memcpy(crafted_data + 132, "desc", 4);
                    crafted_data[136] = 0; crafted_data[137] = 0;
                    crafted_data[138] = 0; crafted_data[139] = 200; // Offset
                    crafted_data[140] = 0; crafted_data[141] = 0;
                    crafted_data[142] = 0; crafted_data[143] = 100; // Size
                    
                    // Tag 2: Copyright (text type)
                    memcpy(crafted_data + 144, "cprt", 4);
                    crafted_data[148] = 0; crafted_data[149] = 0;
                    crafted_data[150] = 1; crafted_data[151] = 44; // Offset 300
                    crafted_data[152] = 0; crafted_data[153] = 0;
                    crafted_data[154] = 0; crafted_data[155] = 100; // Size
                    
                    // Tag 3: Device manufacturer (text type)
                    memcpy(crafted_data + 156, "dmnd", 4);
                    crafted_data[160] = 0; crafted_data[161] = 0;
                    crafted_data[162] = 1; crafted_data[163] = 144; // Offset 400
                    crafted_data[164] = (size - 400) >> 24;
                    crafted_data[165] = (size - 400) >> 16;
                    crafted_data[166] = (size - 400) >> 8;
                    crafted_data[167] = (size - 400) & 0xFF; // Rest of file
                    
                    // Create MLU data at offset 200
                    if (size > 300) {
                        memcpy(crafted_data + 200, "mluc", 4); // MLU type signature
                        crafted_data[204] = 0; crafted_data[205] = 0;
                        crafted_data[206] = 0; crafted_data[207] = 0; // Reserved
                        
                        // Number of records (4 bytes)
                        uint32_t record_count = (data[0] % 8) + 1; // 1-8 records
                        crafted_data[208] = (record_count >> 24) & 0xFF;
                        crafted_data[209] = (record_count >> 16) & 0xFF;
                        crafted_data[210] = (record_count >> 8) & 0xFF;
                        crafted_data[211] = record_count & 0xFF;
                        
                        // Record size (always 12 for MLU)
                        crafted_data[212] = 0; crafted_data[213] = 0;
                        crafted_data[214] = 0; crafted_data[215] = 12;
                        
                        // Add records
                        size_t record_offset = 216;
                        for (uint32_t i = 0; i < record_count && record_offset + 12 <= size; i++) {
                            // Language code (2 bytes)
                            crafted_data[record_offset] = 'e';
                            crafted_data[record_offset + 1] = 'n';
                            
                            // Country code (2 bytes)
                            crafted_data[record_offset + 2] = 'U';
                            crafted_data[record_offset + 3] = 'S';
                            
                            // String length (4 bytes)
                            uint32_t str_len = (data[(i * 4) % size] % 64) + 1; // 1-64 chars
                            crafted_data[record_offset + 4] = (str_len >> 24) & 0xFF;
                            crafted_data[record_offset + 5] = (str_len >> 16) & 0xFF;
                            crafted_data[record_offset + 6] = (str_len >> 8) & 0xFF;
                            crafted_data[record_offset + 7] = str_len & 0xFF;
                            
                            // String offset (4 bytes) - relative to start of tag
                            uint32_t str_offset = 50 + i * 70; // Spread strings out
                            crafted_data[record_offset + 8] = (str_offset >> 24) & 0xFF;
                            crafted_data[record_offset + 9] = (str_offset >> 16) & 0xFF;
                            crafted_data[record_offset + 10] = (str_offset >> 8) & 0xFF;
                            crafted_data[record_offset + 11] = str_offset & 0xFF;
                            
                            record_offset += 12;
                        }
                    }
                    
                    // Create simple text data at offset 300
                    if (size > 400) {
                        memcpy(crafted_data + 300, "text", 4); // Text type signature
                        crafted_data[304] = 0; crafted_data[305] = 0;
                        crafted_data[306] = 0; crafted_data[307] = 0; // Reserved
                        
                        // Copy text from fuzz data (null-terminate)
                        size_t text_len = (size - 308 > 90) ? 90 : size - 308;
                        memcpy(crafted_data + 308, data, text_len);
                        crafted_data[308 + text_len - 1] = '\0';
                    }
                    
                    // Create more text data at offset 400+
                    if (size > 450) {
                        memcpy(crafted_data + 400, "text", 4);
                        crafted_data[404] = 0; crafted_data[405] = 0;
                        crafted_data[406] = 0; crafted_data[407] = 0;
                        
                        // Fill with varied text content from fuzz data
                        size_t remaining = size - 408;
                        for (size_t i = 0; i < remaining - 1 && i < size; i++) {
                            char c = data[i % size];
                            // Ensure printable ASCII for text
                            if (c < 32 || c > 126) c = 'A';
                            crafted_data[408 + i] = c;
                        }
                        crafted_data[size - 1] = '\0';
                    }
                }
            }
            
            // Test the crafted profile
            cmsHPROFILE hCrafted = cmsOpenProfileFromMem(crafted_data, (cmsUInt32Number)size);
            if (hCrafted) {
                void* desc = cmsReadTag(hCrafted, cmsSigProfileDescriptionTag);
                void* cprt = cmsReadTag(hCrafted, cmsSigCopyrightTag);
                void* dmnd = cmsReadTag(hCrafted, cmsSigDeviceMfgDescTag);
                cmsCloseProfile(hCrafted);
            }
            
            free(crafted_data);
        }
    }

    // Test 3: Corrupt text structures to test bounds checking
    if (size >= 128) {
        uint8_t *modified_data = malloc(size);
        if (modified_data) {
            memcpy(modified_data, data, size);
            
            // Look for text type signatures
            for (size_t i = 0; i < size - 8; i++) {
                // Look for 'text' signature
                if (modified_data[i] == 't' && modified_data[i+1] == 'e' &&
                    modified_data[i+2] == 'x' && modified_data[i+3] == 't') {
                    
                    // Test text corruption - no length field to corrupt in simple text
                    // Just test with malformed text content
                    if (i + 20 < size) {
                        memcpy(modified_data, data, size);
                        
                        // Fill with non-ASCII characters
                        for (size_t j = 8; j < 50 && i + j < size; j++) {
                            modified_data[i + j] = 0x80 | (j % 128); // High bit set
                        }
                        cmsHPROFILE hMod1 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod1) cmsCloseProfile(hMod1);
                        
                        // Test with null bytes in middle of text
                        memcpy(modified_data, data, size);
                        for (size_t j = 8; j < 30 && i + j < size; j += 3) {
                            modified_data[i + j] = '\0';
                        }
                        cmsHPROFILE hMod2 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod2) cmsCloseProfile(hMod2);
                    }
                    
                    break; // Only test first text tag found
                }
                
                // Look for 'mluc' signature (Multi-Localized Unicode)
                if (modified_data[i] == 'm' && modified_data[i+1] == 'l' &&
                    modified_data[i+2] == 'u' && modified_data[i+3] == 'c') {
                    
                    // Test MLU corruptions
                    if (i + 16 < size) {
                        // Test 1: Corrupt number of records (bytes 8-11)
                        memcpy(modified_data, data, size);
                        modified_data[i+8] = 0xFF; // Large record count
                        modified_data[i+9] = 0xFF;
                        modified_data[i+10] = 0xFF;
                        modified_data[i+11] = 0xFF;
                        cmsHPROFILE hMod3 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod3) cmsCloseProfile(hMod3);
                        
                        // Test 2: Corrupt record size (bytes 12-15)
                        memcpy(modified_data, data, size);
                        modified_data[i+12] = 0xFF;
                        modified_data[i+13] = 0xFF;
                        modified_data[i+14] = 0xFF;
                        modified_data[i+15] = 0xFF;
                        cmsHPROFILE hMod4 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod4) cmsCloseProfile(hMod4);
                        
                        // Test 3: Corrupt individual record fields if there's space
                        if (i + 28 < size) {
                            memcpy(modified_data, data, size);
                            
                            // Corrupt string length in first record
                            modified_data[i+20] = 0xFF; // String length high
                            modified_data[i+21] = 0xFF;
                            modified_data[i+22] = 0xFF;
                            modified_data[i+23] = 0xFF; // Very large string
                            cmsHPROFILE hMod5 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod5) cmsCloseProfile(hMod5);
                            
                            // Corrupt string offset in first record
                            memcpy(modified_data, data, size);
                            modified_data[i+24] = 0xFF; // String offset high
                            modified_data[i+25] = 0xFF;
                            modified_data[i+26] = 0xFF;
                            modified_data[i+27] = 0xFF; // Point outside data
                            cmsHPROFILE hMod6 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod6) cmsCloseProfile(hMod6);
                        }
                    }
                    
                    break; // Only test first MLU tag found
                }
            }
            
            free(modified_data);
        }
    }

    // Test 4: Create text tags programmatically with extreme content
    if (size >= 32) {
        cmsHPROFILE hTestProfile = cmsCreateProfilePlaceholder(NULL);
        if (hTestProfile) {
            // Test 1: Create MLU with various languages and extreme content
            cmsMLU* mlu = cmsMLUalloc(NULL, 1);
            if (mlu) {
                // Create text from fuzz data
                wchar_t wideText[512];
                size_t textLen = (size > 256) ? 256 : size;
                
                for (size_t i = 0; i < textLen && i < 511; i++) {
                    // Convert bytes to wide characters
                    wchar_t wc = (wchar_t)data[i];
                    // Ensure valid Unicode range
                    if (wc == 0) wc = L'A';
                    if (wc > 0xD7FF && wc < 0xE000) wc = L'B'; // Avoid surrogates
                    if (wc > 0xFFFD) wc = L'C'; // Avoid invalid chars
                    wideText[i] = wc;
                }
                wideText[textLen] = L'\0';
                
                // Set text for various language/country combinations
                const char* languages[] = {"en", "fr", "de", "es", "it", "ja", "zh", NULL};
                const char* countries[] = {"US", "FR", "DE", "ES", "IT", "JP", "CN", NULL};
                
                for (int i = 0; languages[i] && countries[i] && i < 7; i++) {
                    cmsMLUsetWide(mlu, languages[i], countries[i], wideText);
                }
                
                // Write MLU to various text tags
                cmsWriteTag(hTestProfile, cmsSigProfileDescriptionTag, mlu);
                cmsWriteTag(hTestProfile, cmsSigCopyrightTag, mlu);
                cmsWriteTag(hTestProfile, cmsSigDeviceMfgDescTag, mlu);
                
                // Try to read them back
                void* desc = cmsReadTag(hTestProfile, cmsSigProfileDescriptionTag);
                void* cprt = cmsReadTag(hTestProfile, cmsSigCopyrightTag);
                void* mfg = cmsReadTag(hTestProfile, cmsSigDeviceMfgDescTag);
                
                cmsMLUfree(mlu);
            }
            
            // Test 2: Create extremely long text strings
            if (size >= 64) {
                cmsMLU* longMlu = cmsMLUalloc(NULL, 1);
                if (longMlu) {
                    // Create very long text string from repeated fuzz data
                    wchar_t* longText = malloc(10000 * sizeof(wchar_t));
                    if (longText) {
                        for (int i = 0; i < 9999; i++) {
                            wchar_t wc = (wchar_t)data[i % size];
                            if (wc == 0) wc = L'X';
                            if (wc > 0xD7FF && wc < 0xE000) wc = L'Y';
                            if (wc > 0xFFFD) wc = L'Z';
                            longText[i] = wc;
                        }
                        longText[9999] = L'\0';
                        
                        cmsMLUsetWide(longMlu, "en", "US", longText);
                        
                        cmsWriteTag(hTestProfile, cmsSigViewingCondDescTag, longMlu);
                        void* longDesc = cmsReadTag(hTestProfile, cmsSigViewingCondDescTag);
                        
                        free(longText);
                    }
                    cmsMLUfree(longMlu);
                }
            }
            
            cmsCloseProfile(hTestProfile);
        }
    }

    return 0;
}
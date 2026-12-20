#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test Type_MLU_Read for multi-localized Unicode text parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Basic profile opening to trigger MLU parsing
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Read tags that commonly contain MLU data
        void* description = cmsReadTag(hProfile, cmsSigProfileDescriptionTag);
        void* copyright = cmsReadTag(hProfile, cmsSigCopyrightTag);
        void* deviceMfgDesc = cmsReadTag(hProfile, cmsSigDeviceMfgDescTag);
        void* deviceModelDesc = cmsReadTag(hProfile, cmsSigDeviceModelDescTag);
        void* viewingCondDesc = cmsReadTag(hProfile, cmsSigViewingCondDescTag);
        
        // Test all tags to find potential MLU structures
        cmsInt32Number tagCount = cmsGetTagCount(hProfile);
        for (cmsInt32Number i = 0; i < tagCount && i < 50; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            
            // These tags may contain MLU data that triggers Type_MLU_Read
            if (sig == cmsSigProfileDescriptionTag || sig == cmsSigCopyrightTag ||
                sig == cmsSigDeviceMfgDescTag || sig == cmsSigDeviceModelDescTag ||
                sig == cmsSigViewingCondDescTag || sig == cmsSigCharTargetTag ||
                sig == cmsSigScreeningDescTag || sig == cmsSigMeasurementTag) {
                
                void* tagData = cmsReadTag(hProfile, sig);
                
                // If it's an MLU, test various operations
                if (tagData) {
                    cmsMLU* mlu = (cmsMLU*)tagData;
                    
                    // Test MLU operations
                    cmsUInt32Number languagesCount = cmsMLUtranslationsCount(mlu);
                    
                    // Test getting text in various languages
                    const char* languages[] = {"en", "fr", "de", "es", "it", "ja", "zh", NULL};
                    const char* countries[] = {"US", "FR", "DE", "ES", "IT", "JP", "CN", NULL};
                    
                    for (int lang = 0; languages[lang] && lang < 5; lang++) {
                        for (int country = 0; countries[country] && country < 5; country++) {
                            cmsUInt32Number len = cmsMLUgetASCII(mlu, languages[lang], countries[country], NULL, 0);
                            if (len > 0 && len < 0x1000) {
                                char* text = malloc(len);
                                if (text) {
                                    cmsMLUgetASCII(mlu, languages[lang], countries[country], text, len);
                                    free(text);
                                }
                            }
                            
                            // Test wide character version
                            len = cmsMLUgetWide(mlu, languages[lang], countries[country], NULL, 0);
                            if (len > 0 && len < 0x1000) {
                                wchar_t* wtext = malloc(len * sizeof(wchar_t));
                                if (wtext) {
                                    cmsMLUgetWide(mlu, languages[lang], countries[country], wtext, len);
                                    free(wtext);
                                }
                            }
                        }
                    }
                    
                    // Test translation enumeration
                    for (cmsUInt32Number trans = 0; trans < languagesCount && trans < 10; trans++) {
                        char language[3] = {0};
                        char country[3] = {0};
                        
                        cmsBool result = cmsMLUgetTranslation(mlu, trans, language, sizeof(language), country, sizeof(country));
                        if (result) {
                            // Try to get text for this translation
                            cmsUInt32Number len = cmsMLUgetASCII(mlu, language, country, NULL, 0);
                            if (len > 0 && len < 0x1000) {
                                char* text = malloc(len);
                                if (text) {
                                    cmsMLUgetASCII(mlu, language, country, text, len);
                                    free(text);
                                }
                            }
                        }
                    }
                }
            }
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic MLU data to test edge cases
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
                
                // Add tag table with MLU tag
                if (size >= 200) {
                    // Set tag count to 1
                    crafted_data[128] = 0; crafted_data[129] = 0;
                    crafted_data[130] = 0; crafted_data[131] = 1;
                    
                    // Add description tag (MLU type)
                    memcpy(crafted_data + 132, "desc", 4);
                    crafted_data[136] = 0; crafted_data[137] = 0;
                    crafted_data[138] = 0; crafted_data[139] = 200; // Offset
                    crafted_data[140] = (size - 200) >> 24;
                    crafted_data[141] = (size - 200) >> 16;
                    crafted_data[142] = (size - 200) >> 8;
                    crafted_data[143] = (size - 200) & 0xFF; // Size
                    
                    // Create MLU data at offset 200
                    if (size > 250) {
                        memcpy(crafted_data + 200, "mluc", 4); // MLU type signature
                        crafted_data[204] = 0; crafted_data[205] = 0;
                        crafted_data[206] = 0; crafted_data[207] = 0; // Reserved
                        
                        // Number of records - extract from fuzz data
                        uint32_t record_count = (data[0] % 32) + 1; // 1-32 records
                        crafted_data[208] = (record_count >> 24) & 0xFF;
                        crafted_data[209] = (record_count >> 16) & 0xFF;
                        crafted_data[210] = (record_count >> 8) & 0xFF;
                        crafted_data[211] = record_count & 0xFF;
                        
                        // Record size (always 12 for MLU)
                        crafted_data[212] = 0; crafted_data[213] = 0;
                        crafted_data[214] = 0; crafted_data[215] = 12;
                        
                        // Add MLU records
                        size_t record_offset = 216;
                        size_t string_data_offset = 216 + record_count * 12;
                        
                        for (uint32_t i = 0; i < record_count && record_offset + 12 <= size && string_data_offset < size; i++) {
                            // Language code (2 bytes)
                            char lang[3];
                            lang[0] = 'a' + (data[(i * 4) % size] % 26);
                            lang[1] = 'a' + (data[(i * 4 + 1) % size] % 26);
                            lang[2] = '\0';
                            crafted_data[record_offset] = lang[0];
                            crafted_data[record_offset + 1] = lang[1];
                            
                            // Country code (2 bytes)
                            char country[3];
                            country[0] = 'A' + (data[(i * 4 + 2) % size] % 26);
                            country[1] = 'A' + (data[(i * 4 + 3) % size] % 26);
                            country[2] = '\0';
                            crafted_data[record_offset + 2] = country[0];
                            crafted_data[record_offset + 3] = country[1];
                            
                            // String length (4 bytes) - use fuzz data but keep reasonable
                            uint32_t str_len = ((data[(i * 8) % size] % 64) + 1) * 2; // 2-128 chars (UTF-16)
                            crafted_data[record_offset + 4] = (str_len >> 24) & 0xFF;
                            crafted_data[record_offset + 5] = (str_len >> 16) & 0xFF;
                            crafted_data[record_offset + 6] = (str_len >> 8) & 0xFF;
                            crafted_data[record_offset + 7] = str_len & 0xFF;
                            
                            // String offset (4 bytes)
                            uint32_t str_offset = (uint32_t)(string_data_offset - 200); // Relative to tag start
                            crafted_data[record_offset + 8] = (str_offset >> 24) & 0xFF;
                            crafted_data[record_offset + 9] = (str_offset >> 16) & 0xFF;
                            crafted_data[record_offset + 10] = (str_offset >> 8) & 0xFF;
                            crafted_data[record_offset + 11] = str_offset & 0xFF;
                            
                            // Add UTF-16 string data
                            if (string_data_offset + str_len <= size) {
                                for (uint32_t j = 0; j < str_len && string_data_offset + j < size; j += 2) {
                                    // Create UTF-16 characters from fuzz data
                                    uint16_t utf16_char = (data[(i * 64 + j) % size] << 8) | data[(i * 64 + j + 1) % size];
                                    
                                    // Ensure valid UTF-16 range
                                    if (utf16_char == 0) utf16_char = 0x0041; // 'A'
                                    if (utf16_char >= 0xD800 && utf16_char <= 0xDFFF) utf16_char = 0x0042; // Avoid surrogates
                                    
                                    crafted_data[string_data_offset + j] = (utf16_char >> 8) & 0xFF;
                                    crafted_data[string_data_offset + j + 1] = utf16_char & 0xFF;
                                }
                                string_data_offset += str_len;
                            }
                            
                            record_offset += 12;
                        }
                    }
                }
            }
            
            // Test the crafted profile
            cmsHPROFILE hCrafted = cmsOpenProfileFromMem(crafted_data, (cmsUInt32Number)size);
            if (hCrafted) {
                void* desc = cmsReadTag(hCrafted, cmsSigProfileDescriptionTag);
                if (desc) {
                    cmsMLU* mlu = (cmsMLU*)desc;
                    
                    // Test the crafted MLU
                    cmsUInt32Number transCount = cmsMLUtranslationsCount(mlu);
                    for (cmsUInt32Number i = 0; i < transCount && i < 10; i++) {
                        char language[3] = {0};
                        char country[3] = {0};
                        
                        if (cmsMLUgetTranslation(mlu, i, language, sizeof(language), country, sizeof(country))) {
                            cmsUInt32Number len = cmsMLUgetASCII(mlu, language, country, NULL, 0);
                            if (len > 0 && len < 0x1000) {
                                char* text = malloc(len);
                                if (text) {
                                    cmsMLUgetASCII(mlu, language, country, text, len);
                                    free(text);
                                }
                            }
                        }
                    }
                }
                cmsCloseProfile(hCrafted);
            }
            
            free(crafted_data);
        }
    }

    // Test 3: Corrupt MLU structures to test bounds checking
    if (size >= 128) {
        uint8_t *modified_data = malloc(size);
        if (modified_data) {
            memcpy(modified_data, data, size);
            
            // Look for MLU type signatures
            for (size_t i = 0; i < size - 16; i++) {
                if (modified_data[i] == 'm' && modified_data[i+1] == 'l' &&
                    modified_data[i+2] == 'u' && modified_data[i+3] == 'c') {
                    
                    // Found MLU, test corruptions
                    if (i + 16 < size) {
                        // Test 1: Corrupt number of records (bytes 8-11)
                        uint32_t original_records = (modified_data[i+8] << 24) |
                                                  (modified_data[i+9] << 16) |
                                                  (modified_data[i+10] << 8) |
                                                  modified_data[i+11];
                        
                        // Test with extremely large record count
                        modified_data[i+8] = 0xFF;
                        modified_data[i+9] = 0xFF;
                        modified_data[i+10] = 0xFF;
                        modified_data[i+11] = 0xFF;
                        cmsHPROFILE hMod1 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod1) cmsCloseProfile(hMod1);
                        
                        // Test with zero records
                        memcpy(modified_data, data, size);
                        modified_data[i+8] = 0x00;
                        modified_data[i+9] = 0x00;
                        modified_data[i+10] = 0x00;
                        modified_data[i+11] = 0x00;
                        cmsHPROFILE hMod2 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod2) cmsCloseProfile(hMod2);
                        
                        // Test 2: Corrupt record size (bytes 12-15)
                        memcpy(modified_data, data, size);
                        modified_data[i+12] = 0xFF;
                        modified_data[i+13] = 0xFF;
                        modified_data[i+14] = 0xFF;
                        modified_data[i+15] = 0xFF;
                        cmsHPROFILE hMod3 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod3) cmsCloseProfile(hMod3);
                        
                        // Test 3: Corrupt individual record fields if there's space
                        if (i + 28 < size && original_records > 0) {
                            // Corrupt string length in first record
                            memcpy(modified_data, data, size);
                            modified_data[i+20] = 0xFF; // String length high
                            modified_data[i+21] = 0xFF;
                            modified_data[i+22] = 0xFF;
                            modified_data[i+23] = 0xFF; // Very large string
                            cmsHPROFILE hMod4 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod4) cmsCloseProfile(hMod4);
                            
                            // Corrupt string offset in first record
                            memcpy(modified_data, data, size);
                            modified_data[i+24] = 0xFF; // String offset high
                            modified_data[i+25] = 0xFF;
                            modified_data[i+26] = 0xFF;
                            modified_data[i+27] = 0xFF; // Point outside data
                            cmsHPROFILE hMod5 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod5) cmsCloseProfile(hMod5);
                            
                            // Corrupt language/country codes
                            memcpy(modified_data, data, size);
                            modified_data[i+16] = 0x00; // Null language
                            modified_data[i+17] = 0x00;
                            modified_data[i+18] = 0x00; // Null country
                            modified_data[i+19] = 0x00;
                            cmsHPROFILE hMod6 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod6) cmsCloseProfile(hMod6);
                        }
                    }
                    
                    break; // Only test first MLU found
                }
            }
            
            free(modified_data);
        }
    }

    // Test 4: Create MLU programmatically with extreme content
    if (size >= 64) {
        cmsHPROFILE hTestProfile = cmsCreateProfilePlaceholder(NULL);
        if (hTestProfile) {
            cmsMLU* testMLU = cmsMLUalloc(NULL, 1);
            if (testMLU) {
                // Create various translations from fuzz data
                const char* languages[] = {"en", "fr", "de", "es", "it", "ja", "zh", "ko", "ru", "ar"};
                const char* countries[] = {"US", "FR", "DE", "ES", "IT", "JP", "CN", "KR", "RU", "SA"};
                
                int numTranslations = (data[0] % 10) + 1; // 1-10 translations
                
                for (int i = 0; i < numTranslations && i < 10; i++) {
                    // Create text from fuzz data
                    wchar_t wideText[256];
                    size_t textLen = (data[i + 1] % 128) + 1; // 1-128 chars
                    
                    for (size_t j = 0; j < textLen && j < 255 && (i * 128 + j) < size; j++) {
                        // Convert bytes to wide characters
                        wchar_t wc = (wchar_t)((data[i * 128 + j] << 8) | data[(i * 128 + j + 1) % size]);
                        
                        // Ensure valid Unicode range
                        if (wc == 0) wc = L'A';
                        if (wc > 0xD7FF && wc < 0xE000) wc = L'B'; // Avoid surrogates
                        if (wc > 0xFFFD) wc = L'C'; // Avoid invalid chars
                        wideText[j] = wc;
                    }
                    wideText[textLen] = L'\0';
                    
                    // Set text for this language/country
                    const char* lang = languages[i % 10];
                    const char* country = countries[i % 10];
                    
                    cmsMLUsetWide(testMLU, lang, country, wideText);
                }
                
                // Write MLU to profile
                cmsWriteTag(hTestProfile, cmsSigProfileDescriptionTag, testMLU);
                
                // Try to read it back to trigger parsing
                void* readBack = cmsReadTag(hTestProfile, cmsSigProfileDescriptionTag);
                if (readBack) {
                    cmsMLU* readMLU = (cmsMLU*)readBack;
                    
                    // Test various operations on the read-back MLU
                    cmsUInt32Number transCount = cmsMLUtranslationsCount(readMLU);
                    for (cmsUInt32Number i = 0; i < transCount && i < 10; i++) {
                        char language[8] = {0};
                        char country[8] = {0};
                        
                        if (cmsMLUgetTranslation(readMLU, i, language, sizeof(language), country, sizeof(country))) {
                            // Test ASCII retrieval
                            cmsUInt32Number len = cmsMLUgetASCII(readMLU, language, country, NULL, 0);
                            if (len > 0 && len < 0x1000) {
                                char* text = malloc(len);
                                if (text) {
                                    cmsMLUgetASCII(readMLU, language, country, text, len);
                                    free(text);
                                }
                            }
                            
                            // Test wide character retrieval
                            len = cmsMLUgetWide(readMLU, language, country, NULL, 0);
                            if (len > 0 && len < 0x1000) {
                                wchar_t* wtext = malloc(len * sizeof(wchar_t));
                                if (wtext) {
                                    cmsMLUgetWide(readMLU, language, country, wtext, len);
                                    free(wtext);
                                }
                            }
                        }
                    }
                }
                
                cmsMLUfree(testMLU);
            }
            
            cmsCloseProfile(hTestProfile);
        }
    }

    return 0;
}
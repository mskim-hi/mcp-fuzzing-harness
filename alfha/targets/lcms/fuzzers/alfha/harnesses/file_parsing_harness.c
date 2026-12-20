#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include "lcms2.h"

// Test cmsOpenProfileFromFile for file-based ICC profile parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128) {
        return 0;
    }

    // Create a temporary file to test file-based parsing
    char temp_filename[] = "/tmp/lcms_profile_XXXXXX";
    int fd = mkstemp(temp_filename);
    if (fd == -1) {
        return 0;
    }
    
    // Write fuzzing data to the temporary file
    if (write(fd, data, size) != (ssize_t)size) {
        close(fd);
        unlink(temp_filename);
        return 0;
    }
    close(fd);

    // Test 1: Basic file-based profile parsing
    cmsHPROFILE hProfile = cmsOpenProfileFromFile(temp_filename, "r");
    if (hProfile) {
        // Exercise the same functionality as memory parsing but through file I/O
        cmsFloat64Number version = cmsGetProfileVersion(hProfile);
        cmsColorSpaceSignature colorSpace = cmsGetColorSpace(hProfile);
        cmsColorSpaceSignature pcs = cmsGetPCS(hProfile);
        cmsProfileClassSignature deviceClass = cmsGetDeviceClass(hProfile);
        
        // Read all tags to stress file-based tag reading
        cmsInt32Number tagCount = cmsGetTagCount(hProfile);
        for (cmsInt32Number i = 0; i < tagCount && i < 50; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            if (sig != 0) {
                void* tagData = cmsReadTag(hProfile, sig);
                // tagData is automatically freed when profile is closed
            }
        }
        
        // Test profile info retrieval from file
        wchar_t* text;
        cmsInt32Number len = cmsGetProfileInfo(hProfile, cmsInfoDescription, "en", "US", NULL, 0);
        if (len > 0 && len < 0x1000) {
            text = (wchar_t*)malloc(len);
            if (text) {
                cmsGetProfileInfo(hProfile, cmsInfoDescription, "en", "US", text, len);
                free(text);
            }
        }
        
        // Test transform creation from file-based profile
        cmsHPROFILE hsRGB = cmsCreate_sRGBProfile();
        if (hsRGB) {
            if (colorSpace == cmsSigRgbData) {
                cmsHTRANSFORM hTransform = cmsCreateTransform(
                    hProfile, TYPE_RGB_8,
                    hsRGB, TYPE_RGB_8,
                    INTENT_PERCEPTUAL, 0);
                
                if (hTransform) {
                    uint8_t input[3] = {128, 128, 128};
                    uint8_t output[3];
                    cmsDoTransform(hTransform, input, output, 1);
                    cmsDeleteTransform(hTransform);
                }
            }
            cmsCloseProfile(hsRGB);
        }
        
        // Use variables to avoid warnings
        (void)version; (void)colorSpace; (void)pcs; (void)deviceClass;
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create various malformed ICC profile files
    if (size >= 200) {
        // Test 1: File with truncated header
        char truncated_filename[] = "/tmp/lcms_truncated_XXXXXX";
        int trunc_fd = mkstemp(truncated_filename);
        if (trunc_fd != -1) {
            // Write only first 64 bytes (incomplete header)
            size_t write_size = (size > 64) ? 64 : size;
            write(trunc_fd, data, write_size);
            close(trunc_fd);
            
            cmsHPROFILE hTruncated = cmsOpenProfileFromFile(truncated_filename, "r");
            if (hTruncated) cmsCloseProfile(hTruncated);
            
            unlink(truncated_filename);
        }
        
        // Test 2: File with corrupted size field
        char corrupted_filename[] = "/tmp/lcms_corrupted_XXXXXX";
        int corr_fd = mkstemp(corrupted_filename);
        if (corr_fd != -1) {
            uint8_t *corrupted_data = malloc(size);
            if (corrupted_data) {
                memcpy(corrupted_data, data, size);
                
                // Set profile size to maximum value (first 4 bytes)
                corrupted_data[0] = 0xFF;
                corrupted_data[1] = 0xFF;
                corrupted_data[2] = 0xFF;
                corrupted_data[3] = 0xFF;
                
                write(corr_fd, corrupted_data, size);
                free(corrupted_data);
            }
            close(corr_fd);
            
            cmsHPROFILE hCorrupted = cmsOpenProfileFromFile(corrupted_filename, "r");
            if (hCorrupted) cmsCloseProfile(hCorrupted);
            
            unlink(corrupted_filename);
        }
        
        // Test 3: File with invalid tag table
        char invalid_tags_filename[] = "/tmp/lcms_invalid_tags_XXXXXX";
        int inv_fd = mkstemp(invalid_tags_filename);
        if (inv_fd != -1) {
            uint8_t *invalid_data = malloc(size);
            if (invalid_data) {
                memcpy(invalid_data, data, size);
                
                // Set invalid tag count at offset 128-131
                if (size >= 132) {
                    invalid_data[128] = 0xFF;  // Very large tag count
                    invalid_data[129] = 0xFF;
                    invalid_data[130] = 0xFF;
                    invalid_data[131] = 0xFF;
                }
                
                write(inv_fd, invalid_data, size);
                free(invalid_data);
            }
            close(inv_fd);
            
            cmsHPROFILE hInvalidTags = cmsOpenProfileFromFile(invalid_tags_filename, "r");
            if (hInvalidTags) cmsCloseProfile(hInvalidTags);
            
            unlink(invalid_tags_filename);
        }
        
        // Test 4: Large file to test file I/O limits
        char large_filename[] = "/tmp/lcms_large_XXXXXX";
        int large_fd = mkstemp(large_filename);
        if (large_fd != -1) {
            // Create a large file with repeated pattern
            uint8_t pattern[1024];
            size_t pattern_size = (size > 1024) ? 1024 : size;
            memcpy(pattern, data, pattern_size);
            
            // Write pattern multiple times to create large file
            for (int i = 0; i < 100; i++) {
                write(large_fd, pattern, pattern_size);
            }
            close(large_fd);
            
            cmsHPROFILE hLarge = cmsOpenProfileFromFile(large_filename, "r");
            if (hLarge) cmsCloseProfile(hLarge);
            
            unlink(large_filename);
        }
        
        // Test 5: File with permission issues (simulate read errors)
        char readonly_filename[] = "/tmp/lcms_readonly_XXXXXX";
        int ro_fd = mkstemp(readonly_filename);
        if (ro_fd != -1) {
            write(ro_fd, data, size);
            close(ro_fd);
            
            // Change permissions to read-only
            chmod(readonly_filename, 0400);
            
            // Test opening read-only file
            cmsHPROFILE hReadOnly = cmsOpenProfileFromFile(readonly_filename, "r");
            if (hReadOnly) cmsCloseProfile(hReadOnly);
            
            // Test opening with write mode (should fail)
            cmsHPROFILE hWriteMode = cmsOpenProfileFromFile(readonly_filename, "w");
            if (hWriteMode) cmsCloseProfile(hWriteMode);
            
            unlink(readonly_filename);
        }
        
        // Test 6: File that changes during reading (race condition simulation)
        if (size >= 512) {
            char race_filename[] = "/tmp/lcms_race_XXXXXX";
            int race_fd = mkstemp(race_filename);
            if (race_fd != -1) {
                // Write initial data
                write(race_fd, data, size / 2);
                close(race_fd);
                
                // Try to open the incomplete file
                cmsHPROFILE hRace1 = cmsOpenProfileFromFile(race_filename, "r");
                
                // Append more data while profile might be open
                race_fd = open(race_filename, O_WRONLY | O_APPEND);
                if (race_fd != -1) {
                    write(race_fd, data + size / 2, size - size / 2);
                    close(race_fd);
                }
                
                if (hRace1) cmsCloseProfile(hRace1);
                
                // Try to open the now-complete file
                cmsHPROFILE hRace2 = cmsOpenProfileFromFile(race_filename, "r");
                if (hRace2) cmsCloseProfile(hRace2);
                
                unlink(race_filename);
            }
        }
        
        // Test 7: File with crafted ICC structure
        char crafted_filename[] = "/tmp/lcms_crafted_XXXXXX";
        int craft_fd = mkstemp(crafted_filename);
        if (craft_fd != -1) {
            uint8_t *crafted_data = malloc(size + 256);
            if (crafted_data) {
                memcpy(crafted_data, data, size);
                
                // Create a basic ICC profile header
                size_t total_size = size + 256;
                crafted_data[0] = (total_size >> 24) & 0xFF;
                crafted_data[1] = (total_size >> 16) & 0xFF;
                crafted_data[2] = (total_size >> 8) & 0xFF;
                crafted_data[3] = total_size & 0xFF;
                
                // Set profile class and color spaces
                memcpy(crafted_data + 12, "mntr", 4);
                memcpy(crafted_data + 16, "RGB ", 4);
                memcpy(crafted_data + 20, "XYZ ", 4);
                
                // Add a simple tag table
                if (size >= 128) {
                    crafted_data[128] = 0; crafted_data[129] = 0;
                    crafted_data[130] = 0; crafted_data[131] = 1; // 1 tag
                    
                    // Add tag entry
                    memcpy(crafted_data + 132, "wtpt", 4); // White point tag
                    crafted_data[136] = 0; crafted_data[137] = 0;
                    crafted_data[138] = 0; crafted_data[139] = 200; // Offset
                    crafted_data[140] = 0; crafted_data[141] = 0;
                    crafted_data[142] = 0; crafted_data[143] = 20; // Size
                    
                    // Add XYZ data at offset 200
                    if (total_size > 220) {
                        memcpy(crafted_data + 200, "XYZ ", 4);
                        // Add some XYZ values from fuzz data
                        for (int i = 0; i < 12 && 208 + i < total_size; i++) {
                            crafted_data[208 + i] = data[i % size];
                        }
                    }
                }
                
                write(craft_fd, crafted_data, total_size);
                free(crafted_data);
            }
            close(craft_fd);
            
            cmsHPROFILE hCrafted = cmsOpenProfileFromFile(crafted_filename, "r");
            if (hCrafted) {
                // Try to read the crafted tag
                void* whitePoint = cmsReadTag(hCrafted, cmsSigWhitePointTag);
                cmsCloseProfile(hCrafted);
            }
            
            unlink(crafted_filename);
        }
    }

    // Test 3: Test different file access modes
    if (size >= 64) {
        char mode_test_filename[] = "/tmp/lcms_modes_XXXXXX";
        int mode_fd = mkstemp(mode_test_filename);
        if (mode_fd != -1) {
            write(mode_fd, data, size);
            close(mode_fd);
            
            // Test various file access modes
            const char* modes[] = {"r", "rb", "r+", "w", "w+", NULL};
            for (int i = 0; modes[i] != NULL; i++) {
                cmsHPROFILE hMode = cmsOpenProfileFromFile(mode_test_filename, modes[i]);
                if (hMode) {
                    // Try to read basic info
                    cmsColorSpaceSignature cs = cmsGetColorSpace(hMode);
                    cmsCloseProfile(hMode);
                }
            }
            
            unlink(mode_test_filename);
        }
    }

    // Test 4: Test concurrent file access
    if (size >= 256) {
        char concurrent_filename[] = "/tmp/lcms_concurrent_XXXXXX";
        int conc_fd = mkstemp(concurrent_filename);
        if (conc_fd != -1) {
            write(conc_fd, data, size);
            close(conc_fd);
            
            // Open multiple handles to the same file
            cmsHPROFILE handles[5];
            int valid_handles = 0;
            
            for (int i = 0; i < 5; i++) {
                handles[i] = cmsOpenProfileFromFile(concurrent_filename, "r");
                if (handles[i]) {
                    valid_handles++;
                    // Try to read different tags from different handles
                    cmsInt32Number tagCount = cmsGetTagCount(handles[i]);
                    if (tagCount > i) {
                        cmsTagSignature sig = cmsGetTagSignature(handles[i], i);
                        if (sig != 0) {
                            void* tagData = cmsReadTag(handles[i], sig);
                        }
                    }
                }
            }
            
            // Close all handles
            for (int i = 0; i < 5; i++) {
                if (handles[i]) {
                    cmsCloseProfile(handles[i]);
                }
            }
            
            unlink(concurrent_filename);
        }
    }

    // Clean up the original temporary file
    unlink(temp_filename);
    
    return 0;
}
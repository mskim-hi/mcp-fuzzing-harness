#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include "lcms2.h"

// Test cmsOpenProfileFromStream for stream parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Basic stream parsing
    char temp_filename[] = "/tmp/lcms_stream_XXXXXX";
    int fd = mkstemp(temp_filename);
    if (fd != -1) {
        write(fd, data, size);
        close(fd);
        
        FILE* fp = fopen(temp_filename, "rb");
        if (fp) {
            cmsHPROFILE hProfile = cmsOpenProfileFromStream(fp, "r");
            if (hProfile) {
                // Test basic operations on stream-parsed profile
                cmsColorSpaceSignature colorSpace = cmsGetColorSpace(hProfile);
                cmsFloat64Number version = cmsGetProfileVersion(hProfile);
                cmsInt32Number tagCount = cmsGetTagCount(hProfile);
                
                // Read a few tags to exercise stream parsing
                for (cmsInt32Number i = 0; i < tagCount && i < 10; i++) {
                    cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
                    if (sig != 0) {
                        void* tagData = cmsReadTag(hProfile, sig);
                    }
                }
                
                cmsCloseProfile(hProfile);
            }
            fclose(fp);
        }
        
        unlink(temp_filename);
    }

    // Test 2: Stream parsing with various access modes
    if (size >= 128) {
        char temp_filename2[] = "/tmp/lcms_stream2_XXXXXX";
        int fd2 = mkstemp(temp_filename2);
        if (fd2 != -1) {
            write(fd2, data, size);
            close(fd2);
            
            // Test different access modes
            const char* modes[] = {"rb", "r", "r+"};
            for (int m = 0; m < 3; m++) {
                FILE* fp = fopen(temp_filename2, modes[m]);
                if (fp) {
                    cmsHPROFILE hProfile = cmsOpenProfileFromStream(fp, modes[m]);
                    if (hProfile) {
                        // Test operations that might trigger different stream behaviors
                        cmsGetColorSpace(hProfile);
                        cmsGetTagCount(hProfile);
                        cmsCloseProfile(hProfile);
                    }
                    fclose(fp);
                }
            }
            
            unlink(temp_filename2);
        }
    }

    // Test 3: Stream parsing with partial data and EOF conditions
    if (size >= 256) {
        // Test with various truncated sizes
        for (size_t truncSize = 64; truncSize <= size && truncSize <= 1024; truncSize += 64) {
            char temp_filename3[] = "/tmp/lcms_trunc_XXXXXX";
            int fd3 = mkstemp(temp_filename3);
            if (fd3 != -1) {
                size_t writeSize = (truncSize > size) ? size : truncSize;
                write(fd3, data, writeSize);
                close(fd3);
                
                FILE* fp = fopen(temp_filename3, "rb");
                if (fp) {
                    cmsHPROFILE hProfile = cmsOpenProfileFromStream(fp, "r");
                    if (hProfile) {
                        // Try to read data that might cause EOF conditions
                        cmsInt32Number tagCount = cmsGetTagCount(hProfile);
                        for (cmsInt32Number i = 0; i < tagCount && i < 5; i++) {
                            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
                            if (sig != 0) {
                                void* tagData = cmsReadTag(hProfile, sig);
                            }
                        }
                        cmsCloseProfile(hProfile);
                    }
                    fclose(fp);
                }
                
                unlink(temp_filename3);
            }
        }
    }

    // Test 4: Stream parsing with crafted profiles
    if (size >= 512) {
        uint8_t *crafted_data = malloc(size);
        if (crafted_data) {
            memcpy(crafted_data, data, size);
            
            // Create a profile with crafted stream-specific vulnerabilities
            
            // Set basic header
            crafted_data[0] = (size >> 24) & 0xFF;
            crafted_data[1] = (size >> 16) & 0xFF;
            crafted_data[2] = (size >> 8) & 0xFF;
            crafted_data[3] = size & 0xFF;
            
            memcpy(crafted_data + 12, "mntr", 4);
            memcpy(crafted_data + 16, "RGB ", 4);
            memcpy(crafted_data + 20, "XYZ ", 4);
            
            // Set tag table with stream-problematic offsets
            crafted_data[128] = 0; crafted_data[129] = 0;
            crafted_data[130] = 0; crafted_data[131] = 3; // 3 tags
            
            // Tag 1: Far offset that might cause stream seeking issues
            memcpy(crafted_data + 132, "wtpt", 4);
            uint32_t far_offset = size - 100;
            crafted_data[136] = (far_offset >> 24) & 0xFF;
            crafted_data[137] = (far_offset >> 16) & 0xFF;
            crafted_data[138] = (far_offset >> 8) & 0xFF;
            crafted_data[139] = far_offset & 0xFF;
            crafted_data[140] = 0; crafted_data[141] = 0;
            crafted_data[142] = 0; crafted_data[143] = 50; // Size
            
            // Tag 2: Zero offset
            memcpy(crafted_data + 144, "cprt", 4);
            crafted_data[148] = 0; crafted_data[149] = 0;
            crafted_data[150] = 0; crafted_data[151] = 0; // Offset 0
            crafted_data[152] = 0; crafted_data[153] = 0;
            crafted_data[154] = 0; crafted_data[155] = 20; // Size
            
            // Tag 3: Backwards offset (less than previous)
            memcpy(crafted_data + 156, "desc", 4);
            uint32_t back_offset = 200;
            crafted_data[160] = (back_offset >> 24) & 0xFF;
            crafted_data[161] = (back_offset >> 16) & 0xFF;
            crafted_data[162] = (back_offset >> 8) & 0xFF;
            crafted_data[163] = back_offset & 0xFF;
            crafted_data[164] = 0; crafted_data[165] = 0;
            crafted_data[166] = 0; crafted_data[167] = 100; // Large size
            
            // Put some XYZ data at far offset
            if (far_offset + 20 < size) {
                memcpy(crafted_data + far_offset, "XYZ ", 4);
                // Fill with fuzz data
                for (size_t i = 4; i < 50 && far_offset + i < size; i++) {
                    crafted_data[far_offset + i] = data[i % size];
                }
            }
            
            // Put description data at back offset
            if (back_offset + 50 < size) {
                memcpy(crafted_data + back_offset, "desc", 4);
                crafted_data[back_offset + 4] = 0;
                crafted_data[back_offset + 5] = 0;
                crafted_data[back_offset + 6] = 0;
                crafted_data[back_offset + 7] = 0;
                
                // ASCII description
                for (size_t i = 8; i < 50 && back_offset + i < size; i++) {
                    crafted_data[back_offset + i] = data[(i + 100) % size];
                }
            }
            
            char temp_filename4[] = "/tmp/lcms_craft_XXXXXX";
            int fd4 = mkstemp(temp_filename4);
            if (fd4 != -1) {
                write(fd4, crafted_data, size);
                close(fd4);
                
                FILE* fp = fopen(temp_filename4, "rb");
                if (fp) {
                    cmsHPROFILE hCrafted = cmsOpenProfileFromStream(fp, "r");
                    if (hCrafted) {
                        // Try to read the problematic tags in order
                        void* wtpt = cmsReadTag(hCrafted, cmsSigWhitePointTag);
                        void* cprt = cmsReadTag(hCrafted, cmsSigCopyrightTag);
                        void* desc = cmsReadTag(hCrafted, cmsSigProfileDescriptionTag);
                        
                        cmsCloseProfile(hCrafted);
                    }
                    fclose(fp);
                }
                
                unlink(temp_filename4);
            }
            
            free(crafted_data);
        }
    }

    // Test 5: Stream with extremely large claimed sizes
    if (size >= 64) {
        uint8_t *large_data = malloc(size);
        if (large_data) {
            memcpy(large_data, data, size);
            
            // Set profile to claim it's much larger than it actually is
            uint32_t fake_size = 0x7FFFFFFF; // Very large size
            large_data[0] = (fake_size >> 24) & 0xFF;
            large_data[1] = (fake_size >> 16) & 0xFF;
            large_data[2] = (fake_size >> 8) & 0xFF;
            large_data[3] = fake_size & 0xFF;
            
            // Set minimal valid header
            if (size >= 128) {
                memcpy(large_data + 12, "mntr", 4);
                memcpy(large_data + 16, "RGB ", 4);
                memcpy(large_data + 20, "XYZ ", 4);
                
                // Single tag pointing to end of data
                large_data[128] = 0; large_data[129] = 0;
                large_data[130] = 0; large_data[131] = 1;
                
                memcpy(large_data + 132, "wtpt", 4);
                uint32_t end_offset = size - 20;
                large_data[136] = (end_offset >> 24) & 0xFF;
                large_data[137] = (end_offset >> 16) & 0xFF;
                large_data[138] = (end_offset >> 8) & 0xFF;
                large_data[139] = end_offset & 0xFF;
                large_data[140] = 0; large_data[141] = 0;
                large_data[142] = 0; large_data[143] = 20;
                
                if (end_offset + 8 < size) {
                    memcpy(large_data + end_offset, "XYZ ", 4);
                }
            }
            
            char temp_filename5[] = "/tmp/lcms_large_XXXXXX";
            int fd5 = mkstemp(temp_filename5);
            if (fd5 != -1) {
                write(fd5, large_data, size);
                close(fd5);
                
                FILE* fp = fopen(temp_filename5, "rb");
                if (fp) {
                    cmsHPROFILE hLarge = cmsOpenProfileFromStream(fp, "r");
                    if (hLarge) {
                        // Try operations that might expose size validation issues
                        cmsGetProfileVersion(hLarge);
                        cmsGetColorSpace(hLarge);
                        cmsInt32Number tagCount = cmsGetTagCount(hLarge);
                        if (tagCount > 0) {
                            void* tag = cmsReadTag(hLarge, cmsSigWhitePointTag);
                        }
                        cmsCloseProfile(hLarge);
                    }
                    fclose(fp);
                }
                
                unlink(temp_filename5);
            }
            
            free(large_data);
        }
    }

    // Test 6: Multiple stream operations on same profile
    if (size >= 200) {
        char temp_filename6[] = "/tmp/lcms_multi_XXXXXX";
        int fd6 = mkstemp(temp_filename6);
        if (fd6 != -1) {
            write(fd6, data, size);
            close(fd6);
            
            // Open multiple streams to same file
            FILE* streams[5];
            cmsHPROFILE profiles[5];
            
            for (int i = 0; i < 5; i++) {
                streams[i] = fopen(temp_filename6, "rb");
                profiles[i] = NULL;
                
                if (streams[i]) {
                    profiles[i] = cmsOpenProfileFromStream(streams[i], "r");
                }
            }
            
            // Perform operations on all profiles
            for (int i = 0; i < 5; i++) {
                if (profiles[i]) {
                    switch (i % 3) {
                        case 0:
                            cmsGetColorSpace(profiles[i]);
                            break;
                        case 1:
                            cmsGetTagCount(profiles[i]);
                            break;
                        case 2:
                            cmsGetProfileVersion(profiles[i]);
                            break;
                    }
                }
            }
            
            // Close in different order
            for (int i = 4; i >= 0; i--) {
                if (profiles[i]) {
                    cmsCloseProfile(profiles[i]);
                }
                if (streams[i]) {
                    fclose(streams[i]);
                }
            }
            
            unlink(temp_filename6);
        }
    }

    // Test 7: Stream positioning edge cases
    if (size >= 100) {
        char temp_filename7[] = "/tmp/lcms_seek_XXXXXX";
        int fd7 = mkstemp(temp_filename7);
        if (fd7 != -1) {
            write(fd7, data, size);
            close(fd7);
            
            FILE* fp = fopen(temp_filename7, "r+b");
            if (fp) {
                // Manually seek to various positions before opening profile
                fseek(fp, 0, SEEK_END);
                long file_size = ftell(fp);
                
                // Seek to middle
                fseek(fp, file_size / 2, SEEK_SET);
                
                // Try to open profile from middle position
                cmsHPROFILE hMid = cmsOpenProfileFromStream(fp, "r");
                if (hMid) {
                    cmsCloseProfile(hMid);
                }
                
                // Seek to near end
                if (file_size > 64) {
                    fseek(fp, file_size - 32, SEEK_SET);
                    cmsHPROFILE hNearEnd = cmsOpenProfileFromStream(fp, "r");
                    if (hNearEnd) {
                        cmsCloseProfile(hNearEnd);
                    }
                }
                
                // Seek back to beginning and try normal parsing
                fseek(fp, 0, SEEK_SET);
                cmsHPROFILE hNormal = cmsOpenProfileFromStream(fp, "r");
                if (hNormal) {
                    cmsGetColorSpace(hNormal);
                    cmsCloseProfile(hNormal);
                }
                
                fclose(fp);
            }
            
            unlink(temp_filename7);
        }
    }

    return 0;
}
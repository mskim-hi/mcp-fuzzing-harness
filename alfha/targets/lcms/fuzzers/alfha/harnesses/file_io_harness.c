#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include "lcms2.h"

// Test MemorySeek, FileRead and file I/O functions for boundary and corruption vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Basic file-based profile parsing (exercises FileRead)
    char temp_filename[] = "/tmp/lcms_fileio_XXXXXX";
    int fd = mkstemp(temp_filename);
    if (fd != -1) {
        write(fd, data, size);
        close(fd);
        
        // Test file-based parsing
        cmsHPROFILE hFileProfile = cmsOpenProfileFromFile(temp_filename, "r");
        if (hFileProfile) {
            // Operations that trigger FileRead calls
            cmsColorSpaceSignature colorSpace = cmsGetColorSpace(hFileProfile);
            cmsFloat64Number version = cmsGetProfileVersion(hFileProfile);
            cmsInt32Number tagCount = cmsGetTagCount(hFileProfile);
            
            // Read tags to trigger more FileRead operations
            for (cmsInt32Number i = 0; i < tagCount && i < 20; i++) {
                cmsTagSignature sig = cmsGetTagSignature(hFileProfile, i);
                if (sig != 0) {
                    void* tagData = cmsReadTag(hFileProfile, sig);
                }
            }
            
            cmsCloseProfile(hFileProfile);
        }
        
        unlink(temp_filename);
    }

    // Test 2: Memory-based profile parsing (exercises MemorySeek)
    cmsHPROFILE hMemProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hMemProfile) {
        // Operations that trigger MemorySeek calls
        cmsColorSpaceSignature colorSpace = cmsGetColorSpace(hMemProfile);
        cmsInt32Number tagCount = cmsGetTagCount(hMemProfile);
        
        // Read multiple tags in different order to trigger seeking
        if (tagCount > 0) {
            // Read last tag first (triggers seek to end)
            cmsTagSignature lastSig = cmsGetTagSignature(hMemProfile, tagCount - 1);
            if (lastSig != 0) {
                void* lastTag = cmsReadTag(hMemProfile, lastSig);
            }
            
            // Read first tag (triggers seek to beginning)
            cmsTagSignature firstSig = cmsGetTagSignature(hMemProfile, 0);
            if (firstSig != 0) {
                void* firstTag = cmsReadTag(hMemProfile, firstSig);
            }
            
            // Read middle tags (triggers various seeks)
            for (cmsInt32Number i = 1; i < tagCount - 1 && i < 10; i++) {
                cmsTagSignature sig = cmsGetTagSignature(hMemProfile, i);
                if (sig != 0) {
                    void* tagData = cmsReadTag(hMemProfile, sig);
                }
            }
        }
        
        cmsCloseProfile(hMemProfile);
    }

    // Test 3: Create file with extreme seeking patterns
    if (size >= 512) {
        char temp_filename2[] = "/tmp/lcms_seek_XXXXXX";
        int fd2 = mkstemp(temp_filename2);
        if (fd2 != -1) {
            // Create a profile with tags at various offsets that will cause extreme seeking
            uint8_t *seek_data = malloc(size);
            if (seek_data) {
                memcpy(seek_data, data, size);
                
                // Basic header
                seek_data[0] = (size >> 24) & 0xFF;
                seek_data[1] = (size >> 16) & 0xFF;
                seek_data[2] = (size >> 8) & 0xFF;
                seek_data[3] = size & 0xFF;
                
                memcpy(seek_data + 12, "mntr", 4);
                memcpy(seek_data + 16, "RGB ", 4);
                memcpy(seek_data + 20, "XYZ ", 4);
                
                // Create tags at scattered offsets
                seek_data[128] = 0; seek_data[129] = 0;
                seek_data[130] = 0; seek_data[131] = 5; // 5 tags
                
                // Tag 1: At beginning of data area
                memcpy(seek_data + 132, "wtpt", 4);
                seek_data[136] = 0; seek_data[137] = 0;
                seek_data[138] = 0; seek_data[139] = 200;
                seek_data[140] = 0; seek_data[141] = 0;
                seek_data[142] = 0; seek_data[143] = 20;
                
                // Tag 2: At end of file
                memcpy(seek_data + 144, "cprt", 4);
                uint32_t end_offset = size - 50;
                seek_data[148] = (end_offset >> 24) & 0xFF;
                seek_data[149] = (end_offset >> 16) & 0xFF;
                seek_data[150] = (end_offset >> 8) & 0xFF;
                seek_data[151] = end_offset & 0xFF;
                seek_data[152] = 0; seek_data[153] = 0;
                seek_data[154] = 0; seek_data[155] = 30;
                
                // Tag 3: At middle
                memcpy(seek_data + 156, "desc", 4);
                uint32_t mid_offset = size / 2;
                seek_data[160] = (mid_offset >> 24) & 0xFF;
                seek_data[161] = (mid_offset >> 16) & 0xFF;
                seek_data[162] = (mid_offset >> 8) & 0xFF;
                seek_data[163] = mid_offset & 0xFF;
                seek_data[164] = 0; seek_data[165] = 0;
                seek_data[166] = 0; seek_data[167] = 40;
                
                // Tag 4: At quarter point
                memcpy(seek_data + 168, "rXYZ", 4);
                uint32_t quarter_offset = size / 4;
                seek_data[172] = (quarter_offset >> 24) & 0xFF;
                seek_data[173] = (quarter_offset >> 16) & 0xFF;
                seek_data[174] = (quarter_offset >> 8) & 0xFF;
                seek_data[175] = quarter_offset & 0xFF;
                seek_data[176] = 0; seek_data[177] = 0;
                seek_data[178] = 0; seek_data[179] = 20;
                
                // Tag 5: At three-quarter point
                memcpy(seek_data + 180, "gXYZ", 4);
                uint32_t three_quarter_offset = (size * 3) / 4;
                seek_data[184] = (three_quarter_offset >> 24) & 0xFF;
                seek_data[185] = (three_quarter_offset >> 16) & 0xFF;
                seek_data[186] = (three_quarter_offset >> 8) & 0xFF;
                seek_data[187] = three_quarter_offset & 0xFF;
                seek_data[188] = 0; seek_data[189] = 0;
                seek_data[190] = 0; seek_data[191] = 20;
                
                // Put actual tag data at the calculated offsets
                if (200 + 16 < size) {
                    memcpy(seek_data + 200, "XYZ ", 4);
                    for (int i = 4; i < 16 && 200 + i < size; i++) {
                        seek_data[200 + i] = data[i % size];
                    }
                }
                
                if (quarter_offset + 16 < size) {
                    memcpy(seek_data + quarter_offset, "XYZ ", 4);
                    for (int i = 4; i < 16 && quarter_offset + i < size; i++) {
                        seek_data[quarter_offset + i] = data[(i + 16) % size];
                    }
                }
                
                if (mid_offset + 20 < size) {
                    memcpy(seek_data + mid_offset, "desc", 4);
                    for (int i = 4; i < 20 && mid_offset + i < size; i++) {
                        seek_data[mid_offset + i] = data[(i + 32) % size];
                    }
                }
                
                if (three_quarter_offset + 16 < size) {
                    memcpy(seek_data + three_quarter_offset, "XYZ ", 4);
                    for (int i = 4; i < 16 && three_quarter_offset + i < size; i++) {
                        seek_data[three_quarter_offset + i] = data[(i + 48) % size];
                    }
                }
                
                if (end_offset + 20 < size) {
                    memcpy(seek_data + end_offset, "text", 4);
                    for (int i = 4; i < 20 && end_offset + i < size; i++) {
                        seek_data[end_offset + i] = data[(i + 64) % size];
                    }
                }
                
                write(fd2, seek_data, size);
                close(fd2);
                
                // Now parse this file which will cause extreme seeking
                cmsHPROFILE hSeekProfile = cmsOpenProfileFromFile(temp_filename2, "r");
                if (hSeekProfile) {
                    // Read tags in different orders to maximize seeking
                    void* wtpt = cmsReadTag(hSeekProfile, cmsSigWhitePointTag);
                    void* gXYZ = cmsReadTag(hSeekProfile, cmsSigGreenColorantTag);
                    void* desc = cmsReadTag(hSeekProfile, cmsSigProfileDescriptionTag);
                    void* rXYZ = cmsReadTag(hSeekProfile, cmsSigRedColorantTag);
                    void* cprt = cmsReadTag(hSeekProfile, cmsSigCopyrightTag);
                    
                    cmsCloseProfile(hSeekProfile);
                }
                
                free(seek_data);
            }
            
            unlink(temp_filename2);
        }
    }

    // Test 4: Test memory seeking with crafted profiles  
    if (size >= 300) {
        uint8_t *mem_seek_data = malloc(size);
        if (mem_seek_data) {
            memcpy(mem_seek_data, data, size);
            
            // Create profile that will cause boundary seek operations
            mem_seek_data[0] = (size >> 24) & 0xFF;
            mem_seek_data[1] = (size >> 16) & 0xFF;
            mem_seek_data[2] = (size >> 8) & 0xFF;
            mem_seek_data[3] = size & 0xFF;
            
            memcpy(mem_seek_data + 12, "mntr", 4);
            memcpy(mem_seek_data + 16, "RGB ", 4);
            memcpy(mem_seek_data + 20, "XYZ ", 4);
            
            // Create tag table that will test boundary seeking
            mem_seek_data[128] = 0; mem_seek_data[129] = 0;
            mem_seek_data[130] = 0; mem_seek_data[131] = 3;
            
            // Tag 1: Seek to byte 0 (beginning)
            memcpy(mem_seek_data + 132, "wtpt", 4);
            mem_seek_data[136] = 0; mem_seek_data[137] = 0;
            mem_seek_data[138] = 0; mem_seek_data[139] = 0; // Offset 0
            mem_seek_data[140] = 0; mem_seek_data[141] = 0;
            mem_seek_data[142] = 0; mem_seek_data[143] = 20; // Size 20
            
            // Tag 2: Seek to last possible valid offset
            memcpy(mem_seek_data + 144, "cprt", 4);
            uint32_t last_offset = size - 20;
            mem_seek_data[148] = (last_offset >> 24) & 0xFF;
            mem_seek_data[149] = (last_offset >> 16) & 0xFF;
            mem_seek_data[150] = (last_offset >> 8) & 0xFF;
            mem_seek_data[151] = last_offset & 0xFF;
            mem_seek_data[152] = 0; mem_seek_data[153] = 0;
            mem_seek_data[154] = 0; mem_seek_data[155] = 20; // Size 20
            
            // Tag 3: Seek to offset that would go beyond end
            memcpy(mem_seek_data + 156, "desc", 4);
            uint32_t beyond_offset = size - 5; // Only 5 bytes left
            mem_seek_data[160] = (beyond_offset >> 24) & 0xFF;
            mem_seek_data[161] = (beyond_offset >> 16) & 0xFF;
            mem_seek_data[162] = (beyond_offset >> 8) & 0xFF;
            mem_seek_data[163] = beyond_offset & 0xFF;
            mem_seek_data[164] = 0; mem_seek_data[165] = 0;
            mem_seek_data[166] = 0; mem_seek_data[167] = 50; // Size 50 (too big)
            
            // Put minimal valid data at offsets 
            if (size >= 20) {
                // At offset 0 - this will conflict with header
                // Memory seek should handle this gracefully
                memcpy(mem_seek_data + 0, data, 20);
            }
            
            if (last_offset + 15 < size) {
                memcpy(mem_seek_data + last_offset, "text", 4);
                for (size_t i = 4; i < 15 && last_offset + i < size; i++) {
                    mem_seek_data[last_offset + i] = data[i % size];
                }
            }
            
            if (beyond_offset + 4 < size) {
                memcpy(mem_seek_data + beyond_offset, "desc", 4);
                // Remaining bytes are limited
            }
            
            cmsHPROFILE hMemSeek = cmsOpenProfileFromMem(mem_seek_data, (cmsUInt32Number)size);
            if (hMemSeek) {
                // Reading these tags will test boundary seeking
                void* wtpt = cmsReadTag(hMemSeek, cmsSigWhitePointTag);
                void* cprt = cmsReadTag(hMemSeek, cmsSigCopyrightTag);
                void* desc = cmsReadTag(hMemSeek, cmsSigProfileDescriptionTag);
                
                cmsCloseProfile(hMemSeek);
            }
            
            free(mem_seek_data);
        }
    }

    // Test 5: Test file corruption scenarios
    if (size >= 200) {
        char temp_filename3[] = "/tmp/lcms_corrupt_XXXXXX";
        int fd3 = mkstemp(temp_filename3);
        if (fd3 != -1) {
            // Write original data
            write(fd3, data, size);
            close(fd3);
            
            // Test 1: Truncate file during parsing
            FILE* fp = fopen(temp_filename3, "rb");
            if (fp) {
                cmsHPROFILE hTruncProfile = cmsOpenProfileFromStream(fp, "r");
                if (hTruncProfile) {
                    // Try to read data while file might be incomplete
                    cmsInt32Number tagCount = cmsGetTagCount(hTruncProfile);
                    for (cmsInt32Number i = 0; i < tagCount && i < 5; i++) {
                        cmsTagSignature sig = cmsGetTagSignature(hTruncProfile, i);
                        if (sig != 0) {
                            void* tagData = cmsReadTag(hTruncProfile, sig);
                        }
                    }
                    cmsCloseProfile(hTruncProfile);
                }
                fclose(fp);
            }
            
            // Test 2: Modify file size to be inconsistent with header
            FILE* fp2 = fopen(temp_filename3, "r+b");
            if (fp2) {
                // Change the profile size in header to be larger than actual file
                uint32_t fake_size = size * 2;
                uint8_t size_bytes[4];
                size_bytes[0] = (fake_size >> 24) & 0xFF;
                size_bytes[1] = (fake_size >> 16) & 0xFF;
                size_bytes[2] = (fake_size >> 8) & 0xFF;
                size_bytes[3] = fake_size & 0xFF;
                
                fseek(fp2, 0, SEEK_SET);
                fwrite(size_bytes, 1, 4, fp2);
                fclose(fp2);
                
                // Try to parse this corrupted file
                cmsHPROFILE hCorruptSize = cmsOpenProfileFromFile(temp_filename3, "r");
                if (hCorruptSize) {
                    cmsGetColorSpace(hCorruptSize);
                    cmsGetTagCount(hCorruptSize);
                    cmsCloseProfile(hCorruptSize);
                }
            }
            
            unlink(temp_filename3);
        }
    }

    // Test 6: Test with extremely small files
    if (size >= 10) {
        for (size_t small_size = 1; small_size <= 128 && small_size <= size; small_size *= 2) {
            char temp_small[] = "/tmp/lcms_small_XXXXXX";
            int fd_small = mkstemp(temp_small);
            if (fd_small != -1) {
                write(fd_small, data, small_size);
                close(fd_small);
                
                // Try to parse very small files
                cmsHPROFILE hSmall = cmsOpenProfileFromFile(temp_small, "r");
                if (hSmall) {
                    cmsGetColorSpace(hSmall);
                    cmsCloseProfile(hSmall);
                }
                
                unlink(temp_small);
            }
        }
    }

    // Test 7: Test reading from file with holes/sparse data
    if (size >= 1000) {
        char temp_sparse[] = "/tmp/lcms_sparse_XXXXXX";
        int fd_sparse = mkstemp(temp_sparse);
        if (fd_sparse != -1) {
            // Create sparse file with data at beginning and end
            write(fd_sparse, data, 500);
            
            // Seek to create a gap
            lseek(fd_sparse, size - 500, SEEK_SET);
            write(fd_sparse, data + 500, 500);
            
            close(fd_sparse);
            
            // Try to parse sparse file
            cmsHPROFILE hSparse = cmsOpenProfileFromFile(temp_sparse, "r");
            if (hSparse) {
                cmsInt32Number tagCount = cmsGetTagCount(hSparse);
                for (cmsInt32Number i = 0; i < tagCount && i < 5; i++) {
                    cmsTagSignature sig = cmsGetTagSignature(hSparse, i);
                    if (sig != 0) {
                        void* tagData = cmsReadTag(hSparse, sig);
                    }
                }
                cmsCloseProfile(hSparse);
            }
            
            unlink(temp_sparse);
        }
    }

    // Test 8: Test concurrent file access
    if (size >= 100) {
        char temp_concurrent[] = "/tmp/lcms_concurrent_XXXXXX";
        int fd_concurrent = mkstemp(temp_concurrent);
        if (fd_concurrent != -1) {
            write(fd_concurrent, data, size);
            close(fd_concurrent);
            
            // Open multiple handles to same file
            cmsHPROFILE profiles[3] = {NULL};
            
            for (int i = 0; i < 3; i++) {
                profiles[i] = cmsOpenProfileFromFile(temp_concurrent, "r");
            }
            
            // Perform operations on all handles
            for (int i = 0; i < 3; i++) {
                if (profiles[i]) {
                    cmsColorSpaceSignature cs = cmsGetColorSpace(profiles[i]);
                    cmsInt32Number tagCount = cmsGetTagCount(profiles[i]);
                    
                    // Read different tags from each handle
                    if (tagCount > i) {
                        cmsTagSignature sig = cmsGetTagSignature(profiles[i], i);
                        if (sig != 0) {
                            void* tagData = cmsReadTag(profiles[i], sig);
                        }
                    }
                }
            }
            
            // Close in reverse order
            for (int i = 2; i >= 0; i--) {
                if (profiles[i]) {
                    cmsCloseProfile(profiles[i]);
                }
            }
            
            unlink(temp_concurrent);
        }
    }

    return 0;
}
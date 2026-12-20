#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "zlib.h"

// Forward declarations of all harness functions
int harness_deflateInit(const uint8_t *data, size_t size);
int harness_deflate(const uint8_t *data, size_t size);
int harness_inflate(const uint8_t *data, size_t size);
int harness_deflateInit2(const uint8_t *data, size_t size);
int harness_inflateSetDictionary(const uint8_t *data, size_t size);
int harness_deflateReset(const uint8_t *data, size_t size);
int harness_adler32(const uint8_t *data, size_t size);
int harness_crc32(const uint8_t *data, size_t size);
int harness_trees_focused(const uint8_t *data, size_t size);
int harness_compress_uncompr(const uint8_t *data, size_t size);
int harness_inffast_inftrees(const uint8_t *data, size_t size);

// Array of harness function pointers
typedef int (*harness_func_t)(const uint8_t *data, size_t size);
static harness_func_t harnesses[] = {
    harness_deflateInit,
    harness_deflate,
    harness_inflate,
    harness_deflateInit2,
    harness_inflateSetDictionary,
    harness_deflateReset,
    harness_adler32,
    harness_crc32,
    harness_trees_focused,
    harness_compress_uncompr,
    harness_inffast_inftrees
};

static const char* harness_names[] = {
    "deflateInit",
    "deflate",
    "inflate",
    "deflateInit2",
    "inflateSetDictionary",
    "deflateReset",
    "adler32",
    "crc32",
    "trees_focused",
    "compress_uncompr",
    "inffast_inftrees"
};

#define NUM_HARNESSES (sizeof(harnesses) / sizeof(harnesses[0]))

// Main fuzzer entry point
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;
    
    // Use first byte to select which harness to run
    uint8_t harness_id = data[0] % NUM_HARNESSES;
    
    // Run the selected harness with remaining data
    return harnesses[harness_id](data + 1, size - 1);
}

// Harness implementations
int harness_deflateInit(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    
    z_stream strm;
    int ret;
    
    memset(&strm, 0, sizeof(z_stream));
    
    // Use data to determine compression level
    int level = (data[0] % 10) - 1; // -1 to 8
    if (level == -1) level = Z_DEFAULT_COMPRESSION;
    
    ret = deflateInit(&strm, level);
    if (ret == Z_OK) {
        deflateEnd(&strm);
    }
    
    return 0;
}

int harness_deflate(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    
    z_stream strm;
    int ret;
    
    memset(&strm, 0, sizeof(z_stream));
    ret = deflateInit(&strm, Z_DEFAULT_COMPRESSION);
    if (ret != Z_OK) return 0;
    
    unsigned char *out_buf = malloc(compressBound(size));
    if (!out_buf) {
        deflateEnd(&strm);
        return 0;
    }
    
    strm.next_in = (unsigned char*)data;
    strm.avail_in = size;
    strm.next_out = out_buf;
    strm.avail_out = compressBound(size);
    
    // Test different flush modes
    int flush = (size > 0) ? (data[0] % 6) : Z_FINISH;
    if (flush == 5) flush = Z_FINISH;
    
    ret = deflate(&strm, flush);
    
    free(out_buf);
    deflateEnd(&strm);
    return 0;
}

int harness_inflate(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    
    z_stream strm;
    int ret;
    
    // First create valid compressed data
    memset(&strm, 0, sizeof(z_stream));
    ret = deflateInit(&strm, Z_DEFAULT_COMPRESSION);
    if (ret != Z_OK) return 0;
    
    uLong compressed_size = compressBound(size);
    unsigned char *compressed = malloc(compressed_size);
    if (!compressed) {
        deflateEnd(&strm);
        return 0;
    }
    
    strm.next_in = (unsigned char*)data;
    strm.avail_in = size;
    strm.next_out = compressed;
    strm.avail_out = compressed_size;
    
    ret = deflate(&strm, Z_FINISH);
    uLong actual_compressed_size = compressed_size - strm.avail_out;
    deflateEnd(&strm);
    
    if (ret == Z_STREAM_END && actual_compressed_size > 0) {
        // Now test inflate
        memset(&strm, 0, sizeof(z_stream));
        ret = inflateInit(&strm);
        if (ret == Z_OK) {
            unsigned char *output = malloc(size * 2 + 100);
            if (output) {
                strm.next_in = compressed;
                strm.avail_in = actual_compressed_size;
                strm.next_out = output;
                strm.avail_out = size * 2 + 100;
                
                inflate(&strm, Z_FINISH);
                free(output);
            }
            inflateEnd(&strm);
        }
    }
    
    free(compressed);
    return 0;
}

int harness_deflateInit2(const uint8_t *data, size_t size) {
    if (size < 5) return 0;
    
    z_stream strm;
    int ret;
    
    memset(&strm, 0, sizeof(z_stream));
    
    int level = (data[0] % 10) - 1;
    if (level == -1) level = Z_DEFAULT_COMPRESSION;
    
    int windowBits = (data[1] % 7) + 9; // 9-15
    int memLevel = (data[2] % 9) + 1;   // 1-9
    int strategy = data[3] % 5;         // 0-4
    
    ret = deflateInit2(&strm, level, Z_DEFLATED, windowBits, memLevel, strategy);
    if (ret == Z_OK) {
        deflateEnd(&strm);
    }
    
    return 0;
}

int harness_inflateSetDictionary(const uint8_t *data, size_t size) {
    if (size < 8) return 0;
    
    z_stream strm;
    int ret;
    
    memset(&strm, 0, sizeof(z_stream));
    ret = inflateInit(&strm);
    if (ret == Z_OK) {
        if (size > 4) {
            ret = inflateSetDictionary(&strm, data, (size > 100) ? 100 : size);
        }
        inflateEnd(&strm);
    }
    
    return 0;
}

int harness_deflateReset(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    
    z_stream strm;
    int ret;
    
    memset(&strm, 0, sizeof(z_stream));
    ret = deflateInit(&strm, Z_DEFAULT_COMPRESSION);
    if (ret == Z_OK) {
        ret = deflateReset(&strm);
        deflateEnd(&strm);
    }
    
    return 0;
}

int harness_adler32(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    
    uLong adler = adler32(0L, Z_NULL, 0);
    adler = adler32(adler, data, size);
    
    // Test with different chunk sizes
    if (size > 10) {
        adler = adler32(0L, Z_NULL, 0);
        size_t chunk = size / 3;
        adler = adler32(adler, data, chunk);
        adler = adler32(adler, data + chunk, chunk);
        adler = adler32(adler, data + 2*chunk, size - 2*chunk);
    }
    
    return 0;
}

int harness_crc32(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    
    uLong crc = crc32(0L, Z_NULL, 0);
    crc = crc32(crc, data, size);
    
    // Test with different chunk sizes
    if (size > 10) {
        crc = crc32(0L, Z_NULL, 0);
        size_t chunk = size / 3;
        crc = crc32(crc, data, chunk);
        crc = crc32(crc, data + chunk, chunk);
        crc = crc32(crc, data + 2*chunk, size - 2*chunk);
    }
    
    return 0;
}

int harness_trees_focused(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    
    z_stream strm;
    int ret;
    
    // Test different compression strategies that exercise trees.c
    int strategies[] = {Z_DEFAULT_STRATEGY, Z_FILTERED, Z_HUFFMAN_ONLY, Z_RLE, Z_FIXED};
    int levels[] = {Z_NO_COMPRESSION, Z_BEST_SPEED, Z_DEFAULT_COMPRESSION, Z_BEST_COMPRESSION};
    
    int s = data[0] % 5;
    int l = data[1] % 4;
    
    memset(&strm, 0, sizeof(z_stream));
    ret = deflateInit2(&strm, levels[l], Z_DEFLATED, 15, 8, strategies[s]);
    if (ret == Z_OK) {
        unsigned char *out_buf = malloc(compressBound(size));
        if (out_buf) {
            strm.next_in = (unsigned char*)data + 2;
            strm.avail_in = size - 2;
            strm.next_out = out_buf;
            strm.avail_out = compressBound(size);
            
            deflate(&strm, Z_FINISH);
            free(out_buf);
        }
        deflateEnd(&strm);
    }
    
    return 0;
}

int harness_compress_uncompr(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    
    unsigned char *dest = NULL;
    unsigned char *dest2 = NULL;
    uLongf dest_len, dest2_len;
    int ret;
    
    // Test compress() function
    dest_len = compressBound(size);
    dest = malloc(dest_len);
    if (dest) {
        ret = compress(dest, &dest_len, data, size);
        if (ret == Z_OK) {
            // Test uncompress() function with the compressed data
            dest2_len = size * 2 + 100;
            dest2 = malloc(dest2_len);
            if (dest2) {
                ret = uncompress(dest2, &dest2_len, dest, dest_len);
                free(dest2);
            }
        }
        free(dest);
    }
    
    return 0;
}

int harness_inffast_inftrees(const uint8_t *data, size_t size) {
    if (size < 8) return 0;
    
    z_stream strm;
    int ret;
    
    // Test different window sizes to exercise inftrees.c
    int window_bits[] = {9, 10, 11, 12, 13, 14, 15};
    int w = data[0] % 7;
    
    // First compress data to create valid deflate stream
    memset(&strm, 0, sizeof(z_stream));
    ret = deflateInit2(&strm, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 
                      window_bits[w], 8, Z_DEFAULT_STRATEGY);
    if (ret == Z_OK) {
        uLong compressed_size = compressBound(size);
        unsigned char *compressed = malloc(compressed_size);
        if (compressed) {
            strm.next_in = (unsigned char*)data + 1;
            strm.avail_in = size - 1;
            strm.next_out = compressed;
            strm.avail_out = compressed_size;
            
            ret = deflate(&strm, Z_FINISH);
            uLong actual_compressed_size = compressed_size - strm.avail_out;
            deflateEnd(&strm);
            
            if (ret == Z_STREAM_END && actual_compressed_size > 0) {
                // Now test inflate to exercise inffast.c and inftrees.c
                memset(&strm, 0, sizeof(z_stream));
                ret = inflateInit2(&strm, window_bits[w]);
                if (ret == Z_OK) {
                    unsigned char *output = malloc(size * 2 + 100);
                    if (output) {
                        strm.next_in = compressed;
                        strm.avail_in = actual_compressed_size;
                        strm.next_out = output;
                        strm.avail_out = size * 2 + 100;
                        
                        inflate(&strm, Z_FINISH);
                        free(output);
                    }
                    inflateEnd(&strm);
                }
            }
            free(compressed);
        }
    }
    
    return 0;
}
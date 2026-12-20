#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <stdint.h>

#include "png.h"

struct write_context {
    uint8_t *buffer;
    size_t size;
    size_t offset;
};

static void png_write_data_callback(png_structp png_ptr, png_bytep data, png_size_t length) {
    struct write_context *ctx = (struct write_context*)png_get_io_ptr(png_ptr);
    
    if (ctx->offset + length > ctx->size) {
        return;
    }
    
    memcpy(ctx->buffer + ctx->offset, data, length);
    ctx->offset += length;
}

static void png_flush_callback(png_structp png_ptr) {
    (void)png_ptr;
}

int png_write_chunk_fuzzer(const uint8_t *data, size_t size) {
    if (size < 8) {
        return 0;
    }

    png_structp png_ptr = NULL;
    uint8_t *output_buffer = malloc(8192);
    if (!output_buffer) return 0;
    struct write_context ctx = {output_buffer, 8192, 0};

    png_ptr = png_create_write_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    if (!png_ptr) {
        free(output_buffer);
        return 0;
    }

    if (setjmp(png_jmpbuf(png_ptr))) {
        png_destroy_write_struct(&png_ptr, NULL);
        free(output_buffer);
        return 0;
    }

    png_set_write_fn(png_ptr, &ctx, png_write_data_callback, png_flush_callback);

    size_t offset = 0;
    
    while (offset + 8 <= size) {
        png_byte chunk_name[5];
        
        chunk_name[0] = (data[offset] & 0x7F) | 0x40;
        chunk_name[1] = (data[offset + 1] & 0x7F) | 0x40; 
        chunk_name[2] = (data[offset + 2] & 0x7F) | 0x40;
        chunk_name[3] = (data[offset + 3] & 0x7F) | 0x40;
        chunk_name[4] = '\0';
        offset += 4;
        
        size_t chunk_length = data[offset] | (data[offset + 1] << 8);
        chunk_length = chunk_length % 1024;
        offset += 2;
        
        if (offset + chunk_length > size) {
            chunk_length = size - offset;
        }
        
        if (chunk_length > 0) {
            png_write_chunk(png_ptr, chunk_name, data + offset, chunk_length);
        } else {
            png_write_chunk(png_ptr, chunk_name, NULL, 0);
        }
        
        offset += chunk_length;
        
        if (offset + 8 > size) {
            break;
        }
        
        if (ctx.offset >= sizeof(output_buffer) - 100) {
            break;
        }
    }

    png_destroy_write_struct(&png_ptr, NULL);
    free(output_buffer);
    return 0;
}
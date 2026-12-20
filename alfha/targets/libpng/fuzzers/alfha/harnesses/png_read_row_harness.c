#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <stdint.h>

#include "png.h"

struct png_read_context {
    const uint8_t *data;
    size_t size;
    size_t offset;
};

static void png_read_data_callback(png_structp png_ptr, png_bytep data, png_size_t length) {
    struct png_read_context *ctx = (struct png_read_context*)png_get_io_ptr(png_ptr);
    
    if (ctx->offset + length > ctx->size) {
        png_error(png_ptr, "Read beyond buffer end");
        return;
    }
    
    memcpy(data, ctx->data + ctx->offset, length);
    ctx->offset += length;
}

int png_read_row_fuzzer(const uint8_t *data, size_t size) {
    if (size < 33) {
        return 0;
    }

    png_structp png_ptr = NULL;
    png_infop info_ptr = NULL;
    png_bytep row_buffer = NULL;
    png_bytep dsp_buffer = NULL;
    jmp_buf png_jmpbuf;
    struct png_read_context ctx = {data, size, 0};

    png_ptr = png_create_read_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    if (!png_ptr) {
        return 0;
    }

    info_ptr = png_create_info_struct(png_ptr);
    if (!info_ptr) {
        png_destroy_read_struct(&png_ptr, NULL, NULL);
        return 0;
    }

    if (setjmp(png_jmpbuf(png_ptr))) {
        if (row_buffer) free(row_buffer);
        if (dsp_buffer) free(dsp_buffer);
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        return 0;
    }

    png_set_read_fn(png_ptr, &ctx, png_read_data_callback);

    png_read_info(png_ptr, info_ptr);

    png_uint_32 width = png_get_image_width(png_ptr, info_ptr);
    png_uint_32 height = png_get_image_height(png_ptr, info_ptr);
    png_byte color_type = png_get_color_type(png_ptr, info_ptr);
    png_byte bit_depth = png_get_bit_depth(png_ptr, info_ptr);

    if (width == 0 || height == 0 || width > 2048 || height > 2048) {
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        return 0;
    }

    if (bit_depth == 16) {
        png_set_strip_16(png_ptr);
    }

    if (color_type == PNG_COLOR_TYPE_PALETTE) {
        png_set_palette_to_rgb(png_ptr);
    }

    if (color_type == PNG_COLOR_TYPE_GRAY && bit_depth < 8) {
        png_set_expand_gray_1_2_4_to_8(png_ptr);
    }

    if (png_get_valid(png_ptr, info_ptr, PNG_INFO_tRNS)) {
        png_set_tRNS_to_alpha(png_ptr);
    }

    png_read_update_info(png_ptr, info_ptr);

    size_t rowbytes = png_get_rowbytes(png_ptr, info_ptr);
    if (rowbytes == 0 || rowbytes > 32768) {
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        return 0;
    }

    row_buffer = (png_bytep)malloc(rowbytes);
    if (!row_buffer) {
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        return 0;
    }

    dsp_buffer = (png_bytep)malloc(rowbytes);
    if (!dsp_buffer) {
        free(row_buffer);
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        return 0;
    }

    png_start_read_image(png_ptr);

    png_uint_32 max_rows = (height < 100) ? height : 100;
    
    for (png_uint_32 y = 0; y < max_rows; y++) {
        memset(row_buffer, 0, rowbytes);
        memset(dsp_buffer, 0, rowbytes);
        
        png_read_row(png_ptr, row_buffer, dsp_buffer);
        
        for (size_t x = 0; x < rowbytes && x < 512; x++) {
            volatile png_byte pixel1 = row_buffer[x];
            volatile png_byte pixel2 = dsp_buffer[x];
            (void)pixel1; (void)pixel2;
        }
        
        if (y % 10 == 0) {
            for (size_t i = 0; i < rowbytes && i < 64; i++) {
                row_buffer[i] ^= (y + i) % 256;
            }
        }
    }

    free(row_buffer);
    free(dsp_buffer);
    png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
    return 0;
}
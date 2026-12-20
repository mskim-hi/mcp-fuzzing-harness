#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <stdint.h>
#include <assert.h>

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

int png_read_image_fuzzer(const uint8_t *data, size_t size) {
    if (size < 8) {
        return 0;
    }

    png_structp png_ptr = NULL;
    png_infop info_ptr = NULL;
    png_bytepp row_pointers = NULL;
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
        if (row_pointers) {
            png_uint_32 height = png_get_image_height(png_ptr, info_ptr);
            for (png_uint_32 y = 0; y < height; y++) {
                if (row_pointers[y]) {
                    free(row_pointers[y]);
                }
            }
            free(row_pointers);
        }
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        return 0;
    }

    png_set_read_fn(png_ptr, &ctx, png_read_data_callback);

    png_read_info(png_ptr, info_ptr);

    png_uint_32 width = png_get_image_width(png_ptr, info_ptr);
    png_uint_32 height = png_get_image_height(png_ptr, info_ptr);
    png_byte color_type = png_get_color_type(png_ptr, info_ptr);
    png_byte bit_depth = png_get_bit_depth(png_ptr, info_ptr);

    if (width == 0 || height == 0 || width > 4096 || height > 4096) {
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
    if (rowbytes == 0 || rowbytes > 65536) {
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        return 0;
    }

    row_pointers = (png_bytepp)malloc(sizeof(png_bytep) * height);
    if (!row_pointers) {
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        return 0;
    }

    for (png_uint_32 y = 0; y < height; y++) {
        row_pointers[y] = (png_bytep)malloc(rowbytes);
        if (!row_pointers[y]) {
            for (png_uint_32 i = 0; i < y; i++) {
                free(row_pointers[i]);
            }
            free(row_pointers);
            png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
            return 0;
        }
    }

    png_read_image(png_ptr, row_pointers);

    for (png_uint_32 y = 0; y < height; y++) {
        free(row_pointers[y]);
    }
    free(row_pointers);

    png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
    return 0;
}
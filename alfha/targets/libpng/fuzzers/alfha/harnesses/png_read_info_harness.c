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

int png_read_info_fuzzer(const uint8_t *data, size_t size) {
    if (size < 33) {
        return 0;
    }

    png_structp png_ptr = NULL;
    png_infop info_ptr = NULL;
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
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        return 0;
    }

    png_set_read_fn(png_ptr, &ctx, png_read_data_callback);

    png_set_sig_bytes(png_ptr, 0);

    png_read_info(png_ptr, info_ptr);

    png_uint_32 width = png_get_image_width(png_ptr, info_ptr);
    png_uint_32 height = png_get_image_height(png_ptr, info_ptr);
    
    if (width > 0 && height > 0) {
        png_byte color_type = png_get_color_type(png_ptr, info_ptr);
        png_byte bit_depth = png_get_bit_depth(png_ptr, info_ptr);
        
        if (png_get_valid(png_ptr, info_ptr, PNG_INFO_PLTE)) {
            png_colorp palette;
            int num_palette;
            if (png_get_PLTE(png_ptr, info_ptr, &palette, &num_palette)) {
            }
        }
        
        if (png_get_valid(png_ptr, info_ptr, PNG_INFO_tRNS)) {
            png_bytep trans;
            int num_trans;
            png_color_16p trans_color;
            if (png_get_tRNS(png_ptr, info_ptr, &trans, &num_trans, &trans_color)) {
            }
        }
        
        png_textp text_ptr;
        int num_text;
        if (png_get_text(png_ptr, info_ptr, &text_ptr, &num_text) > 0) {
        }
    }

    png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
    return 0;
}
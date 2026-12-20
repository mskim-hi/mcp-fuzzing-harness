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

int png_read_png_fuzzer(const uint8_t *data, size_t size) {
    if (size < 33) {
        return 0;
    }

    png_structp png_ptr = NULL;
    png_infop info_ptr = NULL;
    jmp_buf png_jmpbuf;
    struct png_read_context ctx = {data + 4, size - 4, 0};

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

    int transforms = 0;
    
    if (data[0] & 0x01) transforms |= PNG_TRANSFORM_STRIP_16;
    if (data[0] & 0x02) transforms |= PNG_TRANSFORM_STRIP_ALPHA;
    if (data[0] & 0x04) transforms |= PNG_TRANSFORM_PACKING;
    if (data[0] & 0x08) transforms |= PNG_TRANSFORM_PACKSWAP;
    if (data[0] & 0x10) transforms |= PNG_TRANSFORM_EXPAND;
    if (data[0] & 0x20) transforms |= PNG_TRANSFORM_INVERT_MONO;
    if (data[0] & 0x40) transforms |= PNG_TRANSFORM_SHIFT;
    if (data[0] & 0x80) transforms |= PNG_TRANSFORM_BGR;

    if (data[1] & 0x01) transforms |= PNG_TRANSFORM_SWAP_ALPHA;
    if (data[1] & 0x02) transforms |= PNG_TRANSFORM_SWAP_ENDIAN;
    if (data[1] & 0x04) transforms |= PNG_TRANSFORM_INVERT_ALPHA;
    if (data[1] & 0x08) transforms |= PNG_TRANSFORM_STRIP_FILLER;
    if (data[1] & 0x10) transforms |= PNG_TRANSFORM_GRAY_TO_RGB;
    if (data[1] & 0x20) transforms |= PNG_TRANSFORM_EXPAND_16;
    if (data[1] & 0x40) transforms |= PNG_TRANSFORM_SCALE_16;

    png_read_png(png_ptr, info_ptr, transforms, NULL);

    png_uint_32 width = png_get_image_width(png_ptr, info_ptr);
    png_uint_32 height = png_get_image_height(png_ptr, info_ptr);
    
    if (width > 0 && height > 0 && width <= 2048 && height <= 2048) {
        png_bytepp row_pointers = png_get_rows(png_ptr, info_ptr);
        if (row_pointers) {
            png_byte color_type = png_get_color_type(png_ptr, info_ptr);
            png_byte bit_depth = png_get_bit_depth(png_ptr, info_ptr);
            png_byte channels = png_get_channels(png_ptr, info_ptr);
            
            size_t rowbytes = png_get_rowbytes(png_ptr, info_ptr);
            if (rowbytes > 0 && rowbytes < 32768) {
                for (png_uint_32 y = 0; y < height && y < 100; y++) {
                    if (row_pointers[y]) {
                        for (size_t x = 0; x < rowbytes && x < 1024; x += channels) {
                            volatile png_byte pixel = row_pointers[y][x];
                            (void)pixel;
                        }
                    }
                }
            }
        }
    }

    png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
    return 0;
}
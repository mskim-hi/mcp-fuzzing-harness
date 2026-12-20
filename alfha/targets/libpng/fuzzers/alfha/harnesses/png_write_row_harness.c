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

int png_write_row_fuzzer(const uint8_t *data, size_t size) {
    if (size < 20) {
        return 0;
    }

    png_structp png_ptr = NULL;
    png_infop info_ptr = NULL;
    png_bytep row_buffer = NULL;
    uint8_t *output_buffer = malloc(32768);
    if (!output_buffer) return 0;
    struct write_context ctx = {output_buffer, 32768, 0};

    png_ptr = png_create_write_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    if (!png_ptr) {
        free(output_buffer);
        return 0;
    }

    info_ptr = png_create_info_struct(png_ptr);
    if (!info_ptr) {
        png_destroy_write_struct(&png_ptr, NULL);
        free(output_buffer);
        return 0;
    }

    if (setjmp(png_jmpbuf(png_ptr))) {
        if (row_buffer) free(row_buffer);
        png_destroy_write_struct(&png_ptr, &info_ptr);
        free(output_buffer);
        return 0;
    }
    png_set_write_fn(png_ptr, &ctx, png_write_data_callback, png_flush_callback);

    png_uint_32 width = ((data[0] << 8) | data[1]) % 512 + 1;
    png_uint_32 height = ((data[2] << 8) | data[3]) % 512 + 1;
    
    int bit_depth_values[] = {1, 2, 4, 8, 16};
    int bit_depth = bit_depth_values[data[4] % 5];
    int color_type_values[] = {0, 2, 3, 4, 6};
    int color_type = color_type_values[data[5] % 5];
    
    if (color_type == 3 && bit_depth == 16) bit_depth = 8;
    if ((color_type == 2 || color_type == 4 || color_type == 6) && bit_depth < 8) bit_depth = 8;

    png_set_IHDR(png_ptr, info_ptr, width, height, bit_depth, color_type,
                 PNG_INTERLACE_NONE, PNG_COMPRESSION_TYPE_DEFAULT, PNG_FILTER_TYPE_DEFAULT);

    png_color *palette = NULL;
    if (color_type == PNG_COLOR_TYPE_PALETTE) {
        int num_palette = (data[6] % 256) + 1;
        palette = (png_color*)malloc(num_palette * sizeof(png_color));
        if (palette) {
            for (int i = 0; i < num_palette; i++) {
                palette[i].red = (i * 13) % 256;
                palette[i].green = (i * 17) % 256;
                palette[i].blue = (i * 19) % 256;
            }
            png_set_PLTE(png_ptr, info_ptr, palette, num_palette);
        }
    }

    png_write_info(png_ptr, info_ptr);

    png_byte channels;
    switch (color_type) {
        case PNG_COLOR_TYPE_GRAY: channels = 1; break;
        case PNG_COLOR_TYPE_RGB: channels = 3; break;
        case PNG_COLOR_TYPE_PALETTE: channels = 1; break;
        case PNG_COLOR_TYPE_GRAY_ALPHA: channels = 2; break;
        case PNG_COLOR_TYPE_RGB_ALPHA: channels = 4; break;
        default: channels = 3; break;
    }
    
    size_t bytes_per_pixel = channels * ((bit_depth == 16) ? 2 : 1);
    size_t rowbytes = width * bytes_per_pixel;
    
    if (rowbytes == 0 || rowbytes > 16384) {
        if (palette) free(palette);
        png_destroy_write_struct(&png_ptr, &info_ptr);
        free(output_buffer);
        return 0;
    }

    row_buffer = (png_bytep)malloc(rowbytes);
    if (!row_buffer) {
        if (palette) free(palette);
        png_destroy_write_struct(&png_ptr, &info_ptr);
        free(output_buffer);
        return 0;
    }

    size_t data_offset = 10;
    png_uint_32 max_rows = (height < 200) ? height : 200;
    
    for (png_uint_32 y = 0; y < max_rows; y++) {
        for (size_t x = 0; x < rowbytes; x++) {
            if (data_offset < size) {
                row_buffer[x] = data[data_offset++];
            } else {
                row_buffer[x] = (x + y) % 256;
            }
        }
        
        if (y % 7 == 0 && data_offset < size) {
            for (size_t i = 0; i < rowbytes && i < 32; i++) {
                row_buffer[i] ^= data[data_offset % size];
            }
            data_offset++;
        }
        
        png_write_row(png_ptr, row_buffer);
        
        if (ctx.offset >= 32768 - 1024) {
            break;
        }
    }

    png_write_end(png_ptr, NULL);

    free(row_buffer);
    if (palette) free(palette);
    png_destroy_write_struct(&png_ptr, &info_ptr);
    free(output_buffer);
    return 0;
}
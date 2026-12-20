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

int png_write_image_fuzzer(const uint8_t *data, size_t size) {
    if (size < 50) {
        return 0;
    }

    png_structp png_ptr = NULL;
    png_infop info_ptr = NULL;
    png_bytepp row_pointers = NULL;
    uint8_t *output_buffer = malloc(32768);
    if (!output_buffer) return 0;
    struct write_context ctx = {output_buffer, 32768, 0};

    png_ptr = png_create_write_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    if (!png_ptr) {
        return 0;
    }

    info_ptr = png_create_info_struct(png_ptr);
    if (!info_ptr) {
        png_destroy_write_struct(&png_ptr, NULL);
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
                palette[i].red = (data[7 + i * 3] % 256);
                palette[i].green = (data[8 + i * 3] % 256);
                palette[i].blue = (data[9 + i * 3] % 256);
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

    row_pointers = (png_bytepp)malloc(sizeof(png_bytep) * height);
    if (!row_pointers) {
        if (palette) free(palette);
        png_destroy_write_struct(&png_ptr, &info_ptr);
        free(output_buffer);
        return 0;
    }

    size_t data_offset = 50;
    for (png_uint_32 y = 0; y < height; y++) {
        row_pointers[y] = (png_bytep)malloc(rowbytes);
        if (!row_pointers[y]) {
            for (png_uint_32 i = 0; i < y; i++) {
                free(row_pointers[i]);
            }
            free(row_pointers);
            if (palette) free(palette);
            png_destroy_write_struct(&png_ptr, &info_ptr);
            free(output_buffer);
            return 0;
        }
        
        for (size_t x = 0; x < rowbytes; x++) {
            if (data_offset < size) {
                row_pointers[y][x] = data[data_offset++];
            } else {
                row_pointers[y][x] = (x + y) % 256;
            }
        }
    }

    png_write_image(png_ptr, row_pointers);
    png_write_end(png_ptr, NULL);

    for (png_uint_32 y = 0; y < height; y++) {
        free(row_pointers[y]);
    }
    free(row_pointers);
    if (palette) free(palette);

    png_destroy_write_struct(&png_ptr, &info_ptr);
    free(output_buffer);
    return 0;
}
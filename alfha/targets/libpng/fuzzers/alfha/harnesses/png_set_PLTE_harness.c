#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <stdint.h>

#include "png.h"

int png_set_PLTE_fuzzer(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    png_structp png_ptr = NULL;
    png_infop info_ptr = NULL;
    png_color *palette = NULL;
    jmp_buf png_jmpbuf;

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
        if (palette) free(palette);
        png_destroy_write_struct(&png_ptr, &info_ptr);
        return 0;
    }


    png_set_IHDR(png_ptr, info_ptr, 100, 100, 8, PNG_COLOR_TYPE_PALETTE, 
                 PNG_INTERLACE_NONE, PNG_COMPRESSION_TYPE_DEFAULT, 
                 PNG_FILTER_TYPE_DEFAULT);

    int num_palette = (data[0] % 256) + 1;
    if (num_palette > 256) num_palette = 256;

    size_t palette_data_size = (size - 1) / 3;
    if (palette_data_size > (size_t)num_palette) {
        palette_data_size = num_palette;
    }

    palette = (png_color*)malloc(num_palette * sizeof(png_color));
    if (!palette) {
        png_destroy_write_struct(&png_ptr, &info_ptr);
        return 0;
    }

    for (int i = 0; i < num_palette; i++) {
        if (i < (int)palette_data_size && (1 + i * 3 + 2) < size) {
            palette[i].red = data[1 + i * 3];
            palette[i].green = data[1 + i * 3 + 1];
            palette[i].blue = data[1 + i * 3 + 2];
        } else {
            palette[i].red = (i * 13) % 256;
            palette[i].green = (i * 17) % 256;
            palette[i].blue = (i * 19) % 256;
        }
    }

    png_set_PLTE(png_ptr, info_ptr, palette, num_palette);

    png_colorp check_palette;
    int check_num_palette;
    if (png_get_PLTE(png_ptr, info_ptr, &check_palette, &check_num_palette)) {
        if (check_num_palette == num_palette) {
            for (int i = 0; i < num_palette && i < check_num_palette; i++) {
                if (check_palette[i].red != palette[i].red ||
                    check_palette[i].green != palette[i].green ||
                    check_palette[i].blue != palette[i].blue) {
                }
            }
        }
    }

    if (num_palette < 256 && size > 1 + num_palette * 3) {
        int extra_entries = data[1 + num_palette * 3] % 32;
        if (num_palette + extra_entries <= 256) {
            png_color *new_palette = (png_color*)realloc(palette, 
                (num_palette + extra_entries) * sizeof(png_color));
            if (new_palette) {
                palette = new_palette;
                for (int i = 0; i < extra_entries; i++) {
                    palette[num_palette + i].red = (i + num_palette) % 256;
                    palette[num_palette + i].green = (i + num_palette + 1) % 256;
                    palette[num_palette + i].blue = (i + num_palette + 2) % 256;
                }
                png_set_PLTE(png_ptr, info_ptr, palette, num_palette + extra_entries);
            }
        }
    }

    free(palette);
    png_destroy_write_struct(&png_ptr, &info_ptr);
    return 0;
}
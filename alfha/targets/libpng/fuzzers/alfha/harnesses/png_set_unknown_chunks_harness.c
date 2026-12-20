#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <stdint.h>

#include "png.h"

int png_set_unknown_chunks_fuzzer(const uint8_t *data, size_t size) {
    if (size < 8) {
        return 0;
    }

    png_structp png_ptr = NULL;
    png_infop info_ptr = NULL;
    png_unknown_chunk *unknowns = NULL;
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
        if (unknowns) {
            for (int i = 0; i < (data[0] % 8) + 1; i++) {
                if (unknowns[i].data) {
                    free(unknowns[i].data);
                }
            }
            free(unknowns);
        }
        png_destroy_write_struct(&png_ptr, &info_ptr);
        return 0;
    }


    int num_unknowns = (data[0] % 8) + 1;
    size_t offset = 1;

    unknowns = (png_unknown_chunk*)malloc(num_unknowns * sizeof(png_unknown_chunk));
    if (!unknowns) {
        png_destroy_write_struct(&png_ptr, &info_ptr);
        return 0;
    }

    memset(unknowns, 0, num_unknowns * sizeof(png_unknown_chunk));

    for (int i = 0; i < num_unknowns && offset + 8 <= size; i++) {
        unknowns[i].name[0] = (data[offset] & 0x7F) | 0x40;
        unknowns[i].name[1] = (data[offset + 1] & 0x7F) | 0x40;
        unknowns[i].name[2] = (data[offset + 2] & 0x7F) | 0x40; 
        unknowns[i].name[3] = (data[offset + 3] & 0x7F) | 0x40;
        unknowns[i].name[4] = '\0';
        offset += 4;

        size_t chunk_size = (data[offset] | (data[offset + 1] << 8)) % 1024;
        offset += 2;

        unknowns[i].location = data[offset] % 4;
        offset += 1;

        if (chunk_size > 0 && offset + chunk_size <= size) {
            unknowns[i].data = (png_bytep)malloc(chunk_size);
            if (unknowns[i].data) {
                memcpy(unknowns[i].data, data + offset, chunk_size);
                unknowns[i].size = chunk_size;
            } else {
                unknowns[i].size = 0;
            }
        } else {
            unknowns[i].data = NULL;
            unknowns[i].size = 0;
        }
        offset += chunk_size;
        
        if (offset >= size) break;
    }

    png_set_unknown_chunks(png_ptr, info_ptr, unknowns, num_unknowns);

    png_unknown_chunkp check_unknowns;
    int check_num_unknowns = png_get_unknown_chunks(png_ptr, info_ptr, &check_unknowns);
    
    if (check_num_unknowns > 0 && check_unknowns) {
        for (int i = 0; i < check_num_unknowns; i++) {
            if (check_unknowns[i].size > 0 && check_unknowns[i].data) {
            }
        }
    }

    for (int i = 0; i < num_unknowns; i++) {
        if (unknowns[i].data) {
            free(unknowns[i].data);
        }
    }
    free(unknowns);

    png_destroy_write_struct(&png_ptr, &info_ptr);
    return 0;
}
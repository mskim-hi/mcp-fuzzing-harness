#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <stdint.h>

#include "png.h"

int png_set_text_fuzzer(const uint8_t *data, size_t size) {
    if (size < 10) {
        return 0;
    }

    png_structp png_ptr = NULL;
    png_infop info_ptr = NULL;
    png_text text_chunks[3];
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
        png_destroy_write_struct(&png_ptr, &info_ptr);
        return 0;
    }


    memset(text_chunks, 0, sizeof(text_chunks));
    
    size_t offset = 0;
    int num_chunks = (data[offset] % 3) + 1;
    offset++;
    
    for (int i = 0; i < num_chunks && offset < size; i++) {
        if (offset + 3 >= size) break;
        
        size_t key_len = (data[offset] % 79) + 1;
        offset++;
        
        if (offset + key_len >= size) break;
        
        char *key = malloc(key_len + 1);
        if (!key) break;
        
        memcpy(key, data + offset, key_len);
        key[key_len] = '\0';
        
        for (size_t j = 0; j < key_len; j++) {
            if (key[j] == 0 || key[j] < 32 || key[j] > 126) {
                key[j] = 'A';
            }
        }
        
        offset += key_len;
        
        if (offset >= size) {
            free(key);
            break;
        }
        
        size_t text_len = data[offset] % 256;
        offset++;
        
        if (offset + text_len > size) {
            text_len = size - offset;
        }
        
        char *text_data = malloc(text_len + 1);
        if (!text_data) {
            free(key);
            break;
        }
        
        if (text_len > 0) {
            memcpy(text_data, data + offset, text_len);
        }
        text_data[text_len] = '\0';
        offset += text_len;
        
        text_chunks[i].key = key;
        text_chunks[i].text = text_data;
        text_chunks[i].text_length = text_len;
        
        if (offset < size) {
            text_chunks[i].compression = (data[offset] % 2) ? PNG_TEXT_COMPRESSION_zTXt : PNG_TEXT_COMPRESSION_NONE;
            offset++;
        } else {
            text_chunks[i].compression = PNG_TEXT_COMPRESSION_NONE;
        }
        
        if (text_chunks[i].compression == PNG_TEXT_COMPRESSION_zTXt && text_len > 100) {
            text_chunks[i].compression = PNG_TEXT_COMPRESSION_NONE;
        }
    }

    png_set_text(png_ptr, info_ptr, text_chunks, num_chunks);

    for (int i = 0; i < num_chunks; i++) {
        if (text_chunks[i].key) {
            free((void*)text_chunks[i].key);
        }
        if (text_chunks[i].text) {
            free((void*)text_chunks[i].text);
        }
    }

    png_destroy_write_struct(&png_ptr, &info_ptr);
    return 0;
}
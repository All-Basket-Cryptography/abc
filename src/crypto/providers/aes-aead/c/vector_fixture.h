#ifndef ABC_AES_AEAD_VECTOR_FIXTURE_H
#define ABC_AES_AEAD_VECTOR_FIXTURE_H

#include "aes_aead.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *name;
    abc_aes_aead_profile profile;
    int encrypt;
    int reject;
    abc_aes_aead_input key;
    abc_aes_aead_input nonce;
    abc_aes_aead_input aad;
    abc_aes_aead_input input;
    abc_aes_aead_input expected;
} abc_aes_aead_vector;

static int fixture_line(FILE *file, char **buffer, size_t *capacity) {
    size_t length = 0;
    int value;
    while ((value = fgetc(file)) != EOF && value != '\n') {
        if (length + 1 >= *capacity) {
            if (*capacity > SIZE_MAX / 2) {
                return -1;
            }
            size_t next = *capacity == 0 ? 128 : 2 * *capacity;
            char *allocated = (char *)realloc(*buffer, next);
            if (allocated == NULL) {
                return -1;
            }
            *buffer = allocated;
            *capacity = next;
        }
        (*buffer)[length++] = (char)value;
    }
    if (value == EOF && length == 0) {
        return ferror(file) ? -1 : 0;
    }
    if (length == 0) {
        return 2;
    }
    if ((*buffer)[length - 1] == '\r') {
        --length;
    }
    (*buffer)[length] = '\0';
    return 1;
}

static int fixture_hex(unsigned char color) {
    if (color >= '0' && color <= '9') {
        return color - '0';
    }
    return color >= 'a' && color <= 'f' ? color - 'a' + 10 : -1;
}

static int fixture_bytes(char *field, abc_aes_aead_input *bytes) {
    size_t length = strlen(field);
    if (length % 2 != 0) {
        return 0;
    }
    unsigned char *decoded = (unsigned char *)field;
    for (size_t i = 0; i < length; i += 2) {
        int high = fixture_hex(decoded[i]), low = fixture_hex(decoded[i + 1]);
        if (high < 0 || low < 0) {
            return 0;
        }
        decoded[i / 2] = (unsigned char)(16 * high + low);
    }
    bytes->data = decoded;
    bytes->len = length / 2;
    return 1;
}

static int fixture_vector(char *line, abc_aes_aead_vector *vector) {
    char *fields[7] = {line, NULL, NULL, NULL, NULL, NULL, NULL};
    for (size_t i = 1; i < 7; ++i) {
        char *delimiter = strchr(fields[i - 1], '|');
        if (delimiter == NULL) {
            return 0;
        }
        *delimiter = '\0';
        fields[i] = delimiter + 1;
    }
    if (strchr(fields[6], '|') != NULL) {
        return 0;
    }
    vector->name = fields[0];
    vector->profile = abc_aes_aead_lookup(fields[0]);
    vector->encrypt = strcmp(fields[1], "seal") == 0;
    vector->reject = strcmp(fields[6], "!") == 0;
    return vector->profile != ABC_AES_AEAD_PROFILE_COUNT
           && (vector->encrypt ? !vector->reject : strcmp(fields[1], "open") == 0)
           && fixture_bytes(fields[2], &vector->key)
           && fixture_bytes(fields[3], &vector->nonce)
           && fixture_bytes(fields[4], &vector->aad)
           && fixture_bytes(fields[5], &vector->input)
           && (vector->reject || fixture_bytes(fields[6], &vector->expected));
}

static int replay_fixture(const char *path, int (*matches)(const abc_aes_aead_vector *)) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        fprintf(stderr, "cannot open fixture %s\n", path);
        return 0;
    }
    char *line = NULL;
    size_t capacity = 0;
    unsigned int counts[ABC_AES_AEAD_PROFILE_COUNT] = {0, 0, 0, 0};
    unsigned int number = 0;
    int status;
    while ((status = fixture_line(file, &line, &capacity)) > 0) {
        ++number;
        if (status == 2 || line[0] == '#' || line[0] == '\0') {
            continue;
        }
        abc_aes_aead_vector vector;
        if (!fixture_vector(line, &vector) || !matches(&vector)) {
            fprintf(stderr, "fixture mismatch on line %u\n", number);
            status = -1;
            break;
        }
        ++counts[vector.profile];
    }
    free(line);
    fclose(file);
    if (status < 0) {
        return 0;
    }
    const char *names[] = {"aes192-gcm", "aes128-ccm", "aes192-ccm", "aes256-ccm"};
    unsigned int total = 0;
    for (size_t i = 0; i < ABC_AES_AEAD_PROFILE_COUNT; ++i) {
        if (counts[i] == 0) {
            fprintf(stderr, "No vectors for %s\n", names[i]);
            return 0;
        }
        printf("%s: %u\n", names[i], counts[i]);
        total += counts[i];
    }
    printf("passed %u vectors; %s\n", total, abc_aes_aead_provider());
    return 1;
}

#endif

#ifndef ABC_XCHACHA_VECTOR_FIXTURE_H
#define ABC_XCHACHA_VECTOR_FIXTURE_H

#include "xchacha.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum fixture_operation { FIXTURE_XOR, FIXTURE_SEAL, FIXTURE_OPEN };

typedef struct {
    enum fixture_operation operation;
    int reject;
    uint32_t counter;
    abc_xchacha_input key, nonce, aad, input, expected;
} xchacha_vector;

static int fixture_line(FILE *file, char **buffer, size_t *capacity) {
    size_t length = 0;
    int value;
    while ((value = fgetc(file)) != EOF && value != '\n') {
        if (value == 0) {
            return -1;
        }
        if (length + 1 >= *capacity) {
            if (*capacity > SIZE_MAX / 2) {
                return -1;
            }
            size_t next = *capacity == 0 ? 256 : 2 * *capacity;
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

static int fixture_nibble(unsigned char digit) {
    if (digit >= '0' && digit <= '9') {
        return digit - '0';
    }
    return digit >= 'a' && digit <= 'f' ? digit - 'a' + 10 : -1;
}

static int fixture_bytes(char *field, abc_xchacha_input *bytes) {
    size_t length = strlen(field);
    if (length % 2 != 0) {
        return 0;
    }
    unsigned char *decoded = (unsigned char *)field;
    for (size_t i = 0; i < length; i += 2) {
        int high = fixture_nibble(decoded[i]), low = fixture_nibble(decoded[i + 1]);
        if (high < 0 || low < 0) {
            return 0;
        }
        decoded[i / 2] = (unsigned char)(16 * high + low);
    }
    bytes->data = decoded;
    bytes->len = length / 2;
    return 1;
}

static int fixture_counter(const char *field, uint32_t *counter) {
    uint64_t value = 0;
    if (*field == '\0') {
        return 0;
    }
    for (; *field != '\0'; ++field) {
        if (*field < '0' || *field > '9') {
            return 0;
        }
        value = value * 10 + (unsigned int)(*field - '0');
        if (value > UINT32_MAX) {
            return 0;
        }
    }
    *counter = (uint32_t)value;
    return 1;
}

static int fixture_vector(char *line, xchacha_vector *vector) {
    char *fields[8] = {line, NULL, NULL, NULL, NULL, NULL, NULL, NULL};
    for (size_t i = 1; i < 8; ++i) {
        char *delimiter = strchr(fields[i - 1], '|');
        if (delimiter == NULL) {
            return 0;
        }
        *delimiter = '\0';
        fields[i] = delimiter + 1;
    }
    if (strchr(fields[7], '|') != NULL) {
        return 0;
    }
    if (strcmp(fields[0], "xchacha20") == 0) {
        vector->operation = FIXTURE_XOR;
        if (strcmp(fields[1], "xor") != 0 || fields[5][0] != '\0'
                || !fixture_counter(fields[4], &vector->counter)) {
            return 0;
        }
    } else if (strcmp(fields[0], "xchacha20-poly1305") == 0 && fields[4][0] == '\0') {
        if (strcmp(fields[1], "seal") == 0) {
            vector->operation = FIXTURE_SEAL;
        } else if (strcmp(fields[1], "open") == 0) {
            vector->operation = FIXTURE_OPEN;
        } else {
            return 0;
        }
    } else {
        return 0;
    }
    vector->reject = strcmp(fields[7], "!") == 0;
    return fixture_bytes(fields[2], &vector->key)
        && fixture_bytes(fields[3], &vector->nonce)
        && fixture_bytes(fields[5], &vector->aad)
        && fixture_bytes(fields[6], &vector->input)
        && (vector->reject || fixture_bytes(fields[7], &vector->expected));
}

static abc_xchacha_status expected_rejection(const xchacha_vector *vector) {
    if (vector->operation == FIXTURE_OPEN && vector->key.len == ABC_XCHACHA_KEY_SIZE
            && vector->nonce.len == ABC_XCHACHA_NONCE_SIZE
            && vector->aad.len <= ABC_XCHACHA_MAX_INPUT
            && vector->input.len <= ABC_XCHACHA_MAX_INPUT) {
        return ABC_XCHACHA_AUTH_FAILED;
    }
    return ABC_XCHACHA_INVALID;
}

static int replay_fixture(const char *path, int (*matches)(const xchacha_vector *)) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        fprintf(stderr, "cannot open fixture %s\n", path);
        return 0;
    }
    char *line = NULL;
    size_t capacity = 0, number = 0, raw = 0, aead = 0;
    int status;
    while ((status = fixture_line(file, &line, &capacity)) > 0) {
        ++number;
        if (status == 2 || line[0] == '#' || line[0] == '\0') {
            continue;
        }
        xchacha_vector vector;
        if (!fixture_vector(line, &vector) || !matches(&vector)) {
            fprintf(stderr, "fixture mismatch on line %zu\n", number);
            status = -1;
            break;
        }
        if (vector.operation == FIXTURE_XOR) {
            ++raw;
        } else {
            ++aead;
        }
    }
    free(line);
    fclose(file);
    if (status < 0 || raw == 0 || aead == 0) {
        return 0;
    }
    printf("xchacha20: %zu\nxchacha20-poly1305: %zu\npassed %zu vectors; %s\n",
           raw, aead, raw + aead, abc_xchacha_provider());
    return 1;
}

#endif

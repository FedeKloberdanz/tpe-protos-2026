#include "users.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#define USERS_INITIAL_CAP 16

struct user_entry {
    char name[USERS_MAX_LEN + 1];
    char pass[USERS_MAX_LEN + 1];
    size_t pass_len;
};

static struct user_entry *entries       = NULL;
static size_t             entry_count   = 0;
static size_t             entry_cap     = 0;
static bool               auth_enforced = false;

static void
secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

static bool
const_time_eq(const char *a, size_t a_len, const char *b, size_t b_len) {
    const size_t max_len = (a_len > b_len) ? a_len : b_len;
    uint8_t      diff    = (a_len != b_len) ? 1 : 0;
    for (size_t i = 0; i < max_len; i++) {
        const uint8_t ca = (i < a_len) ? (uint8_t)a[i] : 0;
        const uint8_t cb = (i < b_len) ? (uint8_t)b[i] : 0;
        diff |= (uint8_t)(ca ^ cb);
    }
    return diff == 0;
}

static bool
valid_credential(const char *s, size_t *out_len) {
    if (s == NULL) {
        return false;
    }
    size_t len = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        if (*p <= 0x20 || *p == 0x7F) {
            /* Rechaza espacios, CR, LF, tabs y caracteres de control */
            return false;
        }
        len++;
        if (len > USERS_MAX_LEN) {
            return false;
        }
    }
    if (len == 0) {
        return false;
    }
    if (out_len != NULL) {
        *out_len = len;
    }
    return true;
}

static ssize_t
find_user_index(const char *username) {
    for (size_t i = 0; i < entry_count; i++) {
        if (strcmp(entries[i].name, username) == 0) {
            return (ssize_t)i;
        }
    }
    return -1;
}

void
users_init(void) {
    users_destroy();
}

void
users_destroy(void) {
    if (entries != NULL) {
        secure_zero(entries, entry_cap * sizeof(*entries));
        free(entries);
        entries = NULL;
    }
    entry_count   = 0;
    entry_cap     = 0;
    auth_enforced = false;
}

enum users_status
users_add(const char *username, const char *password) {
    size_t ulen = 0;
    size_t plen = 0;
    if (!valid_credential(username, &ulen) || !valid_credential(password, &plen)) {
        return USERS_INVALID_ARG;
    }

    if (find_user_index(username) >= 0) {
        return USERS_ALREADY_EXISTS;
    }

    if (entry_count == entry_cap) {
        size_t new_cap = (entry_cap == 0) ? USERS_INITIAL_CAP : entry_cap * 2;
        if (new_cap < entry_cap || new_cap > SIZE_MAX / sizeof(*entries)) {
            return USERS_ENOMEM;
        }
        struct user_entry *tmp = calloc(new_cap, sizeof(*entries));
        if (tmp == NULL) {
            return USERS_ENOMEM;
        }
        if (entries != NULL) {
            memcpy(tmp, entries, entry_count * sizeof(*entries));
            secure_zero(entries, entry_cap * sizeof(*entries));
            free(entries);
        }
        entries   = tmp;
        entry_cap = new_cap;
    }

    struct user_entry *slot = &entries[entry_count];
    memcpy(slot->name, username, ulen + 1);
    memcpy(slot->pass, password, plen + 1);
    slot->pass_len = plen;
    entry_count++;
    auth_enforced = true;

    return USERS_OK;
}

enum users_status
users_remove(const char *username) {
    if (!valid_credential(username, NULL)) {
        return USERS_INVALID_ARG;
    }

    ssize_t idx = find_user_index(username);
    if (idx < 0) {
        return USERS_NOT_FOUND;
    }

    size_t uidx = (size_t)idx;
    if (uidx + 1 < entry_count) {
        memmove(&entries[uidx],
                &entries[uidx + 1],
                (entry_count - uidx - 1) * sizeof(*entries));
    }
    entry_count--;
    secure_zero(&entries[entry_count], sizeof(entries[entry_count]));

    return USERS_OK;
}

bool
users_validate(const char *username, const char *password) {
    size_t plen = 0;
    if (!valid_credential(username, NULL) || !valid_credential(password, &plen)) {
        return false;
    }

    ssize_t idx = find_user_index(username);
    if (idx < 0) {
        return false;
    }

    const struct user_entry *u = &entries[(size_t)idx];
    return const_time_eq(u->pass, u->pass_len, password, plen);
}

size_t
users_count(void) {
    return entry_count;
}

bool
users_auth_required(void) {
    return auth_enforced || entry_count > 0;
}

size_t
users_list(const char **out_usernames, size_t max_count) {
    if (out_usernames == NULL || max_count == 0) {
        return 0;
    }
    size_t n = (entry_count < max_count) ? entry_count : max_count;
    for (size_t i = 0; i < n; i++) {
        out_usernames[i] = entries[i].name;
    }
    return n;
}

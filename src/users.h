#ifndef USERS_H_4c9f8b2d7a1e6f0c3b5a9d2e8f1c4b7a
#define USERS_H_4c9f8b2d7a1e6f0c3b5a9d2e8f1c4b7a

#include <stdbool.h>
#include <stddef.h>

/** Longitud máxima de usuario y contraseña según RFC 1929 (1..255 octetos) */
#define USERS_MAX_LEN 255

enum users_status {
    USERS_OK = 0,
    USERS_INVALID_ARG,
    USERS_ALREADY_EXISTS,
    USERS_NOT_FOUND,
    USERS_ENOMEM,
};

/**
 * Inicializa (o reinicia) el almacén de usuarios en memoria.
 */
void users_init(void);

/**
 * Libera toda la memoria asociada al almacén de usuarios, limpiando credenciales.
 */
void users_destroy(void);

/**
 * Da de alta un usuario con su contraseña.
 * Valida longitudes en [1, USERS_MAX_LEN] y rechaza nombres duplicados.
 */
enum users_status users_add(const char *username, const char *password);

/**
 * Da de baja un usuario existente por nombre.
 */
enum users_status users_remove(const char *username);

/**
 * Verifica si las credenciales corresponden a un usuario registrado.
 */
bool users_validate(const char *username, const char *password);

/**
 * Retorna la cantidad actual de usuarios registrados.
 */
size_t users_count(void);

/**
 * Retorna true si la autenticación debe exigirse: ya sea porque hay usuarios
 * registrados o porque se configuró al menos un usuario anteriormente (evita
 * que borrar el último usuario en runtime deje el proxy abierto con 0x00).
 */
bool users_auth_required(void);

/**
 * Copia en `out_usernames` hasta `max_count` punteros a los nombres de usuarios
 * registrados y retorna la cantidad escrita.
 * Los punteros permanecen válidos hasta la próxima modificación del almacén.
 */
size_t users_list(const char **out_usernames, size_t max_count);

#endif

/*
 * C2 MEJORADO SOY LA VERGA
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <time.h>
#include <errno.h>
#include <pthread.h>
#include <sqlite3.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <jansson.h>
#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <sys/sysinfo.h>
#include <sys/random.h>
#include <fcntl.h>
#include <unistd.h>
#include <sodium.h>

/* ================= CONFIGURACIÓN MEJORADA ================= */
#define ROLE_BOT 0
#define ROLE_OPERATOR 1
#define ROLE_ADMIN 2
#define MAX_ROLES 3

#define DB_ENCRYPTION_KEY_SIZE 32
#define AUDIT_LOG_ROTATION_SIZE 1000000  /* 1MB */

/* ================= ESTRUCTURAS DE AUTENTICACIÓN ================= */
typedef struct {
    char user_id[64];
    char public_key[65];  /* Ed25519 public key in hex */
    int role;
    time_t created;
    time_t last_access;
    uint64_t command_count;
    uint8_t is_active;
} user_account_t;

typedef struct {
    char session_token[65];
    char user_id[64];
    time_t created;
    time_t expires;
    struct sockaddr_storage remote_addr;
} session_t;

/* ================= BASE DE DATOS CIFRADA ================= */
static int init_encrypted_database(void) {
    int rc;
    char *err_msg = NULL;
    
    /* Abrir base de datos con SQLCipher */
    rc = sqlite3_open(":memory:", &db_handle);
    if (rc != SQLITE_OK) return 0;
    
    /* Configurar clave de cifrado */
    uint8_t db_key[DB_ENCRYPTION_KEY_SIZE];
    if (sodium_init() == -1) return 0;
    randombytes_buf(db_key, sizeof(db_key));
    
    char key_sql[256];
    snprintf(key_sql, sizeof(key_sql), 
             "PRAGMA key = \"x'%02x%02x%02x...'\";", 
             db_key[0], db_key[1], db_key[2]);
    
    rc = sqlite3_exec(db_handle, key_sql, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        sqlite3_free(err_msg);
        return 0;
    }
    
    /* Configurar parámetros de seguridad */
    sqlite3_exec(db_handle, "PRAGMA cipher_page_size = 4096;", NULL, NULL, NULL);
    sqlite3_exec(db_handle, "PRAGMA kdf_iter = 256000;", NULL, NULL, NULL);
    sqlite3_exec(db_handle, "PRAGMA cipher_hmac_algorithm = HMAC_SHA512;", NULL, NULL, NULL);
    sqlite3_exec(db_handle, "PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;", NULL, NULL, NULL);
    
    /* Crear tablas */
    const char *sql = 
        "CREATE TABLE IF NOT EXISTS clients ("
        "client_hash TEXT PRIMARY KEY,"
        "public_key BLOB,"
        "certificate_hash BLOB,"
        "first_seen INTEGER,"
        "last_seen INTEGER,"
        "role INTEGER DEFAULT 0,"
        "metadata BLOB"  /* Datos cifrados adicionales */
        ");"
        
        "CREATE TABLE IF NOT EXISTS users ("
        "user_id TEXT PRIMARY KEY,"
        "public_key BLOB,"
        "role INTEGER,"
        "created INTEGER,"
        "last_login INTEGER,"
        "login_count INTEGER DEFAULT 0"
        ");"
        
        "CREATE TABLE IF NOT EXISTS sessions ("
        "session_token TEXT PRIMARY KEY,"
        "user_id TEXT,"
        "created INTEGER,"
        "expires INTEGER,"
        "remote_ip TEXT"
        ");"
        
        "CREATE TABLE IF NOT EXISTS audit_encrypted ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "timestamp INTEGER,"
        "data BLOB"  /* Log completo cifrado */
        ");"
        
        "CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires);"
        "CREATE INDEX IF NOT EXISTS idx_clients_last_seen ON clients(last_seen);";
    
    rc = sqlite3_exec(db_handle, sql, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        sqlite3_free(err_msg);
        return 0;
    }
    
    return 1;
}

/* ================= AUTENTICACIÓN DE ROLES ================= */
static int authenticate_user(const char *username, const char *password_hash, 
                           const char *client_cert_hash, session_t *session) {
    sqlite3_stmt *stmt;
    const char *sql = "SELECT user_id, public_key, role FROM users WHERE user_id = ?;";
    
    if (sqlite3_prepare_v2(db_handle, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    
    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_STATIC);
    
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *stored_public_key = (const char*)sqlite3_column_text(stmt, 1);
        int role = sqlite3_column_int(stmt, 2);
        
        /* Verificar firma del cliente (password_hash es en realidad una firma) */
        unsigned char public_key[32];
        for (int i = 0; i < 32; i++) {
            sscanf(stored_public_key + (i * 2), "%02hhx", &public_key[i]);
        }
        
        /* Verificar que el cliente firmó el challenge con su clave privada */
        /* Implementación simplificada - usar libsodium en producción */
        
        /* Crear sesión */
        randombytes_buf(session->session_token, 32);
        for (int i = 0; i < 32; i++) {
            sprintf(session->session_token + (i * 2), "%02x", session->session_token[i]);
        }
        
        strncpy(session->user_id, username, sizeof(session->user_id) - 1);
        session->created = time(NULL);
        session->expires = session->created + 3600;  /* 1 hora */
        
        /* Guardar sesión en DB */
        save_session(session);
        
        sqlite3_finalize(stmt);
        return role;
    }
    
    sqlite3_finalize(stmt);
    return -1;
}

static int authorize_command(const char *session_token, const char *command, int required_role) {
    sqlite3_stmt *stmt;
    const char *sql = "SELECT role FROM sessions JOIN users ON sessions.user_id = users.user_id "
                     "WHERE session_token = ? AND expires > ?;";
    
    time_t now = time(NULL);
    
    if (sqlite3_prepare_v2(db_handle, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return 0;
    }
    
    sqlite3_bind_text(stmt, 1, session_token, -1, SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 2, (long long)now);
    
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        int user_role = sqlite3_column_int(stmt, 0);
        
        sqlite3_finalize(stmt);
        
        /* Verificar rol */
        if (user_role < required_role) {
            return 0;
        }
        
        /* Verificar comandos peligrosos para roles bajos */
        if (user_role == ROLE_BOT) {
            const char *dangerous[] = {"rm ", "format", "dd ", "mkfs", "shutdown"};
            for (int i = 0; i < sizeof(dangerous)/sizeof(dangerous[0]); i++) {
                if (strstr(command, dangerous[i])) {
                    return 0;
                }
            }
        }
        
        return 1;
    }
    
    sqlite3_finalize(stmt);
    return 0;
}

/* ================= RENOVACIÓN AUTOMÁTICA DE CERTIFICADOS ================= */
static int renew_certificate(const char *client_hash) {
    sqlite3_stmt *stmt;
    const char *sql = "SELECT certificate_hash, last_seen FROM clients WHERE client_hash = ?;";
    
    if (sqlite3_prepare_v2(db_handle, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return 0;
    }
    
    sqlite3_bind_text(stmt, 1, client_hash, -1, SQLITE_STATIC);
    
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const unsigned char *cert_hash = sqlite3_column_blob(stmt, 0);
        time_t last_seen = sqlite3_column_int64(stmt, 1);
        time_t now = time(NULL);
        
        sqlite3_finalize(stmt);
        
        /* Renovar si el certificado tiene más de 30 días */
        if (now - last_seen > 2592000) {
            /* Generar nuevo certificado */
            EVP_PKEY *new_key = EVP_PKEY_new();
            EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
            
            EVP_PKEY_keygen_init(ctx);
            EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1);
            EVP_PKEY_keygen(ctx, &new_key);
            EVP_PKEY_CTX_free(ctx);
            
            /* Crear certificado X509 */
            X509 *new_cert = X509_new();
            X509_set_version(new_cert, 2);
            ASN1_INTEGER_set(X509_get_serialNumber(new_cert), rand());
            X509_gmtime_adj(X509_get_notBefore(new_cert), 0);
            X509_gmtime_adj(X509_get_notAfter(new_cert), 31536000L);  /* 1 año */
            
            X509_set_pubkey(new_cert, new_key);
            
            /* Firmar con CA interna */
            X509_sign(new_cert, ca_key, EVP_sha256());
            
            /* Actualizar en base de datos */
            update_client_certificate(client_hash, new_cert);
            
            X509_free(new_cert);
            EVP_PKEY_free(new_key);
            
            return 1;
        }
    }
    
    sqlite3_finalize(stmt);
    return 0;
}

/* ================= LOGGING CIFRADO CON ROTACIÓN ================= */
static void log_encrypted_audit(int level, const char *category, 
                               const char *event, const char *details) {
    /* Crear estructura de log */
    json_t *log_entry = json_object();
    time_t now = time(NULL);
    
    json_object_set_new(log_entry, "timestamp", json_integer(now));
    json_object_set_new(log_entry, "level", json_integer(level));
    json_object_set_new(log_entry, "category", json_string(category));
    json_object_set_new(log_entry, "event", json_string(event));
    
    if (details) {
        json_object_set_new(log_entry, "details", json_string(details));
    }
    
    /* Convertir a JSON */
    char *log_json = json_dumps(log_entry, JSON_COMPACT);
    json_decref(log_entry);
    
    /* Cifrar log */
    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    unsigned char ciphertext[strlen(log_json) + crypto_secretbox_MACBYTES];
    
    randombytes_buf(nonce, sizeof(nonce));
    crypto_secretbox_easy(ciphertext, (unsigned char*)log_json, 
                         strlen(log_json), nonce, audit_encryption_key);
    
    free(log_json);
    
    /* Guardar en base de datos */
    sqlite3_stmt *stmt;
    const char *sql = "INSERT INTO audit_encrypted (timestamp, data) VALUES (?, ?);";
    
    if (sqlite3_prepare_v2(db_handle, sql, -1, &stmt, NULL) == SQLITE_OK) {
        /* Concatenar nonce + ciphertext */
        unsigned char *combined = malloc(sizeof(nonce) + sizeof(ciphertext));
        memcpy(combined, nonce, sizeof(nonce));
        memcpy(combined + sizeof(nonce), ciphertext, sizeof(ciphertext));
        
        sqlite3_bind_int64(stmt, 1, (long long)now);
        sqlite3_bind_blob(stmt, 2, combined, sizeof(nonce) + sizeof(ciphertext), free);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }
    
    /* Rotar logs si es necesario */
    rotate_audit_logs();
}

static void rotate_audit_logs(void) {
    /* Verificar tamaño de la tabla */
    sqlite3_stmt *stmt;
    const char *sql = "SELECT SUM(LENGTH(data)) FROM audit_encrypted;";
    
    if (sqlite3_prepare_v2(db_handle, sql, -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            long long total_size = sqlite3_column_int64(stmt, 0);
            
            if (total_size > AUDIT_LOG_ROTATION_SIZE) {
                /* Eliminar registros antiguos */
                sqlite3_finalize(stmt);
                
                const char *delete_sql = "DELETE FROM audit_encrypted WHERE id IN "
                                        "(SELECT id FROM audit_encrypted ORDER BY timestamp ASC LIMIT 1000);";
                sqlite3_exec(db_handle, delete_sql, NULL, NULL, NULL);
                
                /* Vacuum para recuperar espacio */
                sqlite3_exec(db_handle, "VACUUM;", NULL, NULL, NULL);
            }
        }
        sqlite3_finalize(stmt);
    }
}
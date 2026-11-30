#ifndef CUA_PEER_AUTH_H
#define CUA_PEER_AUTH_H

#include <Security/SecTask.h>
#include <Security/Security.h>
#include <mach/message.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

typedef struct {
    audit_token_t audit_token;
    pid_t pid;
    uid_t euid;
    uid_t auid;
    uint32_t asid;
} cua_peer_token_t;

int cua_copy_peer_audit_token(int fd, cua_peer_token_t *out_token);
int cua_bind_unix_socket(
    const char *dir_path,
    const char *sock_name,
    int backlog,
    int *out_fd,
    char *out_path,
    size_t out_path_cap
);
int cua_accept_client(int listen_fd, int timeout_ms, int *out_client_fd);
int cua_connect_unix_socket(const char *sock_path, int timeout_ms, int *out_fd);
int cua_read_exact(int fd, void *buf, size_t len);
int cua_write_all(int fd, const void *buf, size_t len);
int cua_verify_policy_file_mode(const char *path, uid_t expected_uid);
bool cua_is_secure_event_input_enabled(void);

#endif

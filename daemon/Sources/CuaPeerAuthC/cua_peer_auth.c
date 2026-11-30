#include "cua_peer_auth.h"

#include <Carbon/Carbon.h>
#include <bsm/libbsm.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

int cua_copy_peer_audit_token(int fd, cua_peer_token_t *out_token) {
    if (fd < 0 || out_token == NULL) {
        return EINVAL;
    }
    audit_token_t raw;
    memset(&raw, 0, sizeof(raw));
    socklen_t len = (socklen_t)sizeof(raw);
    if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &raw, &len) != 0) {
        return errno ? errno : EIO;
    }
    if (len != (socklen_t)sizeof(raw)) {
        return EPROTO;
    }
    out_token->audit_token = raw;
    out_token->pid = audit_token_to_pid(raw);
    out_token->euid = audit_token_to_euid(raw);
    out_token->auid = audit_token_to_auid(raw);
    out_token->asid = (uint32_t)audit_token_to_asid(raw);
    return 0;
}

static int verify_secure_dir(const char *dir_path, uid_t uid) {
    struct stat st;
    if (lstat(dir_path, &st) != 0) {
        if (errno != ENOENT) {
            return errno;
        }
        if (mkdir(dir_path, 0700) != 0 && errno != EEXIST) {
            return errno;
        }
        if (lstat(dir_path, &st) != 0) {
            return errno;
        }
    }
    if (!S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode)) {
        return ENOTDIR;
    }
    if (st.st_uid != uid) {
        return EACCES;
    }
    if ((st.st_mode & 0777) != 0700) {
        if (chmod(dir_path, 0700) != 0) {
            return errno;
        }
        if (lstat(dir_path, &st) != 0 || (st.st_mode & 0777) != 0700) {
            return EACCES;
        }
    }
    return 0;
}

int cua_bind_unix_socket(
    const char *dir_path,
    const char *sock_name,
    int backlog,
    int *out_fd,
    char *out_path,
    size_t out_path_cap
) {
    if (!dir_path || !sock_name || !out_fd) {
        return EINVAL;
    }
    uid_t uid = getuid();
    int dir_err = verify_secure_dir(dir_path, uid);
    if (dir_err != 0) {
        return dir_err;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    int written = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/%s", dir_path, sock_name);
    if (written <= 0 || (size_t)written >= sizeof(addr.sun_path)) {
        return ENAMETOOLONG;
    }

    struct stat existing;
    if (lstat(addr.sun_path, &existing) == 0) {
        if (!S_ISSOCK(existing.st_mode) || S_ISLNK(existing.st_mode) || existing.st_uid != uid) {
            return EACCES;
        }
        if (unlink(addr.sun_path) != 0) {
            return errno;
        }
    } else if (errno != ENOENT) {
        return errno;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return errno;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    fcntl(fd, F_SETFD, FD_CLOEXEC);

    mode_t prev_mask = umask(0177);
    int bind_res = bind(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    int bind_errno = errno;
    umask(prev_mask);
    if (bind_res != 0) {
        close(fd);
        return bind_errno ? bind_errno : EIO;
    }

    struct stat bound_st;
    if (lstat(addr.sun_path, &bound_st) != 0 || !S_ISSOCK(bound_st.st_mode) ||
        bound_st.st_uid != uid || (bound_st.st_mode & 0777) != 0600) {
        close(fd);
        unlink(addr.sun_path);
        return EACCES;
    }

    if (listen(fd, backlog) != 0) {
        int err = errno;
        close(fd);
        unlink(addr.sun_path);
        return err ? err : EIO;
    }

    if (out_path && out_path_cap > 0) {
        snprintf(out_path, out_path_cap, "%s", addr.sun_path);
    }
    *out_fd = fd;
    return 0;
}

static void apply_socket_timeouts(int fd, int timeout_ms) {
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    if (timeout_ms > 0) {
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
}

int cua_accept_client(int listen_fd, int timeout_ms, int *out_client_fd) {
    if (listen_fd < 0 || !out_client_fd) {
        return EINVAL;
    }
    int client_fd = accept(listen_fd, NULL, NULL);
    if (client_fd < 0) {
        return errno ? errno : EIO;
    }
    apply_socket_timeouts(client_fd, timeout_ms);
    *out_client_fd = client_fd;
    return 0;
}

int cua_connect_unix_socket(const char *sock_path, int timeout_ms, int *out_fd) {
    if (!sock_path || !out_fd) {
        return EINVAL;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return errno;
    }
    apply_socket_timeouts(fd, timeout_ms);

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return ENAMETOOLONG;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    if (connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        int err = errno;
        close(fd);
        return err ? err : EIO;
    }
    *out_fd = fd;
    return 0;
}

int cua_read_exact(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t remaining = len;
    while (remaining > 0) {
        ssize_t n = read(fd, p, remaining);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return errno ? errno : EIO;
        }
        if (n == 0) {
            return ECONNRESET;
        }
        p += n;
        remaining -= (size_t)n;
    }
    return 0;
}

int cua_write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t remaining = len;
    while (remaining > 0) {
        ssize_t n = write(fd, p, remaining);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return errno ? errno : EIO;
        }
        if (n == 0) {
            return EPIPE;
        }
        p += n;
        remaining -= (size_t)n;
    }
    return 0;
}

int cua_verify_policy_file_mode(const char *path, uid_t expected_uid) {
    if (!path) {
        return EINVAL;
    }
    struct stat st;
    if (lstat(path, &st) != 0) {
        return errno;
    }
    if (!S_ISREG(st.st_mode) || S_ISLNK(st.st_mode)) {
        return EINVAL;
    }
    if (st.st_uid != expected_uid) {
        return EACCES;
    }
    if ((st.st_mode & 0077) != 0) {
        return EPERM;
    }
    return 0;
}

bool cua_is_secure_event_input_enabled(void) {
    return IsSecureEventInputEnabled();
}

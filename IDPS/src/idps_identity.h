#ifndef IDPS_IDENTITY_H
#define IDPS_IDENTITY_H

#include <pwd.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

struct idps_roles {
    uid_t gateway, worker;
    gid_t gateway_group, worker_group;
};

static inline int idps_load_roles(struct idps_roles *roles, int worker)
{
    struct passwd *account = getpwnam("vehicle-gateway");
    if (!account) return -1;
    roles->gateway = account->pw_uid;
    roles->gateway_group = account->pw_gid;
    account = getpwnam("vehicle-idps");
    if (!account) return -1;
    roles->worker = account->pw_uid;
    roles->worker_group = account->pw_gid;
    if (!roles->worker || !roles->gateway || !roles->gateway_group || !roles->worker_group ||
        roles->worker == roles->gateway || roles->worker_group == roles->gateway_group) return -1;
    return geteuid() == (worker ? roles->worker : roles->gateway) ? 0 : -1;
}

/* Walk from the trusted root. Only the final directory grants write access
 * to the worker's dedicated group. Neither symlinks nor dot components qualify. */
static inline int idps_socket_directory(const char *path, const struct idps_roles *roles)
{
    char prefix[sizeof(((struct sockaddr_un *)0)->sun_path)];
    if (path[0] != '/' || strlen(path) >= sizeof(prefix)) return -1;
    strcpy(prefix, path);
    char *part = prefix + 1;
    for (;;) {
        char *slash = strchr(part, '/');
        if (slash) *slash = '\0';
        if (!*part || !strcmp(part, ".") || !strcmp(part, "..")) return -1;
        if (!slash) return part == prefix + 1 ? -1 : 0;
        struct stat st;
        if (lstat(prefix, &st) || !S_ISDIR(st.st_mode) || st.st_uid != 0) return -1;
        if (!strchr(slash + 1, '/')) {
            if (st.st_gid != roles->worker_group || (st.st_mode & 07777) != 0771) return -1;
        } else if (st.st_mode & 0022) return -1;
        *slash = '/';
        part = slash + 1;
    }
}

static inline int idps_peer(int fd, uid_t expected, struct ucred *cred)
{
    socklen_t size = sizeof(*cred);
    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, cred, &size) == 0 &&
           size == sizeof(*cred) && cred->uid == expected;
}
#endif

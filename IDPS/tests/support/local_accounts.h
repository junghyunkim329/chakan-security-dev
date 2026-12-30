/* Compile only into single-account protocol fixtures. Production binaries
 * and the privileged deployment regression use the real account database. */
#ifndef IDPS_TEST_ACCOUNTS_H
#define IDPS_TEST_ACCOUNTS_H
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../../src/idps_identity.h"

static inline int fixture_roles(struct idps_roles *roles, int worker)
{
    (void)worker;
    roles->gateway = roles->worker = geteuid();
    roles->gateway_group = roles->worker_group = getegid();
    return 0;
}
static inline int fixture_directory(const char *path, const struct idps_roles *roles)
{
    (void)path;
    (void)roles;
    return 0;
}
#define idps_load_roles fixture_roles
#define idps_socket_directory fixture_directory
#endif

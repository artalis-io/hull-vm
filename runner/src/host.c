/*
 * host.c - the host and its hypervisor, as the runner sees them: probed and
 * reported, never driven (docs/architecture.md §2.1). The VMM uses the
 * hypervisor; the runner only checks that it is there and usable, and which
 * guests this host can boot.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#if defined(__APPLE__)
#include <sys/sysctl.h>
#endif
#include <unistd.h>

const char *hv_host_arch(void)
{
    static char arch[32];
    if (!arch[0]) {
        struct utsname u;
        if (uname(&u) != 0) return "unknown";
        snprintf(arch, sizeof arch, "%s", !strcmp(u.machine, "arm64") ? "aarch64" : u.machine);
    }
    return arch;
}

int hv_hypervisor_probe(const char *hv, int system, char *detail, size_t n, HvErr *e)
{
    if (!hv) {
        snprintf(detail, n, "none (no VM: test backend)");
        return 0;
    }
    if (!strcmp(hv, "hvf")) {
#if defined(__APPLE__)
        int sup = 0;
        size_t len = sizeof sup;
        if (sysctlbyname("kern.hv_support", &sup, &len, NULL, 0) != 0 || !sup) {
            hv_err_set(e, HV_DEPENDENCY, "no_hypervisor",
                       "Hypervisor.framework is not available on this Mac (kern.hv_support)");
            return -1;
        }
        snprintf(detail, n, "hvf (%s)", hv_host_arch());
        return 0;
#else
        (void)system;
        hv_err_set(e, HV_DEPENDENCY, "no_hypervisor", "hvf exists only on macOS");
        return -1;
#endif
    }
    if (!strcmp(hv, "kvm")) {
        struct stat st;
        if (stat("/dev/kvm", &st) != 0 || !S_ISCHR(st.st_mode)) {
            hv_err_set(e, HV_DEPENDENCY, "no_hypervisor",
                       "KVM is not available on this host (/dev/kvm: %s)",
                       errno ? strerror(errno) : "not a character device");
            return -1;
        }
        /* System mode: the jailer gives each VM's uid its own /dev/kvm node.
         * Dev mode: the runner's user opens it. */
        if (!system && access("/dev/kvm", R_OK | W_OK) != 0) {
            hv_err_set(e, HV_PRIV, "hypervisor_access",
                       "no read/write access to /dev/kvm (add the user to group kvm)");
            return -1;
        }
        snprintf(detail, n, "kvm (%s)", hv_host_arch());
        return 0;
    }
    hv_err_set(e, HV_DEPENDENCY, "no_hypervisor", "unknown hypervisor %s", hv);
    return -1;
}

int hv_host_can_boot(const HvBackend *be, const char *path, char *why, size_t n)
{
    if (!be->hypervisor) {                    /* the test double runs it natively */
        if (access(path, X_OK) != 0) {
            snprintf(why, n, "the app binary is not executable");
            return -1;
        }
        return 0;
    }
    /* A VM boots a Linux guest of the host's architecture. */
    char arch[16];
    if (hv_elf_arch(path, arch, sizeof arch, why, n) != 0) {
        size_t l = strlen(why);
        snprintf(why + l, n - l, "; this host boots linux-%s guests", hv_host_arch());
        return -1;
    }
    if (strcmp(arch, hv_host_arch())) {
        snprintf(why, n, "the app binary is linux-%s; this host boots linux-%s guests", arch,
                 hv_host_arch());
        return -1;
    }
    return 0;
}

/* The backend x isolation combination, checked once at startup (never left to
 * fail per launch), and the hypervisor the backend needs, probed. Valid:
 * firecracker x {jailer (system or dev as root), none (dev)}; vz x {sandbox
 * (system or dev as root, macOS), none (dev)}; process x none (dev only: no
 * isolation, refused in system mode). */
const HvBackend *hv_backend_named(const char *name, int system)
{
    if (!name) return NULL;
    if (!strcmp(name, "firecracker")) return hv_backend_firecracker();
    if (!strcmp(name, "process")) return system ? NULL : hv_backend_process();  /* test-only */
    if (!strcmp(name, "vz")) return hv_backend_vz();
    return NULL;
}

const HvBackend *hv_backend_select(HvConfig *c, HvErr *e)
{
    const HvBackend *be = NULL;
    if (!strcmp(c->vm.backend, "firecracker")) be = hv_backend_firecracker();
    else if (!strcmp(c->vm.backend, "process")) be = hv_backend_process();
    else if (!strcmp(c->vm.backend, "vz")) be = hv_backend_vz();
    if (!be) {
        hv_err_set(e, HV_USAGE, "bad_backend", "unknown vm.backend %s", c->vm.backend);
        return NULL;
    }
    if (!be->hypervisor && c->system) {
        hv_err_set(e, HV_USAGE, "bad_backend", "vm.backend %s is test-only (no isolation): dev mode only",
                   be->name);
        return NULL;
    }
    if (!strcmp(c->vm.isolation, "jailer")) {
        if (strcmp(be->name, "firecracker")) {
            hv_err_set(e, HV_USAGE, "bad_isolation", "vm.isolation \"jailer\" works only with "
                       "vm.backend \"firecracker\" (this is %s)", be->name);
            return NULL;
        }
        if (geteuid() != 0) {
            hv_err_set(e, HV_PRIV, "bad_isolation", "vm.isolation \"jailer\" needs root "
                       "(system mode, or vm.isolation \"none\" for a dev runner)");
            return NULL;
        }
    }
    /* Each confinement provider wraps only the VMMs it declares; "none" wraps
     * anything, in dev mode only (config.c refuses it in system mode). */
    const HvConfiner *cf = hv_confiner_select(c);
    if (strcmp(cf->name, "none") && !cf->supports(be->name)) {
        hv_err_set(e, HV_USAGE, "bad_isolation", "vm.isolation \"%s\" does not work with "
                   "vm.backend \"%s\"", cf->name, be->name);
        return NULL;
    }
    if (!strcmp(cf->name, "sandbox") && geteuid() != 0) {
        hv_err_set(e, HV_PRIV, "bad_isolation", "vm.isolation \"sandbox\" needs root "
                   "(system mode, or vm.isolation \"none\" for a dev runner)");
        return NULL;
    }
    if (hv_hypervisor_probe(be->hypervisor, c->system, c->hypervisor, sizeof c->hypervisor, e) != 0)
        return NULL;
    return be;
}

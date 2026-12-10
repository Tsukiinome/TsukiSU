// mount_hide: close the "orphan master:N" gap that kernel_umount's
// per-uid module hiding leaves behind in /proc/self/mountinfo.
//
// --- The problem (see Duck Detector's "Mount: N missing master IDs") ---
//
// kernel_umount.c hides module/metamodule mounts from a scanned app by
// lazily detaching them (MNT_DETACH) from that app's own mount namespace
// after zygote forks into it. The mount itself keeps living and stays
// "shared" in init's namespace (that's what meta-overlayfs's v1.4.2
// shared-propagation restore fixed), but it is genuinely gone from the
// scanning app's own view.
//
// Linux hands out mnt_id and mount peer-group ids (the numbers behind
// "shared:N" / "master:N" in mountinfo) from a single counter shared by
// the whole system, not one counter per namespace. Detaching a mount
// from one namespace doesn't un-spend the numbers it already consumed
// elsewhere. The result: some other, perfectly ordinary mount that is
// still visible to the app can carry a "master:N" tag (it is a slave of
// peer group N), while the "shared:N" entry that would explain group N
// is the very mount we just hid. A detector that cross-checks every
// master:N against a shared:N in the same listing sees a reference to a
// group that doesn't exist from where it's standing - that's the "N
// missing master IDs" finding.
//
// There is no way to avoid spending those numbers (the kernel always
// will, for any mount anywhere on the system), and no way to "fill" the
// hole with a real mount carrying a chosen id (ids aren't something we
// get to pick). The only place left to fix this is presentation: make
// sure a process we're hiding modules from never sees a master:N with
// no matching shared:N in its own listing.
//
// --- The fix ---
//
// We hook openat() for the one path that matters here -
// /proc/self/mountinfo (and /proc/<own-pid>/mountinfo, since some
// scanners ask for themselves by pid instead of "self") - and only for
// processes kernel_umount already hides modules from. Instead of
// returning the real procfs fd, we:
//   1. read the real file ourselves (it's our own /proc/self, no
//      special creds needed),
//   2. do a first pass collecting every "shared:N" id actually present,
//   3. do a second pass copying the text through unchanged, except we
//      drop any " master:N" tag whose N never showed up in step 2,
//   4. write the result into an anonymous shmem-backed file and hand
//      that fd back instead of the real one.
//
// Everything here is plain, public, cross-version VFS API
// (filp_open/kernel_read/kernel_write/shmem_file_setup/fd_install) -
// deliberately not touching struct mount's private layout, which
// differs across the KMIs this repo builds for (android12-5.10 through
// android17-6.18) and would be far riskier to get wrong.
//
// Fails open everywhere: any allocation failure, read error, or path
// this doesn't recognize just falls through to the real syscall. Worst
// case the Duck Detector finding persists; it should never be the
// reason mountinfo stops working for an app.
//
// NOTE: this has only been reasoned through and syntax-checked locally,
// not yet built against a real KMI or run on a device. Needs an actual
// Duck Detector re-scan on the emerald before we trust it.

#include <linux/cred.h>
#include <linux/fcntl.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>

#include "arch.h"
#include "feature/mount_hide.h"
#include "hook/syscall_hook.h"
#include "klog.h" // IWYU pragma: keep
#include "policy/allowlist.h"
#include "runtime/ksud_boot.h"

// Hard caps so a weird/huge mountinfo can never turn this into an
// unbounded kernel allocation; we just bail (fail open) past these.
#define MOUNT_HIDE_MAX_FILE (256 * 1024)
#define MOUNT_HIDE_MAX_GROUPS 1024

static bool mount_hide_should_apply(void)
{
    uid_t uid;

    if (!ksu_module_mounted)
        return false;

    uid = current_uid().val;
    if (!is_appuid(uid) && uid != WEBVIEW_ZYGOTE_UID && !is_isolated_process(uid))
        return false;

    return ksu_uid_should_umount(uid);
}

// True if `path` is exactly "/proc/self/mountinfo" or
// "/proc/<our-own-tgid>/mountinfo".
static bool mount_hide_is_target_path(const char *path)
{
    char self_path[40];
    size_t len;

    if (!strcmp(path, "/proc/self/mountinfo"))
        return true;

    len = snprintf(self_path, sizeof(self_path), "/proc/%d/mountinfo", current->tgid);
    if (len >= sizeof(self_path))
        return false;

    return !strcmp(path, self_path);
}

static unsigned int mount_hide_parse_uint(const char *p, int *consumed)
{
    unsigned int v = 0;
    int n = 0;

    while (p[n] >= '0' && p[n] <= '9') {
        // bail out of absurdly long digit runs instead of overflowing
        if (n > 9)
            break;
        v = v * 10 + (unsigned int)(p[n] - '0');
        n++;
    }
    *consumed = n;
    return v;
}

// Pass 1: collect every distinct "shared:N" id actually present.
static void mount_hide_collect_shared(const char *buf, size_t len, unsigned int *ids, int *count)
{
    static const char needle[] = "shared:";
    const size_t needle_len = sizeof(needle) - 1;
    size_t i;
    int n = 0;

    for (i = 0; i + needle_len < len && n < MOUNT_HIDE_MAX_GROUPS; i++) {
        unsigned int id;
        int consumed, j;
        bool dup = false;

        if (memcmp(buf + i, needle, needle_len) != 0)
            continue;

        id = mount_hide_parse_uint(buf + i + needle_len, &consumed);
        if (!consumed)
            continue;

        for (j = 0; j < n; j++) {
            if (ids[j] == id) {
                dup = true;
                break;
            }
        }
        if (!dup)
            ids[n++] = id;
    }

    *count = n;
}

static bool mount_hide_id_known(const unsigned int *ids, int count, unsigned int id)
{
    int i;

    for (i = 0; i < count; i++) {
        if (ids[i] == id)
            return true;
    }
    return false;
}

// Pass 2: copy buf -> out, dropping any " master:N" (or leading
// "master:N" at line start) whose N isn't in the shared-id set. Returns
// the number of bytes written to out (<= len).
static size_t mount_hide_strip_orphans(const char *buf, size_t len, const unsigned int *shared_ids, int shared_count,
                                       char *out)
{
    static const char needle[] = "master:";
    const size_t needle_len = sizeof(needle) - 1;
    size_t i = 0, o = 0;

    while (i < len) {
        size_t tag_start = (buf[i] == ' ') ? i + 1 : i;

        if (tag_start + needle_len < len && memcmp(buf + tag_start, needle, needle_len) == 0) {
            unsigned int id;
            int consumed;

            id = mount_hide_parse_uint(buf + tag_start + needle_len, &consumed);
            if (consumed && !mount_hide_id_known(shared_ids, shared_count, id)) {
                // drop the (optional leading space +) "master:N" token
                i = tag_start + needle_len + consumed;
                continue;
            }
        }

        out[o++] = buf[i];
        i++;
    }

    return o;
}

// Reads the real file at `path` (our own /proc/self entry, no special
// creds needed) into a freshly kvmalloc'd buffer. Returns the buffer and
// sets *out_len, or NULL on any failure. Caller frees with kvfree().
static char *mount_hide_slurp(const char *path, size_t *out_len)
{
    struct file *f;
    char *buf;
    loff_t pos = 0;
    size_t total = 0;
    ssize_t n;

    f = filp_open(path, O_RDONLY, 0);
    if (IS_ERR(f))
        return NULL;

    buf = kvmalloc(MOUNT_HIDE_MAX_FILE, GFP_KERNEL);
    if (!buf) {
        filp_close(f, NULL);
        return NULL;
    }

    while (total < MOUNT_HIDE_MAX_FILE) {
        n = kernel_read(f, buf + total, MOUNT_HIDE_MAX_FILE - total, &pos);
        if (n < 0) {
            kvfree(buf);
            filp_close(f, NULL);
            return NULL;
        }
        if (n == 0)
            break;
        total += (size_t)n;
    }

    filp_close(f, NULL);

    if (total >= MOUNT_HIDE_MAX_FILE) {
        // didn't reach EOF within our cap; fail open rather than guess
        kvfree(buf);
        return NULL;
    }

    *out_len = total;
    return buf;
}

// Builds an anonymous shmem-backed file containing `data` (len bytes)
// and installs it as a brand new fd in the current process, honoring
// O_CLOEXEC from the original openat() flags. Returns the new fd, or a
// negative errno.
static int mount_hide_install_shadow_fd(const char *data, size_t len, int openat_flags)
{
    struct file *shadow;
    int fd;
    loff_t pos = 0;
    ssize_t written;

    shadow = shmem_file_setup("mountinfo_shadow", len, 0);
    if (IS_ERR(shadow))
        return PTR_ERR(shadow);

    written = kernel_write(shadow, data, len, &pos);
    if (written < 0 || (size_t)written != len) {
        fput(shadow);
        return written < 0 ? (int)written : -EIO;
    }
    shadow->f_pos = 0;

    fd = get_unused_fd_flags(openat_flags & O_CLOEXEC);
    if (fd < 0) {
        fput(shadow);
        return fd;
    }

    fd_install(fd, shadow);
    return fd;
}

// Returns the rewritten fd on success, or a negative value meaning
// "didn't handle it, caller should fall back to the real syscall".
static long mount_hide_try_serve(const char *path, int openat_flags)
{
    char *raw = NULL, *scrubbed = NULL;
    unsigned int *shared_ids = NULL;
    size_t raw_len = 0, scrubbed_len;
    int shared_count = 0;
    long ret = -1;

    raw = mount_hide_slurp(path, &raw_len);
    if (!raw)
        goto out;

    shared_ids = kmalloc_array(MOUNT_HIDE_MAX_GROUPS, sizeof(*shared_ids), GFP_KERNEL);
    if (!shared_ids)
        goto out;

    scrubbed = kvmalloc(raw_len, GFP_KERNEL);
    if (!scrubbed)
        goto out;

    mount_hide_collect_shared(raw, raw_len, shared_ids, &shared_count);
    scrubbed_len = mount_hide_strip_orphans(raw, raw_len, shared_ids, shared_count, scrubbed);

    ret = mount_hide_install_shadow_fd(scrubbed, scrubbed_len, openat_flags);

out:
    kvfree(raw);
    kfree(shared_ids);
    kvfree(scrubbed);
    return ret;
}

long __nocfi ksu_hook_openat(int orig_nr, const struct pt_regs *regs)
{
    const char __user *filename_user = (const char __user *)PT_REGS_PARM2(regs);
    int openat_flags = (int)PT_REGS_PARM3(regs);
    char path[64];
    long ret;

    if (!mount_hide_should_apply())
        goto use_real_syscall;

    if (strncpy_from_user(path, filename_user, sizeof(path)) < 0)
        goto use_real_syscall;
    path[sizeof(path) - 1] = '\0';

    if (!mount_hide_is_target_path(path))
        goto use_real_syscall;

    ret = mount_hide_try_serve(path, openat_flags);
    if (ret >= 0)
        return ret;

use_real_syscall:
    return ksu_syscall_table[orig_nr](regs);
}

void __init ksu_mount_hide_init(void)
{
    pr_info("mount_hide: init\n");
}

void __exit ksu_mount_hide_exit(void)
{
}

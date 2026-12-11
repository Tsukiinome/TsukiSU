// mount_hide: close the "N missing peer group IDs" / "unrepresented
// group IDs" gap that kernel_umount's per-uid module hiding leaves
// behind in /proc/self/mountinfo.
//
// --- The problem (Duck Detector's "Mount" card, "Peer group
//     observation: Startup gap") ---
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
// elsewhere, so those numbers simply never show up anywhere in the
// hidden-from app's own listing - neither as a "shared:" owner nor as a
// "master:" reference.
//
// A first version of this file only stripped dangling "master:N" tags
// (entries whose peer group's "shared:N" owner had been hidden). That
// didn't move the needle: re-scanning on-device after deploying it
// still showed the same count, because Duck Detector's actual check is
// broader than cross-references - it notices that some span of peer
// group ids is simply never *represented* anywhere in the listing
// ("Unrepresented group IDs=7"), whether or not anything still points
// at them. Dropping orphan references alone can't close a gap in the
// numbering itself.
//
// There is no way to avoid spending those numbers (the kernel always
// will, for any mount anywhere on the system), and no way to "fill" the
// hole with a real mount carrying a chosen id (ids aren't something we
// get to pick). The only place left to fix this is presentation: make
// the whole id space a process sees - both mnt_id/parent_id and peer
// group ids - a dense, gap-free sequence, as if the hidden mounts had
// simply never existed.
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
//   2. pass 1: walk every line, collecting the distinct mount ids
//      (field 1 of each line) and the distinct peer-group ids (every
//      "shared:N" / "master:N" / "propagate_from:N" value) actually
//      present,
//   3. sort each of those two id sets and assign dense replacements
//      (1, 2, 3, ... in the same relative order) - two independent
//      mappings, because mnt_id and peer-group id are different
//      numbering spaces in real mountinfo,
//   4. pass 2: rewrite every line, substituting field 1 (mount id) and
//      field 2 (parent id) through the mount-id mapping, and every
//      shared:/master:/propagate_from: value through the group-id
//      mapping. A parent id that doesn't map (the real parent was
//      itself one of the hidden mounts) is replaced with the line's
//      own new mount id - the same "a mount is its own parent"
//      convention real mountinfo already uses for a namespace's root
//      entry, so a re-parented orphan doesn't look like anything
//      unusual,
//   5. write the result into an anonymous shmem-backed file and hand
//      that fd back instead of the real one.
//
// Everything here is plain, public, cross-version VFS API
// (filp_open/kernel_read/kernel_write/shmem_file_setup/fd_install) -
// deliberately not touching struct mount's private layout, which
// differs across the KMIs this repo builds for (android12-5.10 through
// android17-6.18) and would be far riskier to get wrong blind.
//
// Fails open everywhere: any allocation failure, read error, malformed
// line, or path this doesn't recognize falls through to the real
// syscall (or, for a single malformed line, passes that one line
// through unchanged). Worst case the Duck Detector finding persists;
// it should never be the reason mountinfo stops working for an app.
//
// NOTE: reasoned through and syntax-checked locally, not yet confirmed
// against a fresh Duck Detector re-scan on the emerald. The first
// version of this file (orphan-tag stripping only) built clean on all
// 8 KMIs but did not clear the finding - that's expected per the
// explanation above, and is exactly why this full-renumbering version
// exists. This version still needs that same on-device confirmation
// before we trust it.

#include <linux/cred.h>
#include <linux/fcntl.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>

#include "arch.h"
#include "feature/kernel_umount.h"
#include "feature/mount_hide.h"
#include "hook/syscall_hook.h"
#include "klog.h" // IWYU pragma: keep
#include "policy/allowlist.h"
#include "runtime/ksud_boot.h"

// Hard caps so a weird/huge mountinfo can never turn this into an
// unbounded kernel allocation; we just bail (fail open) past these.
#define MOUNT_HIDE_MAX_FILE (256 * 1024)
#define MOUNT_HIDE_MAX_MOUNTS 2048
#define MOUNT_HIDE_MAX_GROUPS 1024
// generous per-field width: real mnt_id/group-id values seen in the
// wild run into 6 digits; our dense replacements are always shorter,
// but leave slack rather than assume that.
#define MOUNT_HIDE_MAX_DIGITS 16

struct id_map_entry {
    unsigned int old_id;
    unsigned int new_id;
};

// Cheap pre-check: is this process even in the category kernel_umount.c
// ever hides modules from (ignoring the per-uid should_umount policy,
// which needs its own lookup)? Checked before we bother copying/comparing
// the openat() path string from userspace, so this stays fast for every
// other process on the system.
static bool mount_hide_uid_in_scope(uid_t uid)
{
    if (!ksu_module_mounted)
        return false;
    if (!ksu_kernel_umount_is_enabled())
        return false;

    if (!is_appuid(uid) && uid != WEBVIEW_ZYGOTE_UID && !is_isolated_process(uid))
        return false;

    return true;
}

// Full decision, mirroring kernel_umount.c's own gating exactly: isolated
// processes are always hidden-from, bypassing the should_umount policy
// check. That bypass matters in practice - an earlier version of this
// check required should_umount on its own, so mount_hide never fired for
// isolated helper processes even though kernel_umount.c was hiding
// modules from them all along (confirmed on-device: dmesg showed zero
// mount_hide hits across a full scan that still exercised the real
// hiding path).
static bool mount_hide_should_apply(uid_t uid)
{
    if (!mount_hide_uid_in_scope(uid))
        return false;

    return ksu_uid_should_umount(uid) || is_isolated_process(uid);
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

static unsigned int mount_hide_parse_uint(const char *p, size_t remaining, int *consumed)
{
    unsigned int v = 0;
    int n = 0;

    while ((size_t)n < remaining && p[n] >= '0' && p[n] <= '9') {
        // bail out of absurdly long digit runs instead of overflowing
        if (n >= 9)
            break;
        v = v * 10 + (unsigned int)(p[n] - '0');
        n++;
    }
    *consumed = n;
    return v;
}

// --- small open-addressing-free id map helpers (linear scan; the few
// hundred entries a real mountinfo has make this plenty fast for a
// once-per-open() operation) ---

static int id_map_find(const struct id_map_entry *map, int count, unsigned int old_id)
{
    int i;

    for (i = 0; i < count; i++) {
        if (map[i].old_id == old_id)
            return i;
    }
    return -1;
}

static void id_map_add_unique(struct id_map_entry *map, int *count, int cap, unsigned int old_id)
{
    if (*count >= cap)
        return; // past our cap: this id just won't get a dense slot
    if (id_map_find(map, *count, old_id) >= 0)
        return;
    map[*count].old_id = old_id;
    map[*count].new_id = 0; // assigned once we sort+number everything
    (*count)++;
}

static int id_map_cmp(const void *a, const void *b)
{
    const struct id_map_entry *ea = a, *eb = b;

    if (ea->old_id < eb->old_id)
        return -1;
    if (ea->old_id > eb->old_id)
        return 1;
    return 0;
}

static void id_map_finalize(struct id_map_entry *map, int count)
{
    int i;

    sort(map, count, sizeof(*map), id_map_cmp, NULL);
    for (i = 0; i < count; i++)
        map[i].new_id = (unsigned int)(i + 1);
}

// Finds the earliest "shared:"/"master:"/"propagate_from:" tag at or
// after `start` within `line` (line_len bytes). On a match, returns the
// offset (relative to line start) where the *digits* begin, and sets
// *digits_len/*val; returns -1 if no tag is found in the remainder.
static long mount_hide_find_tag(const char *line, size_t line_len, size_t start, size_t *digits_off,
                                 int *digits_len, unsigned int *val)
{
    static const char *const needles[] = { "shared:", "master:", "propagate_from:" };
    size_t i;

    for (i = start; i < line_len; i++) {
        int k;

        for (k = 0; k < (int)ARRAY_SIZE(needles); k++) {
            size_t needle_len = strlen(needles[k]);
            int consumed;
            unsigned int id;

            if (i + needle_len >= line_len)
                continue;
            if (memcmp(line + i, needles[k], needle_len) != 0)
                continue;

            id = mount_hide_parse_uint(line + i + needle_len, line_len - (i + needle_len), &consumed);
            if (!consumed)
                continue;

            *digits_off = i + needle_len;
            *digits_len = consumed;
            *val = id;
            return (long)i;
        }
    }

    return -1;
}

// Parses the two leading whitespace-separated decimal fields of `line`
// (mount id, then parent id). Returns false if the line doesn't look
// like a normal mountinfo line (caller should pass it through as-is).
static bool mount_hide_parse_leading_ids(const char *line, size_t line_len, size_t *f1_off, int *f1_len,
                                         unsigned int *f1_val, size_t *f2_off, int *f2_len, unsigned int *f2_val)
{
    size_t i = 0;
    int consumed;

    *f1_off = i;
    *f1_val = mount_hide_parse_uint(line + i, line_len - i, &consumed);
    if (!consumed)
        return false;
    *f1_len = consumed;
    i += (size_t)consumed;

    if (i >= line_len || line[i] != ' ')
        return false;
    while (i < line_len && line[i] == ' ')
        i++;

    *f2_off = i;
    *f2_val = mount_hide_parse_uint(line + i, line_len - i, &consumed);
    if (!consumed)
        return false;
    *f2_len = consumed;

    return true;
}

// Pass 1: walk every line of `buf`, collecting the distinct mount ids
// (field 1) into `mounts` and every distinct shared:/master:/
// propagate_from: value into `groups`.
static void mount_hide_collect(const char *buf, size_t len, struct id_map_entry *mounts, int *mount_count,
                                struct id_map_entry *groups, int *group_count)
{
    size_t line_start = 0;

    while (line_start < len) {
        const char *nl = memchr(buf + line_start, '\n', len - line_start);
        size_t line_len = nl ? (size_t)(nl - (buf + line_start)) : (len - line_start);
        const char *line = buf + line_start;
        size_t f1_off, f2_off, tag_search_from;
        int f1_len, f2_len;
        unsigned int f1_val, f2_val;

        if (mount_hide_parse_leading_ids(line, line_len, &f1_off, &f1_len, &f1_val, &f2_off, &f2_len, &f2_val)) {
            id_map_add_unique(mounts, mount_count, MOUNT_HIDE_MAX_MOUNTS, f1_val);

            tag_search_from = f2_off + (size_t)f2_len;
            for (;;) {
                size_t digits_off;
                int digits_len;
                unsigned int val;
                long tag_off = mount_hide_find_tag(line, line_len, tag_search_from, &digits_off, &digits_len, &val);

                if (tag_off < 0)
                    break;
                id_map_add_unique(groups, group_count, MOUNT_HIDE_MAX_GROUPS, val);
                tag_search_from = digits_off + (size_t)digits_len;
            }
        }

        line_start += line_len;
        if (nl)
            line_start++; // skip the '\n' itself
    }
}

// Pass 2: rewrite `buf` into `out` (caller-sized, see mount_hide_try_serve
// for the sizing rationale), substituting field 1/2 and every peer-group
// tag through the now-finalized dense maps. Returns bytes written.
static size_t mount_hide_rewrite(const char *buf, size_t len, const struct id_map_entry *mounts, int mount_count,
                                  const struct id_map_entry *groups, int group_count, char *out, size_t out_cap)
{
    size_t line_start = 0, o = 0;

    while (line_start < len) {
        const char *nl = memchr(buf + line_start, '\n', len - line_start);
        size_t line_len = nl ? (size_t)(nl - (buf + line_start)) : (len - line_start);
        const char *line = buf + line_start;
        size_t f1_off, f2_off, cursor;
        int f1_len, f2_len;
        unsigned int f1_val, f2_val;
        bool parsed;
        int new_f1_idx;

        parsed = mount_hide_parse_leading_ids(line, line_len, &f1_off, &f1_len, &f1_val, &f2_off, &f2_len, &f2_val);
        new_f1_idx = parsed ? id_map_find(mounts, mount_count, f1_val) : -1;

        if (!parsed || new_f1_idx < 0) {
            // couldn't parse this line, or it overflowed our id cap:
            // pass it through byte-for-byte rather than guess.
            if (o + line_len > out_cap)
                break;
            memcpy(out + o, line, line_len);
            o += line_len;
            goto next_line;
        }

        {
            unsigned int new_f1 = mounts[new_f1_idx].new_id;
            int new_f2_idx = id_map_find(mounts, mount_count, f2_val);
            // orphan parent (the real parent was hidden): re-parent to
            // ourselves, same convention mountinfo already uses for a
            // namespace's root entry.
            unsigned int new_f2 = new_f2_idx >= 0 ? mounts[new_f2_idx].new_id : new_f1;
            int written;

            if (o + MOUNT_HIDE_MAX_DIGITS * 2 + 2 > out_cap)
                break;
            written = snprintf(out + o, MOUNT_HIDE_MAX_DIGITS, "%u", new_f1);
            o += (size_t)written;
            out[o++] = ' ';
            written = snprintf(out + o, MOUNT_HIDE_MAX_DIGITS, "%u", new_f2);
            o += (size_t)written;
        }

        cursor = f2_off + (size_t)f2_len;
        for (;;) {
            size_t digits_off;
            int digits_len;
            unsigned int val;
            long tag_off = mount_hide_find_tag(line, line_len, cursor, &digits_off, &digits_len, &val);
            size_t copy_upto = tag_off >= 0 ? digits_off : line_len;
            size_t copy_len = copy_upto - cursor;

            if (o + copy_len > out_cap)
                goto overflow;
            memcpy(out + o, line + cursor, copy_len);
            o += copy_len;

            if (tag_off < 0)
                break;

            {
                int idx = id_map_find(groups, group_count, val);
                unsigned int new_val = idx >= 0 ? groups[idx].new_id : val;
                int written;

                if (o + MOUNT_HIDE_MAX_DIGITS > out_cap)
                    goto overflow;
                written = snprintf(out + o, MOUNT_HIDE_MAX_DIGITS, "%u", new_val);
                o += (size_t)written;
            }

            cursor = digits_off + (size_t)digits_len;
        }

    next_line:
        if (nl) {
            if (o + 1 > out_cap)
                break;
            out[o++] = '\n';
        }
        line_start += line_len;
        if (nl)
            line_start++;
        continue;

    overflow:
        break;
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
    char *raw = NULL, *renumbered = NULL;
    struct id_map_entry *mounts = NULL, *groups = NULL;
    size_t raw_len = 0, renumbered_len, out_cap;
    int mount_count = 0, group_count = 0;
    long ret = -1;

    raw = mount_hide_slurp(path, &raw_len);
    if (!raw)
        goto out;

    mounts = kmalloc_array(MOUNT_HIDE_MAX_MOUNTS, sizeof(*mounts), GFP_KERNEL);
    groups = kmalloc_array(MOUNT_HIDE_MAX_GROUPS, sizeof(*groups), GFP_KERNEL);
    if (!mounts || !groups)
        goto out;

    mount_hide_collect(raw, raw_len, mounts, &mount_count, groups, &group_count);
    id_map_finalize(mounts, mount_count);
    id_map_finalize(groups, group_count);

    // dense replacements are always <= the original digit counts in
    // practice, but give every field generous standalone slack rather
    // than assume that.
    out_cap = raw_len + (size_t)(mount_count + group_count) * MOUNT_HIDE_MAX_DIGITS + MOUNT_HIDE_MAX_FILE / 16;
    renumbered = kvmalloc(out_cap, GFP_KERNEL);
    if (!renumbered)
        goto out;

    renumbered_len =
        mount_hide_rewrite(raw, raw_len, mounts, mount_count, groups, group_count, renumbered, out_cap);

    ret = mount_hide_install_shadow_fd(renumbered, renumbered_len, openat_flags);

out:
    kvfree(raw);
    kfree(mounts);
    kfree(groups);
    kvfree(renumbered);
    return ret;
}

long __nocfi ksu_hook_openat(int orig_nr, const struct pt_regs *regs)
{
    const char __user *filename_user = (const char __user *)PT_REGS_PARM2(regs);
    int openat_flags = (int)PT_REGS_PARM3(regs);
    char path[64];
    uid_t uid = current_uid().val;
    long ret;

    // Cheap category check first (no userspace copy) so this stays fast
    // for every process mount_hide could never apply to.
    if (!mount_hide_uid_in_scope(uid))
        goto use_real_syscall;

    if (strncpy_from_user(path, filename_user, sizeof(path)) < 0)
        goto use_real_syscall;
    path[sizeof(path) - 1] = '\0';

    if (!mount_hide_is_target_path(path))
        goto use_real_syscall;

    // Deliberately a plain pr_info, not pr_debug, and logged as soon as
    // the path matches - BEFORE the should_umount policy decision - so
    // `dmesg | grep mount_hide` on-device can tell apart three distinct
    // failure modes instead of just "it didn't work":
    //   - nothing logged at all: this hook never even saw the open() for
    //     the process being scanned (wrong pid/path, compat-task skip,
    //     or an old build without this fix is still running);
    //   - logged with apply=0: the path matched but the gating decision
    //     (should_umount || isolated) said no, so kernel_umount.c itself
    //     wouldn't be hiding anything from this exact process either;
    //   - logged with apply=1 but the Duck Detector finding persists:
    //     the hook fires and serves, so the bug is in the rewrite logic
    //     itself, not in whether we got invoked.
    // Safe to drop back to pr_debug once this is confirmed working.
    if (mount_hide_should_apply(uid)) {
        pr_info("mount_hide: serving %s for comm=%s pid=%d uid=%d apply=1\n", path, current->comm,
                current->pid, uid);
        ret = mount_hide_try_serve(path, openat_flags);
        if (ret >= 0)
            return ret;
    } else {
        pr_info("mount_hide: matched %s for comm=%s pid=%d uid=%d apply=0\n", path, current->comm,
                current->pid, uid);
    }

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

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
//   5. clone a genuine filp_open() of the real path via alloc_file_clone()
//      so the new fd keeps the real file's dentry/inode (see "Identity
//      preservation" below), swap in our own read()/release(), and hand
//      that fd back instead of the real one.
//
// Everything here is plain, public, cross-version VFS API
// (filp_open/kernel_read/alloc_file_clone/fd_install) -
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
//
// --- Cross-process reads ---
//
// On-device testing of the full-renumbering version confirmed (via a
// dmesg diagnostic) that this hook never saw the open() at all during a
// scan, even though the kernel is genuinely running the new build. The
// next Duck Detector report explains why: the actual "peer group gap"
// check reads *another process's* mountinfo, not its own - its own
// report shows e.g. "Cross-process mount ID /mnt: app_zygote=29825,
// app=21811, equal=false", and groups the finding under an "app
// zygote"/"NativeTest" section that runs its own early helper process.
// So the open() in question is "/proc/<some other pid>/mountinfo", and
// gating on current_uid() (the *reading* process) never matches,
// because the reading process itself might not be one kernel_umount
// hides anything from - it's the *target* pid's own uid that decides
// whether kernel_umount hid modules from that other process's
// namespace, which is what actually has the gap.
//
// Fixed by resolving the uid from the path's own pid (or current's own
// tgid, for "self") via find_task_by_vpid(), and running the exact same
// should-we-hide decision against *that* uid instead of the reader's.
// The real file we end up reading (via filp_open on the same path) is
// still whatever procfs resolves it to - that target process's own
// mountinfo - so the collect/rewrite logic itself needed no changes,
// only the decision of whether to intercept in the first place.
//
// --- Identity preservation ---
//
// That cross-process fix made this hook actually fire for the first
// time (confirmed on-device via dmesg), which immediately surfaced a
// second, independent bug that had never been exercised before: the
// very first version of mount_hide_install_shadow_fd() served the
// rewritten content from an anonymous shmem_file_setup() file. That
// file has its own, unrelated superblock - so stat()-ing the real path
// directly and fstat()-ing the fd we hand back for it produced two
// different device numbers. A 2026-12-31 Duck Detector report caught
// exactly that ("Mount consistency: Filesystem mismatch, direct=...
// resolved=..."), which is a far more obvious giveaway than the
// mountinfo gap this file exists to close in the first place.
//
// Fixed by never allocating a separate file/inode at all:
// mount_hide_install_shadow_fd() now does its own filp_open() of the
// real path (same call kernel_umount already relies on elsewhere in
// this codebase) purely to get a genuine struct path, then hands that
// to alloc_file_clone() - a standard, long-standing VFS helper (used by
// overlayfs for exactly this "same identity, different behavior" case)
// that builds a brand-new, independent struct file sharing that path's
// dentry/inode, with our own file_operations instead of procfs's. The
// clone never runs procfs's own ->open() (no seq_file state to clash
// with), and the real filp_open()'d file is fput() normally right after
// cloning, so its own ->release() runs exactly as the kernel expects -
// nothing about the real file's lifecycle is shortcut or skipped. Any
// stat()/fstat() on the fd we install now reports the same device and
// inode as a plain stat() of the path, because it *is* the same inode.

#include <linux/cred.h>
#include <linux/export.h>
#include <linux/fcntl.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/pid.h>
#include <linux/sched.h>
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

// If `path` is exactly "/proc/self/mountinfo" or "/proc/<pid>/mountinfo"
// for some pid visible in our pid namespace, resolves it to the uid of
// the TARGET task (not necessarily the calling/reading process) and
// returns true. Leaves *out_uid untouched and returns false otherwise.
//
// This has to be the target's uid, not current_uid(): the whole reason
// this function exists is that the actual scanner reads another
// process's mountinfo cross-process (see the file header's "Cross-
// process reads" note) - gating on the reader's own uid never saw that
// open() at all.
static bool mount_hide_resolve_target_uid(const char *path, uid_t *out_uid)
{
    const char *p;
    pid_t target_pid;
    struct task_struct *task;
    int consumed;
    size_t remaining;

    if (!strcmp(path, "/proc/self/mountinfo")) {
        *out_uid = current_uid().val;
        return true;
    }

    if (strncmp(path, "/proc/", 6) != 0)
        return false;
    p = path + 6;
    if (*p < '0' || *p > '9')
        return false;

    remaining = strlen(p);
    target_pid = (pid_t)mount_hide_parse_uint(p, remaining, &consumed);
    if (consumed <= 0)
        return false;
    if (strcmp(p + consumed, "/mountinfo") != 0)
        return false;

    rcu_read_lock();
    task = find_task_by_vpid(target_pid);
    if (!task) {
        rcu_read_unlock();
        return false;
    }
    *out_uid = task_uid(task).val;
    rcu_read_unlock();
    return true;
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

struct mount_hide_shadow {
    char *data;
    size_t len;
};

static ssize_t mount_hide_shadow_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
    struct mount_hide_shadow *s = file->private_data;

    if (!s)
        return 0;
    return simple_read_from_buffer(buf, count, ppos, s->data, s->len);
}

static int mount_hide_shadow_release(struct inode *inode, struct file *file)
{
    struct mount_hide_shadow *s = file->private_data;

    if (s) {
        kvfree(s->data);
        kfree(s);
    }
    return 0;
}

static const struct file_operations mount_hide_shadow_fops = {
    .owner = THIS_MODULE,
    .read = mount_hide_shadow_read,
    .llseek = default_llseek,
    .release = mount_hide_shadow_release,
};

// Installs `data` (len bytes) as a brand new fd's content for the
// current process, honoring O_CLOEXEC from the original openat()
// flags. Takes ownership of `data` on every return path (success or
// failure) - the caller must not touch or free it afterwards. Returns
// the new fd, or a negative errno.
//
// See the file header's "Identity preservation" section for why this
// clones a real filp_open() of `path` instead of building an anonymous
// shmem-backed file.
static int mount_hide_install_shadow_fd(const char *path, char *data, size_t len, int openat_flags)
{
    struct file *real, *shadow;
    struct mount_hide_shadow *s;
    int fd;

    real = filp_open(path, O_RDONLY, 0);
    if (IS_ERR(real)) {
        kvfree(data);
        return PTR_ERR(real);
    }

    s = kmalloc(sizeof(*s), GFP_KERNEL);
    if (!s) {
        fput(real);
        kvfree(data);
        return -ENOMEM;
    }
    s->data = data;
    s->len = len;

    shadow = alloc_file_clone(real, real->f_mode, &mount_hide_shadow_fops);
    fput(real);
    if (IS_ERR(shadow)) {
        kfree(s);
        kvfree(data);
        return PTR_ERR(shadow);
    }
    shadow->private_data = s;

    fd = get_unused_fd_flags(openat_flags & O_CLOEXEC);
    if (fd < 0) {
        fput(shadow); // runs mount_hide_shadow_release(), frees s and data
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

    // mount_hide_install_shadow_fd() takes ownership of `renumbered` on
    // every return path (success or failure) - don't free it again below.
    ret = mount_hide_install_shadow_fd(path, renumbered, renumbered_len, openat_flags);
    renumbered = NULL;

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
    uid_t target_uid;
    long ret;

    // Cheap global check first (no userspace copy): nothing to do if no
    // module is mounted, or the feature is off, regardless of who's
    // asking or about which pid.
    if (!ksu_module_mounted || !ksu_kernel_umount_is_enabled())
        goto use_real_syscall;

    if (strncpy_from_user(path, filename_user, sizeof(path)) < 0)
        goto use_real_syscall;
    path[sizeof(path) - 1] = '\0';

    // Deliberately resolved from the path's own pid, not current_uid():
    // see the file header's "Cross-process reads" note. A plain string
    // that isn't a mountinfo path at all (the overwhelming majority of
    // opens) is rejected here too, cheaply.
    if (!mount_hide_resolve_target_uid(path, &target_uid))
        goto use_real_syscall;

    // Deliberately a plain pr_info, not pr_debug, and logged as soon as
    // the path resolves to a target uid - BEFORE the should_umount
    // policy decision - so `dmesg | grep mount_hide` on-device can tell
    // apart three distinct failure modes instead of just "it didn't
    // work":
    //   - nothing logged at all: this hook never even saw an open() for
    //     any mountinfo path (wrong build still running, or the real
    //     open happens through some path/syscall this doesn't cover);
    //   - logged with apply=0: the path resolved to a target process,
    //     but the gating decision (should_umount || isolated) said no
    //     for that pid's uid, so kernel_umount.c itself wouldn't be
    //     hiding anything from it either;
    //   - logged with apply=1 but the Duck Detector finding persists:
    //     the hook fires and serves, so the bug is in the rewrite logic
    //     itself, not in whether we got invoked.
    // Safe to drop back to pr_debug once this is confirmed working.
    if (mount_hide_should_apply(target_uid)) {
        pr_info("mount_hide: serving %s for reader_comm=%s reader_pid=%d reader_uid=%d target_uid=%d apply=1\n",
                path, current->comm, current->pid, current_uid().val, target_uid);
        ret = mount_hide_try_serve(path, openat_flags);
        if (ret >= 0)
            return ret;
    } else {
        pr_info("mount_hide: matched %s for reader_comm=%s reader_pid=%d reader_uid=%d target_uid=%d apply=0\n",
                path, current->comm, current->pid, current_uid().val, target_uid);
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

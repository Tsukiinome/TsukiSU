#ifndef __KSU_H_MOUNT_HIDE
#define __KSU_H_MOUNT_HIDE

#include <linux/ptrace.h>

void ksu_mount_hide_init(void);
void ksu_mount_hide_exit(void);

// openat() hook: serves a scrubbed /proc/self/mountinfo (and
// /proc/<own-pid>/mountinfo) to processes whose module mounts we hide,
// so the hole kernel_umount leaves in the mnt_id/peer-group numbering
// doesn't show up as a dangling "master:N" with no matching "shared:N".
// See mount_hide.c for the full writeup.
long ksu_hook_openat(int orig_nr, const struct pt_regs *regs);

#endif

#include <linux/compiler.h>
#include <linux/version.h>
#include <linux/slab.h>
#include <linux/task_work.h>
#include <linux/thread_info.h>
#include <linux/seccomp.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "policy/allowlist.h"
#include "hook/setuid_hook.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_identity.h"
#include "infra/seccomp_cache.h"
#include "supercall/supercall.h"
#include "hook/tp_marker.h"
#include "feature/kernel_umount.h"

int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid)
{
    // we rely on the fact that zygote always call setresuid(3) with same uids

    if (unlikely(is_uid_manager(new_uid))) {
        spin_lock_irq(&current->sighand->siglock);
        ksu_seccomp_allow_cache(current->seccomp.filter, __NR_reboot);
        spin_unlock_irq(&current->sighand->siglock);

        ksu_mark_task(current, true);
        ksu_install_fd();
        return 0;
    }

    if (ksu_is_allow_uid_for_current(new_uid)) {
        if (current->seccomp.mode == SECCOMP_MODE_FILTER && current->seccomp.filter) {
            spin_lock_irq(&current->sighand->siglock);
            ksu_seccomp_allow_cache(current->seccomp.filter, __NR_reboot);
            spin_unlock_irq(&current->sighand->siglock);
        }
        ksu_mark_task(current, true);
    } else if (ksu_uid_should_umount(new_uid) || is_isolated_process(new_uid)) {
        // mount_hide (feature/mount_hide.c) needs the kernel to actually
        // notify us about this process's syscalls at all. That notification
        // is gated per-task by tp_marker.c's ksu_set_only_listener_locked():
        // when KSU is the sole tracepoint listener (the common case), an
        // unmarked task never gets TIF_SYSCALL_TRACEPOINT set, so
        // ksu_sys_enter_handler() is never even called for it - confirmed by
        // reading tp_marker.c directly. No amount of logic inside that
        // handler can help an unmarked task's openat() reach mount_hide,
        // which is exactly why dmesg never showed a single "mount_hide:"
        // line for these apps across every earlier attempt.
        //
        // These are precisely the uids kernel_umount.c already hides modules
        // from, so marking them doesn't expose anything new - it only lets
        // KSU see the syscalls of a population it's already acting on.
        //
        // Same seccomp pre-allow as the branch above, and for the same
        // reason: marking enables the dispatcher's __NR_reboot "vehicle
        // syscall" redirect, which an ordinary app's seccomp-bpf filter
        // would otherwise kill. Missing this exact line broke HMA-TS the
        // first time this fix was tried.
        if (current->seccomp.mode == SECCOMP_MODE_FILTER && current->seccomp.filter) {
            spin_lock_irq(&current->sighand->siglock);
            ksu_seccomp_allow_cache(current->seccomp.filter, __NR_reboot);
            spin_unlock_irq(&current->sighand->siglock);
        }
        ksu_mark_task(current, true);
    } else {
        ksu_unmark_current();
    }

    // Handle kernel umount
    ksu_handle_umount(old_uid, new_uid);

    return 0;
}

void __init ksu_setuid_hook_init(void)
{
    ksu_kernel_umount_init();
}

void __exit ksu_setuid_hook_exit(void)
{
    pr_info("ksu_core_exit\n");
    ksu_kernel_umount_exit();
}

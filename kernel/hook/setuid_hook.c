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
        // This is exactly the population kernel_umount (right below) hides
        // module mounts from - and so exactly the population mount_hide
        // (feature/mount_hide.c, hooked on __NR_openat) needs to keep
        // seeing, since that's who it has to rewrite /proc/self/mountinfo
        // for. ksu_unmark_current() here would strip the mark from this
        // process the instant it specializes, and - because KSU is
        // typically the sole sys_enter tracepoint listener on a real device
        // (see ksu_set_only_listener_locked in tp_marker.c) - that silently
        // stops the kernel from ever calling the tracepoint handler for any
        // of this process's syscalls again, openat() included. That's why
        // mount_hide never once logged a line for a real app's own
        // /proc/self/mountinfo read across three earlier attempts at fixing
        // its rewrite logic: the bug was never reaching it in the first
        // place, not the rewrite itself.
        //
        // Marking a task means the redirect trick in ksu_sys_enter_handler
        // can now fire for it, which rewrites the *real* syscall number
        // into regs->orig_ax as ksu_dispatcher_nr (a vehicle syscall,
        // __NR_reboot) before the kernel runs it. Every other marked branch
        // above pre-allows __NR_reboot in this process's own seccomp filter
        // for exactly that reason - without it, an ordinary app's seccomp
        // policy (which normally allows openat() but not reboot()) sees the
        // substituted number instead and kills the process. Missing this
        // for this branch on the first pass of this fix broke unrelated
        // apps/modules that run inside a hidden-from app's process the
        // moment they made their first syscall after specializing.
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

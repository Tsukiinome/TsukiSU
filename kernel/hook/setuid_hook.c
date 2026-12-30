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
    } else {
        // REVERTED (2026-12-29): a first pass here tried also marking every
        // process kernel_umount hides mounts from (ksu_uid_should_umount()
        // || is_isolated_process()), specifically so mount_hide's openat
        // hook could see these processes' own /proc/self/mountinfo reads -
        // see the (now reverted) history of this branch for the reasoning.
        // That population turned out to be broader and riskier than
        // intended: it also covers non-app system processes this policy
        // applies to (system_server and/or a Zygisk companion process are
        // the leading suspects, not yet confirmed on-device), and marking
        // one of those broke an unrelated module's system service
        // (reported: HMA-TS stopped activating) even after a seccomp
        // pre-allow fix for the originally-suspected app-process case.
        // Reverting to the original, narrower behavior (unmark everyone
        // outside the su/allowlist) until there's a way to test the
        // broader marking change in isolation rather than against the
        // user's daily-driver device. mount_hide's own cross-process gate
        // bypass in syscall_hook_manager.c (independent of this function)
        // is kept, since that one is scoped to a single syscall number and
        // hasn't shown any side effects.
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

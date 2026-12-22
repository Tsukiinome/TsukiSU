//! Native anti-bootloop watchdog, built directly into ksud.
//!
//! No separate module has to be installed for this: ksud itself already runs
//! at the earliest point modules get mounted (`on_post_fs_data`) and at the
//! point a boot is confirmed successful (`on_boot_completed`), so the
//! watchdog just rides those two existing hooks.
//!
//! State machine, persisted in a single small file under `WORKING_DIR` so it
//! survives a hard reboot:
//!
//! - Clean          -> nothing pending, normal boot.
//! - Armed(id?)      -> we are about to mount modules; `id` is the module
//!                      that last changed (installed/updated), if any.
//! - SingleDisabled  -> the previous boot was Armed and never reached
//!                      boot-completed, so we disabled just that one module
//!                      and are watching this next boot.
//! - AllDisabled     -> disabling a single module wasn't enough (or we had no
//!                      module to blame), so every module is now disabled.
//!
//! `on_boot_completed` clears all of this unconditionally: reaching it proves
//! the boot that just happened was fine.

use crate::{defs, module};
use const_format::concatcp;
use log::warn;
use std::fs;

const STATE_FILE: &str = concatcp!(defs::WORKING_DIR, ".bootwatch_state");
const LAST_CHANGED_FILE: &str = concatcp!(defs::WORKING_DIR, ".bootwatch_last_module");

enum State {
    Clean,
    Armed(Option<String>),
    SingleDisabled(String),
    AllDisabled,
}

fn read_state() -> State {
    let Ok(content) = fs::read_to_string(STATE_FILE) else {
        return State::Clean;
    };
    let mut lines = content.lines();
    match lines.next() {
        Some("armed") => State::Armed(
            lines
                .next()
                .map(str::to_string)
                .filter(|s| !s.is_empty()),
        ),
        Some("single") => lines
            .next()
            .map(|id| State::SingleDisabled(id.to_string()))
            // malformed state file: fail safe by treating it as the worst case
            .unwrap_or(State::AllDisabled),
        Some("all") => State::AllDisabled,
        _ => State::Clean,
    }
}

fn write_state(content: &str) {
    if let Err(e) = fs::write(STATE_FILE, content) {
        warn!("bootwatch: failed to write state: {e}");
    }
}

fn last_changed_module() -> Option<String> {
    fs::read_to_string(LAST_CHANGED_FILE)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Record that this module's files just changed (fresh install or update),
/// so that if the very next boot never completes we know who to blame first.
/// Safe to call for every module ksud promotes from `MODULE_UPDATE_DIR` on a
/// given boot; if more than one changed, the last one recorded wins.
pub fn record_last_changed_module(id: &str) {
    if let Err(e) = fs::write(LAST_CHANGED_FILE, id) {
        warn!("bootwatch: failed to record last changed module {id}: {e}");
    }
}

/// Call once, very early in `on_post_fs_data`, before any module gets
/// mounted. Looks at how the previous boot attempt ended and escalates if the
/// device is bootlooping.
pub fn check_and_escalate() {
    match read_state() {
        State::Clean => {
            // Either the first boot ever, or the previous boot completed
            // successfully and `clear()` already ran.
        }
        State::Armed(armed_module) => {
            // The previous boot got as far as "about to mount modules" and
            // never reached boot-completed: that's a bootloop.
            let Some(id) = armed_module.or_else(last_changed_module) else {
                warn!("bootwatch: bootloop detected but no module to blame, disabling all modules");
                let _ = module::disable_all_modules();
                write_state("all");
                return;
            };

            warn!("bootwatch: bootloop detected, disabling last changed module: {id}");
            if let Err(e) = module::disable_module(&id) {
                warn!("bootwatch: failed to disable {id}: {e}, disabling all modules instead");
                let _ = module::disable_all_modules();
                write_state("all");
                return;
            }
            write_state(&format!("single\n{id}"));
        }
        State::SingleDisabled(id) => {
            // Disabling just the last-changed module wasn't enough, the
            // device bootlooped again: go nuclear.
            warn!("bootwatch: still bootlooping after disabling {id}, disabling all modules");
            let _ = module::disable_all_modules();
            write_state("all");
        }
        State::AllDisabled => {
            // Already in the safest state; nothing further to escalate to.
            // Stay quiet beyond a log line until the user fixes things or a
            // boot finally completes.
            warn!("bootwatch: still recovering with all modules disabled");
        }
    }
}

/// Call once, right after modules for this boot have been decided (i.e.
/// after `handle_updated_modules`), to arm the watchdog for this attempt.
/// A no-op if we are already mid-escalation (`single`/`all`): those states
/// must survive until a real successful boot clears them.
pub fn arm() {
    if matches!(read_state(), State::Clean) {
        write_state("armed");
    }
}

/// Call on a confirmed-successful boot: clears all watchdog state.
pub fn clear() {
    let _ = fs::remove_file(STATE_FILE);
    let _ = fs::remove_file(LAST_CHANGED_FILE);
}

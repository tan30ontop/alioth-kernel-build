"""Make the manual-hook call sites in the kernel tree conditional.

The kernel repository carries small patches that call into KernelSU directly
from core filesystems:

    fs/read_write.c       ksu_vfs_read_hook  + ksu_handle_sys_read
    fs/exec.c             ksu_execveat_hook  + ksu_handle_execveat*
    drivers/input/input.c ksu_input_hook     + ksu_handle_input_handle_event

Each one is guarded by plain `#ifdef CONFIG_KSU`, unconditionally. On the
KernelSU side those globals are defined in ksud.c under
`#ifndef CONFIG_KSU_KPROBES_HOOK`, i.e. they only exist in manual-hook mode.
Switching to kprobe mode therefore leaves the kernel patch referencing symbols
nobody defines, and vmlinux fails to link:

    undefined reference to `ksu_vfs_read_hook'
    undefined reference to `ksu_execveat_hook'
    undefined reference to `ksu_input_hook'

Narrowing the guard to CONFIG_KSU_MANUAL_HOOK fixes the link and loses nothing:
in kprobe mode the same work is done by register_kprobe(&vfs_read_kp) and
friends in ksud.c, so the direct call sites are redundant there.

CONFIG_KSU_KPROBES_HOOK itself cannot be used as the guard: it is a ccflag
scoped to drivers/kernelsu/ and never reaches fs/ or drivers/input/.
CONFIG_KSU_MANUAL_HOOK is a real Kconfig symbol and is visible tree-wide.
"""

from __future__ import annotations

import pathlib
import sys

# (path, [ (old, new), ... ])  -- replacements must each hit exactly once
PATCHES = {
    "fs/read_write.c": [
        (
            "#ifdef CONFIG_KSU\nextern bool ksu_vfs_read_hook __read_mostly;",
            "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
            "extern bool ksu_vfs_read_hook __read_mostly;",
        ),
        (
            "#ifdef CONFIG_KSU\n\tif (unlikely(ksu_vfs_read_hook))",
            "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
            "\tif (unlikely(ksu_vfs_read_hook))",
        ),
    ],
    "fs/exec.c": [
        (
            "#ifdef CONFIG_KSU\nextern bool ksu_execveat_hook __read_mostly;",
            "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
            "extern bool ksu_execveat_hook __read_mostly;",
        ),
        (
            "#ifdef CONFIG_KSU\n\tif (unlikely(ksu_execveat_hook))",
            "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
            "\tif (unlikely(ksu_execveat_hook))",
        ),
        (
            "#ifdef CONFIG_KSU\n\tif (!ksu_execveat_hook)",
            "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
            "\tif (!ksu_execveat_hook)",
        ),
    ],
    "drivers/input/input.c": [
        (
            "#ifdef CONFIG_KSU\nextern bool ksu_input_hook __read_mostly;",
            "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
            "extern bool ksu_input_hook __read_mostly;",
        ),
        (
            "#ifdef CONFIG_KSU\n\tif (unlikely(ksu_input_hook))",
            "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
            "\tif (unlikely(ksu_input_hook))",
        ),
    ],
}

root = pathlib.Path("kernel")
assert root.is_dir(), "run from the build work dir, kernel/ must exist"

for rel, edits in PATCHES.items():
    path = root / rel
    assert path.is_file(), f"missing {rel}"
    text = path.read_text(encoding="utf-8")
    for old, new in edits:
        hits = text.count(old)
        if hits != 1:
            sys.exit(f"{rel}: expected 1 occurrence, found {hits}\n--- pattern ---\n{old}")
        text = text.replace(old, new, 1)
    path.write_text(text, encoding="utf-8", newline="\n")
    print(f"patched {rel} ({len(edits)} sites)")

print("manual-hook call sites are now conditional on CONFIG_KSU_MANUAL_HOOK")

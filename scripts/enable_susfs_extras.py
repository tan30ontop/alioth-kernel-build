"""Enable the SuSFS features the upstream build script disables on purpose.

Upstream `liyafe1997/kernel_xiaomi_sm8250_mod` ships build.sh with these lines:

    -d KSU_SUSFS_SUS_PATH
    -d KSU_SUSFS_OPEN_REDIRECT
    -d KSU_SUSFS_SUS_OVERLAYFS
    -d KSU_SUSFS_SUS_SU

`-d` means "disable". The SuSFS implementation for SUS_PATH and OPEN_REDIRECT is
guarded by #ifdef in fs/susfs.c, so with those features disabled the whole
implementation is compiled out and the kernel answers

    SUSFS operation not supported, please enable it in kernel

for `ksu_susfs add_sus_path` / `add_open_redirect`. Verified on the running
device (SuSFS v1.5.7, kernel 4.19.157-perf+): both commands fail while
add_sus_kstat / add_sus_mount / set_uname work, which matches exactly the
`-e` / `-d` split in build.sh.

This recipe flips the switches we need. It is deliberately narrow:

  * SUS_PATH       -> lets us hide a path from a given uid set
  * OPEN_REDIRECT  -> lets us redirect an open() to a sanitised file
  * SUS_SU         -> pseudo-su domain, keeps helper daemons out of u:r:su:s0

SUS_SU was previously left off on the reasoning that "we do not need sus_su".
That was wrong for the detection niche: with it disabled, zygiskd /
tee-simulator / hma helpers all sit in u:r:su:s0, and any /proc/*/attr/current
sweep enumerates them in one pass (see docs/校园跑/164 §7.2). The pseudo-su
domain removes the domain label from those processes.

Caveat: SUS_SU does NOT address the audit-log side of the same detection
(`Current-app root-domain trace` / `具有ROOT权限的进程` read avc:denied lines
from the kernel audit buffer). The 4.19 susfs branch has no
CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING at all, so those two stay put regardless.

SUS_OVERLAYFS stays disabled: we do not use overlayfs mounts.

The patch runs after prepare_sukisu.py, which already produced build-cloud.sh.
"""

from __future__ import annotations

import pathlib
import re
import sys

WANTED = ("KSU_SUSFS_SUS_PATH", "KSU_SUSFS_OPEN_REDIRECT", "KSU_SUSFS_SUS_SU")
KEPT_OFF = ("KSU_SUSFS_SUS_OVERLAYFS",)

# KSU_SUSFS_SUS_SU is `default y` but carries
#     depends on KSU_SUSFS && KPROBES && HAVE_KPROBES && KPROBE_EVENTS
# and alioth's defconfig never mentions KPROBES at all, so it silently falls
# back to `default n`. Result: the -e KSU_SUSFS_SUS_SU below does nothing and
# the symbol is absent from .config entirely (not even "# ... is not set").
# HAVE_KPROBES/PERF_EVENTS/KALLSYMS/UPROBES are already y in the tree, so
# KPROBES and KPROBE_EVENTS are the only two gates left.
#
# These get injected as extra -e lines right before every KSU config block,
# because build-cloud.sh has no -d/-e line for them to flip.
PREREQS = ("KPROBES", "KPROBE_EVENTS")
PREREQ_ANCHOR = re.compile(r"^(\s*)-d\s+KSU_SUSFS_SUS_SU\s*\\$", re.M)

kernel = pathlib.Path("kernel")
build = kernel / "build-cloud.sh"
assert build.is_file(), "run after prepare_sukisu.py created build-cloud.sh"

text = build.read_text(encoding="utf-8")

# KSU_SUSFS_SUS_SU needs KPROBES && KPROBE_EVENTS, which build-cloud.sh never
# touches. Inject them immediately before each SUS_SU line so they land inside
# the same scripts/config invocation (the block is one continued command).
inject = "".join(f"{indent}-e {name} \\\n"
                 for indent, name in ((("    ", n) for n in PREREQS)))
text, hits = PREREQ_ANCHOR.subn(lambda m: inject + m.group(0), text)
assert hits == 2, f"KPROBES prerequisites: expected 2 anchors, patched {hits}"
print(f"enabled {' and '.join(PREREQS)} ({hits} sites)")

for name in PREREQS:
    assert re.search(rf"^\s*-e\s+{re.escape(name)}\s*\\$", text, re.M), name

# build-cloud.sh is produced by stripping the AOSP half of build.sh, so the
# KSU config block appears twice: once for the continue shortcut, once for the
# MIUI build. Both must be patched or only one of the two kernel images gets the
# extra features and the flashed one is a coin flip.
for name in WANTED:
    pattern = re.compile(rf"^(\s*)-d\s+{re.escape(name)}\s*\\$", re.M)
    text, hits = pattern.subn(rf"\g<1>-e {name} \\", text)
    assert hits == 2, f"{name}: expected 2 '-d' lines, patched {hits}"
    print(f"enabled {name} ({hits} sites)")

# Fail loudly if a future upstream change starts enabling them by default; that
# would mean this recipe silently stopped being the thing that turns them on.
for name in KEPT_OFF:
    if not re.search(rf"^\s*-d\s+{re.escape(name)}\s*\\$", text, re.M):
        sys.exit(f"expected {name} to stay disabled, upstream changed its default")

# Keep an audit trail inside the artifact, next to the other preparation output.
for name in WANTED:
    assert f"-e {name}" in text

build.write_text(text, encoding="utf-8", newline="\n")
print("SuSFS SUS_PATH, OPEN_REDIRECT and SUS_SU are enabled in build-cloud.sh")

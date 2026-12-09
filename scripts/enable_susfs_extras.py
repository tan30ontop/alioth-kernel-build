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

This recipe only flips the two switches we need. It is deliberately narrow:

  * SUS_PATH       -> lets us hide a path from a given uid set
  * OPEN_REDIRECT  -> lets us redirect an open() to a sanitised file

SUS_OVERLAYFS and SUS_SU stay disabled: we do not use overlayfs mounts and we
do not need sus_su, so enabling them would only widen the kernel attack surface
for no gain.

The patch runs after prepare_sukisu.py, which already produced build-cloud.sh.
"""

from __future__ import annotations

import pathlib
import re
import sys

WANTED = ("KSU_SUSFS_SUS_PATH", "KSU_SUSFS_OPEN_REDIRECT")
KEPT_OFF = ("KSU_SUSFS_SUS_OVERLAYFS", "KSU_SUSFS_SUS_SU")

# Switch KernelSU from inline manual hooking to kprobe hooking.
#
# kernel/Makefile derives CONFIG_KSU_KPROBES_HOOK from CONFIG_KSU_MANUAL_HOOK:
#
#     ifeq ($(strip $(CONFIG_KSU_MANUAL_HOOK)),y)
#         # manual hooking, no CONFIG_KSU_KPROBES_HOOK
#     else
#         ccflags-y += -DCONFIG_KSU_KPROBES_HOOK
#     endif
#
# They are mutually exclusive. Kprobe mode is the prerequisite for the SELinux
# side of the work: the AVC audit spoof needs a kprobe on slow_avc_audit, and
# SukiSU-Nova's feature set assumes KPROBES throughout.
#
# Turning KPROBES on is therefore not an extra feature, it is a change of hook
# mechanism for the whole root implementation. That is exactly what this
# minimal build is meant to prove out: that the kernel still builds and boots
# with kprobe hooking on 4.19 before any SELinux porting happens.
HOOK_SWITCH = ("KSU_MANUAL_HOOK",)
HOOK_ENABLE = ("KPROBES", "KPROBE_EVENTS")

kernel = pathlib.Path("kernel")
build = kernel / "build-cloud.sh"
assert build.is_file(), "run after prepare_sukisu.py created build-cloud.sh"

text = build.read_text(encoding="utf-8")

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

# Flip the hook mechanism: MANUAL_HOOK off, KPROBES on. Both KSU blocks again,
# and they must move together -- manual hook without kprobes still excludes
# CONFIG_KSU_KPROBES_HOOK, and kprobes with manual hook on leaves sucompat.c
# referencing su_kps without a definition.
for name in HOOK_SWITCH:
    pattern = re.compile(rf"^(\s*)-e\s+{re.escape(name)}\s*\\$", re.M)
    text, hits = pattern.subn(rf"\g<1>-d {name} \\", text)
    assert hits == 2, f"{name}: expected 2 '-e' lines, patched {hits}"
    print(f"disabled {name} ({hits} sites)")

anchor = re.compile(r"^(\s*)-d\s+KSU_MANUAL_HOOK\s*\\$", re.M)
extra = "".join(f"    -e {name} \\\n" for name in HOOK_ENABLE)
text, hits = anchor.subn(lambda m: m.group(0) + "\n" + extra.rstrip("\n"), text)
assert hits == 2, f"KPROBES injection: expected 2 anchors, patched {hits}"
print(f"enabled {' and '.join(HOOK_ENABLE)} ({hits} sites)")

for name in HOOK_ENABLE:
    assert re.search(rf"^\s*-e\s+{re.escape(name)}\s*\\$", text, re.M), name

build.write_text(text, encoding="utf-8", newline="\n")
print("SuSFS SUS_PATH and OPEN_REDIRECT are enabled in build-cloud.sh")

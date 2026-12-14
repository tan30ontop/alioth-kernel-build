"""Resolve the priv_app SID next to the KSU su SID, for AVC log spoofing.

Companion to patch_avc_spoof.py. That script rewrites the tcontext field of
avc_dump_query() when the target SID is the KSU su domain; this one supplies
the second SID that substitution needs.

Why it lives here, not in fs/susfs.c
------------------------------------
KernelSU already declares susfs_ksu_sid in kernel/selinux/selinux.c:17 and
resolves it from ksu_apply_kernelsu_rules() (rules.c:147). Defining our own
copy in fs/susfs.c made the linker pick up two:

    drivers/kernelsu/selinux/selinux.o:(.bss+0x0):
      multiple definition of `susfs_ksu_sid'

Keeping susfs_priv_app_sid beside it means both SIDs are resolved from the
same call site, in the same pass, after the same policy load. That also
settles the timing question: ksu_apply_kernelsu_rules() runs after the
policy is in place, whereas fs/susfs.c's susfs_init() (ksu.c:84) runs
earlier and could latch sid 0.

Three edits, all matched exactly once.
"""

from __future__ import annotations

import pathlib
import sys

# kernel/selinux/selinux.c -- declare the variable and the resolver.
SELINUX_C_DECL = (
    '''u32 susfs_ksu_sid = 0;
u32 susfs_init_sid = 0;
u32 susfs_zygote_sid = 0;
#endif''',
    '''u32 susfs_ksu_sid = 0;
u32 susfs_init_sid = 0;
u32 susfs_zygote_sid = 0;
/* avc log spoofing: substituted into AVC lines that name susfs_ksu_sid */
u32 susfs_priv_app_sid = 0;
#define KERNEL_PRIV_APP_DOMAIN "u:r:priv_app:s0:c512,c768"
#endif''',
)

SELINUX_C_FUNC = (
    '''void susfs_set_init_sid(void)
{
	susfs_set_sid(KERNEL_INIT_DOMAIN, &susfs_init_sid);
}''',
    '''void susfs_set_init_sid(void)
{
	susfs_set_sid(KERNEL_INIT_DOMAIN, &susfs_init_sid);
}

void susfs_set_priv_app_sid(void)
{
	susfs_set_sid(KERNEL_PRIV_APP_DOMAIN, &susfs_priv_app_sid);
}''',
)

# kernel/selinux/selinux.h -- export both to the kernel tree.
SELINUX_H_DECL = (
    '''void susfs_set_init_sid(void);
bool susfs_is_current_init_domain(void);
#endif''',
    '''void susfs_set_init_sid(void);
bool susfs_is_current_init_domain(void);
void susfs_set_priv_app_sid(void);
extern u32 susfs_priv_app_sid;
#endif''',
)

# kernel/selinux/rules.c -- resolve it in the same pass as the su SID.
RULES_C_CALL = (
    '''	susfs_set_init_sid();
	susfs_set_ksu_sid();
	susfs_set_zygote_sid();
#endif''',
    '''	susfs_set_init_sid();
	susfs_set_ksu_sid();
	susfs_set_zygote_sid();
	susfs_set_priv_app_sid();
#endif''',
)

PATCHES: dict[str, tuple[tuple[str, str], ...]] = {
    "KernelSU/kernel/selinux/selinux.c": (SELINUX_C_DECL, SELINUX_C_FUNC),
    "KernelSU/kernel/selinux/selinux.h": (SELINUX_H_DECL,),
    "KernelSU/kernel/selinux/rules.c": (RULES_C_CALL,),
}

root = pathlib.Path("kernel")
if not root.is_dir():
    sys.exit("run from the build work dir: kernel/ must exist")

for rel, edits in PATCHES.items():
    path = root / rel
    if not path.is_file():
        sys.exit(f"missing {rel} (has prepare_sukisu.py run yet?)")
    text = path.read_text(encoding="utf-8")
    for old, new in edits:
        hits = text.count(old)
        if hits != 1:
            sys.exit(f"{rel}: expected 1 occurrence, found {hits}\n--- pattern ---\n{old}")
        text = text.replace(old, new, 1)
    path.write_text(text, encoding="utf-8", newline="\n")
    print(f"patched {rel} ({len(edits)} sites)")

print("susfs_priv_app_sid is resolved alongside susfs_ksu_sid")

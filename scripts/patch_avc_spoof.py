"""Port SUSFS 2.4.0's avc_log_spoofing to the 4.19 tree.

Why
---
Chunqiu-style detectors do NOT check "is SELinux enforcing". They read
/proc/<pid>/attr for a pid range, let SELinux deny the read, and then parse
their own AVC audit lines out of logcat. The denial itself is the oracle:

    avc: denied { getattr } for path="/proc/887"
      scontext=u:r:untrusted_app:s0:c253,...
      tcontext=u:r:su:s0                 <-- this line convicts us

So with enforcement ON (correctly), v1.5.7 still leaks every su-domain
process. Upstream fixed this in SUSFS v2.4.0 with CMD 0x60010, but that
lives only on the GKI branches (5.15/6.1/6.6); kernel-4.19 is frozen at
v1.5.5 and never got the feature.

What this does
--------------
Rewrite the tcontext field of avc_dump_query() when the target SID is the
KSU su domain, printing the priv_app context instead. Nothing else about
the audit record changes, so the log still looks like a normal denial from
an untrusted app -- just aimed at a different (harmless) target.

Where the 4.19 hook point differs from 5.15
-------------------------------------------
5.15 patches avc_audit_post_callback(), which builds tcontext inline.
4.19 builds it inside avc_dump_query() instead, so that is the site here.

Compile-time default
--------------------
Enabled by default via SUSFS_AVC_SPOOF_DEFAULT in fs/susfs.c, because the
userspace prctl path (0x60010) is not wired into this kernel's KernelSU
dispatcher. Flip that #define to 0 to require an explicit enable.
"""

from __future__ import annotations

import pathlib
import sys

AVC_C_INCLUDES = (
    '#include "classmap.h"\n',
    '''#include "classmap.h"

#ifdef CONFIG_KSU_SUSFS
/*
 * AVC log spoofing (ported from SUSFS 2.4.0).
 *
 * A detector reads /proc/<pid>, SELinux denies it, and the audit line it
 * harvests names tcontext=u:r:su:s0. Printing priv_app instead removes the
 * oracle without weakening enforcement.
 */
extern u32 susfs_ksu_sid;
extern u32 susfs_priv_app_sid;
extern struct static_key_false susfs_is_avc_log_spoofing_enabled;
#endif /* CONFIG_KSU_SUSFS */
''',
)

AVC_C_TCONTEXT = (
    '''\trc = security_sid_to_context(state, tsid, &scontext, &scontext_len);
\tif (rc)
\t\taudit_log_format(ab, " tsid=%d", tsid);
\telse {
\t\taudit_log_format(ab, " tcontext=%s", scontext);
\t\tkfree(scontext);
\t}
''',
    '''\trc = security_sid_to_context(state, tsid, &scontext, &scontext_len);
#ifdef CONFIG_KSU_SUSFS
\tif (susfs_priv_app_sid && tsid == susfs_ksu_sid
\t    && static_branch_likely(&susfs_is_avc_log_spoofing_enabled)) {
\t\t/*
\t\t * Target is the KSU su domain. Print a benign context instead.
\t\t * The substitution is unconditional on rc: leaking nothing beats
\t\t * being precise about why a denied lookup failed.
\t\t */
\t\taudit_log_format(ab, " tcontext=%s", "u:r:priv_app:s0:c512,c768");
\t\tif (!rc)
\t\t\tkfree(scontext);
\t\tgoto out_tclass;
\t}
#endif /* CONFIG_KSU_SUSFS */
\tif (rc)
\t\taudit_log_format(ab, " tsid=%d", tsid);
\telse {
\t\taudit_log_format(ab, " tcontext=%s", scontext);
\t\tkfree(scontext);
\t}

#ifdef CONFIG_KSU_SUSFS
out_tclass:
#endif
''',
)

SUSFS_C_INCLUDES = (
    '#include <linux/susfs.h>\n#include "mount.h"\n',
    '''#include <linux/susfs.h>
#include "mount.h"
#ifdef CONFIG_KSU_SUSFS
/* avc log spoofing needs security_secctx_to_secid() */
#include <linux/security.h>
#endif
''',
)

# Inserted immediately before susfs_init's definition.
SUSFS_C_IMPL = (
    "/* susfs_init */\nvoid susfs_init(void) {",
    '''/* ------------------------------------------------------------------
 * AVC log spoofing (ported from SUSFS 2.4.0, adapted to 4.19)
 *
 * Default-on: this tree's KernelSU dispatcher has no 0x60010 command, so a
 * userspace toggle would have nothing to call. Set SUSFS_AVC_SPOOF_DEFAULT
 * to 0 and wire prctl CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING if you want it
 * switchable at runtime.
 * ------------------------------------------------------------------ */
#define SUSFS_AVC_SPOOF_DEFAULT 1

DEFINE_STATIC_KEY_FALSE(susfs_is_avc_log_spoofing_enabled);

u32 susfs_ksu_sid      = 0;
u32 susfs_priv_app_sid = 0;

#define SUSFS_SU_CONTEXT       "u:r:su:s0"
#define SUSFS_PRIV_APP_CONTEXT "u:r:priv_app:s0:c512,c768"

static void susfs_resolve_sid(const char *name, u32 *out)
{
\tint rc;

\tif (!name || !out)
\t\treturn;
\trc = security_secctx_to_secid(name, strlen(name), out);
\tif (rc) {
\t\tSUSFS_LOGE("failed to resolve sid for %s (rc=%d)\\n", name, rc);
\t\t*out = 0;
\t} else {
\t\tSUSFS_LOGI("%s -> sid %u\\n", name, *out);
\t}
}

/*
 * Must run after the SELinux policy is loaded: security_secctx_to_secid()
 * needs a populated sidtab, and before policy load the lookup fails and we
 * would latch sid 0 (which never matches anything, so spoofing silently
 * does nothing rather than misbehaving).
 *
 * susfs_init() is the call site; KernelSU invokes it from the KSU init
 * path, which is after selinux policy load on this tree.
 */
void susfs_set_batch_sid(void)
{
\tsusfs_resolve_sid(SUSFS_SU_CONTEXT,       &susfs_ksu_sid);
\tsusfs_resolve_sid(SUSFS_PRIV_APP_CONTEXT, &susfs_priv_app_sid);

\tif (susfs_ksu_sid && susfs_priv_app_sid) {
\t\tSUSFS_LOGI("avc log spoofing: ready (su=%u priv_app=%u)\\n",
\t\t\t   susfs_ksu_sid, susfs_priv_app_sid);
#if SUSFS_AVC_SPOOF_DEFAULT
\t\tstatic_branch_enable(&susfs_is_avc_log_spoofing_enabled);
\t\tSUSFS_LOGI("avc log spoofing: enabled by default\\n");
#endif
\t} else {
\t\tSUSFS_LOGE("avc log spoofing: disabled (sid resolve failed)\\n");
\t}
}

/* susfs_init */
void susfs_init(void) {''',
)

SUSFS_C_CALL = (
    '\tSUSFS_LOGI("susfs is initialized! version: " SUSFS_VERSION " \\n");\n}',
    '\tsusfs_set_batch_sid();\n'
    '\tSUSFS_LOGI("susfs is initialized! version: " SUSFS_VERSION " \\n");\n}',
)

SUSFS_H_DECLS = (
    "/* susfs_init */\nvoid susfs_init(void);",
    """/* avc log spoofing (ported from SUSFS 2.4.0) */
extern u32 susfs_ksu_sid;
extern u32 susfs_priv_app_sid;
extern struct static_key_false susfs_is_avc_log_spoofing_enabled;
void susfs_set_batch_sid(void);

/* susfs_init */
void susfs_init(void);""",
)

PATCHES: dict[str, tuple[tuple[str, str], ...]] = {
    "security/selinux/avc.c": (AVC_C_INCLUDES, AVC_C_TCONTEXT),
    "fs/susfs.c": (SUSFS_C_INCLUDES, SUSFS_C_IMPL, SUSFS_C_CALL),
    "include/linux/susfs.h": (SUSFS_H_DECLS,),
}

root = pathlib.Path("kernel")
if not root.is_dir():
    sys.exit("run from the build work dir: kernel/ must exist")

for rel, edits in PATCHES.items():
    path = root / rel
    if not path.is_file():
        sys.exit(f"missing {rel}")
    text = path.read_text(encoding="utf-8")
    for old, new in edits:
        hits = text.count(old)
        if hits != 1:
            sys.exit(f"{rel}: expected 1 occurrence, found {hits}\n--- pattern ---\n{old}")
        text = text.replace(old, new, 1)
    path.write_text(text, encoding="utf-8", newline="\n")
    print(f"patched {rel} ({len(edits)} sites)")

print("avc_log_spoofing ported to 4.19 (avc_dump_query hook point)")

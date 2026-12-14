"""Make /proc/version agree with the spoofed uname.

Why
---
Chunqiu flags "Tampered kernel" on a three-way mismatch:

    uname(2) / `uname -r` / /proc/version

SUSFS's set_uname() only rewrites the utsname struct -- its help text says
so outright: "only 'release' and <version> are spoofed". /proc/version is
built from linux_banner[], a const in init/version.c compiled from
UTS_RELEASE, so it keeps the real string:

    uname -r      -> 4.19.157-perf+                        (spoofed)
    /proc/version -> 4.19.325-20261214-262e5875-perf+      (real)

Verified on the K40 after flashing the AVC build.

Why not just edit UTS_RELEASE
----------------------------
Bumping Makefile SUBLEVEL would also change vermagic for every .ko the tree
builds. This device carries 46 vendor modules compiled in-tree at their own
build time, and a vermagic sweep is a needless risk for a cosmetic string.
Patching linux_banner[] alone leaves UTS_RELEASE, vermagic and module
loading completely untouched.

Side benefit: dmesg's "Linux version ..." line is a second leak of the real
release. Fixing the banner closes that too.
"""

from __future__ import annotations

import pathlib
import sys

OLD = '''/* FIXED STRINGS! Don't touch! */
const char linux_banner[] =
	"Linux version " UTS_RELEASE " (" LINUX_COMPILE_BY "@"
	LINUX_COMPILE_HOST ") (" LINUX_COMPILER ") " UTS_VERSION "\\n";'''

NEW = '''/* FIXED STRINGS! Don't touch!
 *
 * ...except here. UTS_RELEASE is deliberately not used in the banner: this
 * kernel is a custom build, but every user-visible version string has to agree
 * with what SUSFS reports through uname(), or the mismatch itself is the
 * tell. Chunqiu compares uname(2), `uname -r` and /proc/version and flags
 * "Tampered kernel" when they disagree.
 *
 * UTS_RELEASE stays untouched so vermagic and module loading are unaffected;
 * only the printable banner is pinned to the stock-looking string.
 */
const char linux_banner[] =
	"Linux version " SUSFS_BANNER_RELEASE " (" LINUX_COMPILE_BY "@"
	LINUX_COMPILE_HOST ") (" LINUX_COMPILER ") " SUSFS_BANNER_VERSION "\\n";'''

root = pathlib.Path("kernel")
path = root / "init/version.c"
if not path.is_file():
    sys.exit("run from the build work dir: kernel/init/version.c must exist")

text = path.read_text(encoding="utf-8")
hits = text.count(OLD)
if hits != 1:
    sys.exit(f"init/version.c: expected 1 match, found {hits}\n--- pattern ---\n{OLD}")
path.write_text(text.replace(OLD, NEW, 1), encoding="utf-8", newline="\n")

print("linux_banner pinned to 4.19.157-perf+ (UTS_RELEASE/vermagic untouched)")

# /proc/version is printed from linux_proc_banner with UTS_RELEASE as an
# argument, so it needs the literal substituted too.
OLD_PROC = '''const char linux_proc_banner[] =
	"%s version %s"
	" (" LINUX_COMPILE_BY "@" LINUX_COMPILE_HOST ")"
	" (" LINUX_COMPILER ") %s\\n";'''

NEW_PROC = '''const char linux_proc_banner[] =
	/* first %s gets SUSFS_BANNER_RELEASE, not UTS_RELEASE -- see above */
	"%s version " SUSFS_BANNER_RELEASE
	" (" LINUX_COMPILE_BY "@" LINUX_COMPILE_HOST ")"
	" (" LINUX_COMPILER ") %s\\n";'''

text = path.read_text(encoding="utf-8")
hits = text.count(OLD_PROC)
if hits != 1:
    sys.exit(f"linux_proc_banner: expected 1 match, found {hits}")
path.write_text(text.replace(OLD_PROC, NEW_PROC, 1), encoding="utf-8", newline="\n")

print("linux_proc_banner pinned as well (/proc/version)")

# init_uts_ns appears earlier in the file than linux_banner, so the macros have
# to be defined before it -- define them right after the includes instead of
# inside the banner patch below, or the file fails to compile with
# "use of undeclared identifier".
OLD_ANCHOR = """#include <generated/utsrelease.h>
"""

NEW_ANCHOR = """#include <generated/utsrelease.h>

/* Pinned user-visible version strings; see the banners further down. */
#define SUSFS_BANNER_RELEASE "4.19.157-perf+"
#define SUSFS_BANNER_VERSION "#1 SMP PREEMPT Fri Aug  5 11:20:33 CST 2022"
"""

text = path.read_text(encoding="utf-8")
hits = text.count(OLD_ANCHOR)
if hits != 1:
    sys.exit(f"utsrelease include: expected 1 match, found {hits}")
text = text.replace(OLD_ANCHOR, NEW_ANCHOR, 1)
path.write_text(text, encoding="utf-8", newline="\n")
print("banner macros hoisted above init_uts_ns")

# /proc/sys/kernel/osrelease is served straight from init_uts_ns.name.release,
# not through the uname() hook SUSFS patches, so it kept naming the real
# release even after set_uname(). Chunqiu's system-info panel reads it, and any
# detector comparing the three views sees the disagreement.
#
# UTS_RELEASE itself stays as-is (vermagic depends on it); only this initial
# value is pinned, exactly like the banners above.
OLD_UTS = """\t\t.release\t= UTS_RELEASE,
\t\t.version\t= UTS_VERSION,"""

NEW_UTS = """\t\t.release\t= SUSFS_BANNER_RELEASE,
\t\t.version\t= SUSFS_BANNER_VERSION,"""

text = path.read_text(encoding="utf-8")
hits = text.count(OLD_UTS)
if hits != 1:
    sys.exit(f"init_uts_ns release/version: expected 1 match, found {hits}")
path.write_text(text.replace(OLD_UTS, NEW_UTS, 1), encoding="utf-8", newline="\n")

print("init_uts_ns pinned too (/proc/sys/kernel/osrelease)")


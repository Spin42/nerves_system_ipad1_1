# SPDX-License-Identifier: GPL-2.0-only
"""check-data-report on an iPad1,1's own report, and on worse ones."""
import importlib.machinery
import importlib.util
import pathlib
import sys

sys.dont_write_bytecode = True
path = str(pathlib.Path(__file__).resolve().parent.parent / "scripts/check-data-report")
loader = importlib.machinery.SourceFileLoader("check_data_report", path)
module = importlib.util.module_from_spec(importlib.util.spec_from_loader("check_data_report", loader))
loader.exec_module(module)

LINKS = """   Incorrect number of file hard links
\tError getting link=158069 for inode=158067
\tfilelink prime buckets do not match
"""
JAILBROKEN = """status 8

/dev/rdisk0s1s2: fsck_hfs run at Thu Dec 24 09:33:13 2026
\tUsing cacheBlockSize=32K cacheTotalBlock=1024 cacheSize=32768K.
** /dev/rdisk0s1s2 (NO WRITE)
   Executing fsck_hfs (version diskdev_cmds-547.1~23).
** Performing live verification.
** Checking Journaled HFS Plus volume.
** Detected a case-sensitive volume.
   The volume name is Data
** Checking extents overflow file.
** Checking catalog file.
** Checking multi-linked files.
""" + LINKS + """** Checking catalog hierarchy.
** Checking extended attributes file.
** Checking volume bitmap.
** Checking volume information.
   Verify Status: VIStat = 0x0000, ABTStat = 0x0000 EBTStat = 0x0000
                  CBTStat = 0x0000 CatStat = 0x00000002
** The volume Data was found corrupt and needs to be repaired.
\tvolume type is pure HFS+ 
"""
CLEAN = (JAILBROKEN.replace(LINKS, "").replace("status 8", "status 0").replace("0x00000002", "0x00000000")
         .replace("was found corrupt and needs to be repaired", "appears to be OK"))


def refused(text):
    try:
        module.check(text)
    except ValueError:
        return True
    return False


assert module.check(CLEAN) is None
assert "socket" in module.check(JAILBROKEN)
worse = {
    "another error too": JAILBROKEN.replace("** Checking volume bitmap.\n",
                                            "** Checking volume bitmap.\n   Volume bitmap needs minor repair for orphaned blocks\n"),
    "another error alone": JAILBROKEN.replace(LINKS, "   Invalid volume free block count\n"),
    "volume header": JAILBROKEN.replace("VIStat = 0x0000", "VIStat = 0x8000"),
    "extents": JAILBROKEN.replace("EBTStat = 0x0000", "EBTStat = 0x0001"),
    "catalog too": JAILBROKEN.replace("0x00000002", "0x00000006"),
    "no status": JAILBROKEN.replace("status 8\n", ""),
    "other status": JAILBROKEN.replace("status 8", "status 3"),
    "corrupt with no reason": JAILBROKEN.replace(LINKS, ""),
    "step skipped": JAILBROKEN.replace("** Checking volume bitmap.\n", ""),
    "cut short": JAILBROKEN[:JAILBROKEN.index("** Checking volume bitmap")],
    "clean text, bad status": CLEAN.replace("status 0", "status 8"),
    "empty": "",
}
for name, text in worse.items():
    assert text != JAILBROKEN and refused(text), name
print("check-data-report: a clean volume and the jailbreak's leftover pass; %d other reports are refused" % len(worse))

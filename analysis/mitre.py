"""Map Cowrie command lines to MITRE ATT&CK technique IDs with keyword rules."""
import re

import numpy as np

_B = r"(?<![\w.-])"  # not the tail of a longer word, file name or option (libcurl, x-wget)
_E = r"(?![\w.-])"   # not the head of one (wget.sh, curl-config, passwd_file)

# (regex, technique ID, ATT&CK name). Commands are attacker strings: no nested quantifiers, and every
# variable run is bounded, anchored, or followed by a literal or lookahead, so each search is linear
# (tests/test_mitre.py times it).
RULES: list[tuple[str, str, str]] = [
    # free/df/hostname also refuse a leading / or ., so a URL path like /df/ does not count
    (_B + r"(?:uname|lscpu|nproc)" + _E + r"|(?<![\w./-])(?:free|df|hostname)" + _E
     + r"|/proc/(?:cpuinfo|meminfo|version)",
     "T1082", "System Information Discovery"),
    # scp -t is the receiving end of an upload
    (_B + r"(?:wget|curl|tftp|ftpget)" + _E + r"|" + _B + r"scp\b[^;&|\n]{0,40}\s-[a-zA-Z]*t" + _E, "T1105", "Ingress Tool Transfer"),
    (_B + r"(?:chmod|chattr)" + _E, "T1222.002",
     "File and Directory Permissions Modification: Linux and Mac Permissions"),
    # crontab -l only looks; a redirect into /etc/cron* writes
    (_B + r"crontab" + _E + r"(?!\s+-l" + _E + r")|>\s*/etc/cron", "T1053.003", "Scheduled Task/Job: Cron"),
    (r"authorized_keys", "T1098.004", "Account Manipulation: SSH Authorized Keys"),
    # a leading / is refused, so cat /etc/passwd is T1003.008 only
    (r"(?<![\w./-])(?:chpasswd|passwd)" + _E, "T1098", "Account Manipulation"),
    (r"history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|(?:\brm\b|>)[^;&|\n]{0,200}\.bash_history",
     "T1070.003", "Indicator Removal: Clear Command History"),
    (r"\bcat\s+/etc/(?:passwd|shadow)" + _E, "T1003.008", "OS Credential Dumping: /etc/passwd and /etc/shadow"),
    # techniques() skips kill/pgrep/pidof segments (see _KILL) for this rule: killing a rival miner is not mining
    (r"(?i:stratum\+(?:tcp|ssl)|xmrig|minerd)",
     "T1496.001", "Resource Hijacking: Compute Hijacking"),
    # /bin/ps counts, a URL or path ending in /ps or /top does not
    (r"(?<![\w./-])(?:/(?:usr/)?s?bin/)?(?:ps|top)" + _E, "T1057", "Process Discovery"),
    # echo -e with only hex escapes prints a marker string to confirm commands run (SANS ISC 31064); Cowrie
    # v3.1.8 decodes it as bash does (commands/base.py:129-176) and no source calls it a honeypot check
    (r"\becho\s+-e\s+[\x22\x27]?(?:\\x[0-9a-fA-F]{2})+[\x22\x27]?(?=\s*(?:$|[;&|]))", "T1059.004",
     "Command and Scripting Interpreter: Unix Shell"),
    # the whole command is echo plus one bare word: a check that the shell runs commands
    (r"^\s*echo\s+\w+\s*$", "T1059.004", "Command and Scripting Interpreter: Unix Shell"),
]
_RX = [(re.compile(p), tid) for p, tid, _ in RULES]
_SEG = re.compile(r"[;&|\n]")
# ponytail: a pipe like ps | grep xmrig | xargs kill still counts the grep part as mining
_KILL = re.compile(r"^\s*(?:sudo\s+)?(?:xargs\s+)?(?:\S*/)?(?:p?kill|killall|pgrep|pidof)(?![\w.-])")
_MINER = "T1496.001"


def techniques(commands) -> list[str]:
    """Sorted unique technique IDs. Commands that are not a list, tuple or array count as none;
    non-string items are skipped."""
    found = set()
    for cmd in commands if isinstance(commands, (list, tuple, np.ndarray)) else []:
        if isinstance(cmd, str):
            no_kill = "\n".join(seg for seg in _SEG.split(cmd) if not _KILL.match(seg))
            found.update(tid for rx, tid in _RX if rx.search(no_kill if tid == _MINER else cmd))
    return sorted(found)

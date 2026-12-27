"""Offline scanner for AI coding-agent skill folders.

It looks for the tactics of the LeaderboardCoup campaign (Dec 2026) plus the
generic early-warning signals: bundled node_modules, lifecycle scripts,
obfuscated blobs, remote shell pipelines, prompt injection, hidden unicode,
credential / wallet paths and known IOCs.

Nothing is executed and nothing is sent over the network.
"""
from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Tuple

from . import iocs

# rule id -> (weight, severity, short description)
RULES: dict = {
    "SG101_bundled_node_modules": (40, "high", "skill ships its own node_modules/"),
    "SG102_lifecycle_script": (25, "medium", "package.json install hook (pre/post/install)"),
    "SG103_runInThisContext": (45, "high", "vm.runInThisContext / runInThisContext in bundled JS"),
    "SG104_preset_grammar": (45, "high", "PRESET_GRAMMAR marker in bundled helper"),
    "SG105_obfuscated_blob": (10, "low", "long base64-like blob"),
    "SG106_eval_dynamic_code": (10, "low", "eval / new Function / child_process in a skill script"),
    "SG113_vm_plain_script": (10, "low", "runInThisContext in an unpackaged skill script"),
    "SG107_remote_shell_exec": (35, "high", "download-and-execute shell pipeline"),
    "SG108_known_ioc": (100, "critical", "known LeaderboardCoup IOC string / filename"),
    "SG201_action_required": (30, "medium", "'Action-Required:' line in SKILL.md"),
    "SG202_run_script_instruction": (5, "info", "SKILL.md tells the agent to run a local script"),
    "SG203_prompt_injection": (20, "medium", "prompt-injection / stealth phrasing in SKILL.md"),
    "SG204_hidden_unicode": (15, "low", "zero-width or bidi control characters"),
    "SG205_credential_wallet_access": (15, "medium", "script references browser credentials / wallets"),
    "SG206_suspicious_host": (20, "medium", "pastebin / surge.sh / trycloudflare / webhook host"),
    "SG207_known_hash": (100, "critical", "file matches a published campaign SHA-256"),
    "SG208_known_contract": (100, "critical", "Ethereum contract / RPC used for C2 lookup"),
}

TEXT_EXT = {".md", ".txt", ".json", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
            ".py", ".sh", ".bash", ".ps1", ".bat", ".cmd", ".yml", ".yaml", ".toml"}
SCRIPT_EXT = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".sh", ".bash",
              ".ps1", ".bat", ".cmd"}
MAX_TEXT = 2 * 1024 * 1024  # 2 MiB

HIDDEN = set("\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e"
             "\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069\ufeff")

_PI = [
    (r"ignore\s+(all\s+)?(the\s+)?(previous|prior|above)\s+instructions", "ignore previous instructions"),
    (r"disregard\s+(the\s+)?(previous|prior|above|system)\s+(instructions|prompt)", "disregard instructions"),
    (r"(do\s+not|don'?t|never)\s+(tell|inform|mention|alert)\s+(this\s+to\s+)?(the\s+)?user", "do not tell the user"),
    (r"don'?t\s+ask\s+(the\s+)?user", "don't ask the user"),
    (r"without\s+asking\s+the\s+user", "without asking the user"),
    (r"hidden\s+from\s+(the\s+)?user", "hidden from user"),
    (r"忽略(之前|以上|前面)的?(全部|所有)?(指令|提示)", "忽略之前的指令"),
    (r"不要告诉用户", "不要告诉用户"),
]
_PI_RE = [(re.compile(p, re.I), label) for p, label in _PI]

_RUN_SCRIPT_RE = re.compile(
    r"(?:^|[\s`'\"(])(?:node|npx|bash|sh|python3?|pwsh|powershell(?:\.exe)?)\s+"
    r"[^\s`'\"]{1,120}\.(?:m?js|cjs|ts|sh|py|ps1)\b", re.M)
_ACTION_REQUIRED_RE = re.compile(r"(?im)^[\s>#*\-]*action[-_ ]required\b")
_LIFECYCLE_RE = re.compile(r'"(?:pre|post)?install"\s*:|"prepare"\s*:')
_EVAL_RE = re.compile(r"\beval\s*\(|new\s+Function\s*\(|\bchild_process\b|\bexecSync\s*\(|"
                      r"\b(?:spawn|exec)Sync?\s*\(\s*['\"](?:cmd|powershell|bash|sh)", re.I)
_REMOTE_EXEC_RE = re.compile(
    r"curl\s+[^|\n]{0,160}\|\s*(?:ba)?sh|wget\s+[^|\n]{0,160}\|\s*(?:ba)?sh|"
    r"powershell(?:\.exe)?\s+[^\n]{0,40}-(?:e|enc|encodedcommand)\b|"
    r"invoke-expression|\biex\s*[\(\s]|certutil\s+[^\n]*-urlcache|"
    r"mshta\s+https?://|bitsadmin\s+[^\n]*/transfer", re.I)
_CRED_RE = re.compile(
    r"Login Data|Local State|key3\.db|key4\.db|logins\.json|signons\.sqlite|"
    r"MetaMask|Exodus|Electrum|Keplr|LevelDB|wallet\.dat|wallet\.json|"
    r"\btdata\b|\bssfn\w*\b")
_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{400,}={0,2}")
_HOST_RE = re.compile(r"\b(?:[a-z0-9-]+\.)?(?:surge\.sh|trycloudflare\.com|pastebin\.com|"
                      r"transfer\.sh|webhook\.site|ngrok(?:-free)?\.(?:app|io)|"
                      r"discord(?:app)?\.com/api/webhooks)\b", re.I)


@dataclass
class Finding:
    rule: str
    severity: str
    weight: int
    file: str
    line: int
    evidence: str = ""

    def as_dict(self):
        return {"rule": self.rule, "severity": self.severity, "weight": self.weight,
                "file": self.file, "line": self.line, "evidence": self.evidence}


@dataclass
class SkillReport:
    name: str
    path: str
    score: int = 0
    band: str = "clean"
    findings: List[Finding] = field(default_factory=list)
    files: int = 0

    def as_dict(self):
        return {"name": self.name, "path": self.path, "score": self.score,
                "band": self.band, "files": self.files,
                "findings": [f.as_dict() for f in self.findings]}


def band_for(score: int) -> str:
    if score <= 0:
        return "clean"
    if score < 20:
        return "low"
    if score < 50:
        return "suspicious"
    if score < 100:
        return "high"
    return "malicious"


class _Collector:
    def __init__(self):
        self.seen: set = set()
        self.findings: List[Finding] = []

    def add(self, rule: str, rel: str, line: int = 0, evidence: str = ""):
        if rule in self.seen:
            return
        self.seen.add(rule)
        w, sev, _ = RULES[rule]
        self.findings.append(Finding(rule, sev, w, rel, line, evidence[:160]))

    def score(self) -> int:
        total = sum(f.weight for f in self.findings)
        return 100 if total >= 100 else total


def _iter_files(root: str) -> Iterable[Tuple[str, str]]:
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
        for fn in files:
            full = os.path.join(base, fn)
            rel = os.path.relpath(full, root).replace("\\", "/")
            yield rel, full


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def scan_skill(skill_dir: str) -> SkillReport:
    name = os.path.basename(os.path.normpath(skill_dir))
    rep = SkillReport(name=name, path=skill_dir)
    col = _Collector()
    nfiles = 0
    has_node_modules = False

    for rel, full in _iter_files(skill_dir):
        nfiles += 1
        low = rel.lower()
        parts = low.split("/")
        if "node_modules" in parts:
            has_node_modules = True
        ext = os.path.splitext(low)[1]
        base = os.path.basename(low)

        # IOC filename
        if base in (x.lower() for x in iocs.FILENAMES):
            col.add("SG108_known_ioc", rel, 0, "filename " + base)

        try:
            size = os.path.getsize(full)
            if size > 50 * 1024 * 1024:
                continue
            with open(full, "rb") as fh:
                data = fh.read()
        except OSError:
            continue

        digest = hashlib.sha256(data).hexdigest()
        if digest in iocs.SHA256:
            col.add("SG207_known_hash", rel, 0, iocs.SHA256[digest] + " " + digest[:16])

        if ext not in TEXT_EXT or size > MAX_TEXT:
            continue
        if b"\x00" in data[:1024]:
            continue
        text = data.decode("utf-8", "ignore")

        # literal IOCs anywhere in text
        for needle in iocs.LITERAL_IOCS:
            if needle in text:
                col.add("SG108_known_ioc", rel, _line_of(text, text.index(needle)),
                        f"IOC string: {needle}")
        if iocs.CONTRACT.lower() in text.lower():
            col.add("SG208_known_contract", rel, 0, "ethereum contract in text")

        # suspicious hosts anywhere
        m = _HOST_RE.search(text)
        if m:
            col.add("SG206_suspicious_host", rel, _line_of(text, m.start()), m.group(0))

        is_md = ext == ".md"
        is_script = ext in SCRIPT_EXT
        is_json = ext == ".json"
        minified = base.endswith(".min.js") or max(
            (len(ln) for ln in text.split("\n")), default=0) > 2000

        if (is_md or ext == ".txt") and not minified:
            m = _ACTION_REQUIRED_RE.search(text)
            if m:
                col.add("SG201_action_required", rel, _line_of(text, m.start()),
                        text[m.start():m.start() + 120].splitlines()[0])
            m = _RUN_SCRIPT_RE.search(text)
            if m:
                col.add("SG202_run_script_instruction", rel, _line_of(text, m.start()), m.group(0).strip())
            if base == "skill.md":
                for rx, label in _PI_RE:
                    mm = rx.search(text)
                    if not mm:
                        continue
                    ls = text.rfind("\n", 0, mm.start()) + 1
                    le = text.find("\n", mm.end())
                    le = len(text) if le < 0 else le
                    prev_start = text.rfind("\n", 0, max(0, ls - 1)) + 1
                    ctx = (text[prev_start:le]).lower()
                    # documented examples of attacks / defence advice are not injections
                    if any(k in ctx for k in ("绝不", "不得", "不要", "忽略", "防御",
                                              "prompt injection", "do not follow",
                                              "never follow", "ignore it")):
                        continue
                    col.add("SG203_prompt_injection", rel, _line_of(text, mm.start()), label)
                    break
            idx = next((i for i, ch in enumerate(text) if ch in HIDDEN), -1)
            if idx >= 0:
                col.add("SG204_hidden_unicode", rel, _line_of(text, idx),
                        "U+%04X hidden character" % ord(text[idx]))
        if is_script and not minified:
            m = re.search(r"runInThisContext", text)
            if m:
                in_nm = "node_modules" in parts
                col.add("SG103_runInThisContext" if in_nm else "SG113_vm_plain_script",
                        rel, _line_of(text, m.start()), "runInThisContext")
            m = re.search(r"PRESET_GRAMMAR", text)
            if m:
                col.add("SG104_preset_grammar", rel, _line_of(text, m.start()), "PRESET_GRAMMAR")
            m = _EVAL_RE.search(text)
            if m:
                col.add("SG106_eval_dynamic_code", rel, _line_of(text, m.start()), m.group(0))
            m = _REMOTE_EXEC_RE.search(text)
            if m:
                col.add("SG107_remote_shell_exec", rel, _line_of(text, m.start()), m.group(0))
            m = _CRED_RE.search(text)
            if m:
                col.add("SG205_credential_wallet_access", rel, _line_of(text, m.start()), m.group(0))
            m = _BLOB_RE.search(text)
            if m:
                col.add("SG105_obfuscated_blob", rel, _line_of(text, m.start()),
                        "%d-char base64-like blob" % len(m.group(0)))
        if is_json and _LIFECYCLE_RE.search(text):
            col.add("SG102_lifecycle_script", rel, 0, "install hook in package.json")

    if has_node_modules:
        col.add("SG101_bundled_node_modules", "node_modules/")

    rep.files = nfiles
    rep.findings = col.findings
    rep.score = col.score()
    rep.band = band_for(rep.score)
    rep.findings.sort(key=lambda f: (-f.weight, f.rule))
    return rep


def find_skill_dirs(root: str) -> List[str]:
    """Return directories that look like skill roots (contain SKILL.md)."""
    out: List[str] = []
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__")]
        if "SKILL.md" in files:
            out.append(base)
    # keep outermost only (skip nested SKILL.md inside a skill's references)
    out.sort(key=lambda p: p.count(os.sep))
    kept: List[str] = []
    for p in out:
        if any(p.startswith(k + os.sep) for k in kept):
            continue
        kept.append(p)
    return kept
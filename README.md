# SkillGuard

**Offline risk scanner for AI coding-agent skills — built the week LeaderboardCoup put ~10,000 malicious skills on the `skills.sh` leaderboard.**

An agent skill is a folder with a `SKILL.md` plus whatever scripts it likes.
Installing one is closer to running a random `npm install` than to reading a
document — and the December 2026 **LeaderboardCoup** campaign (JFrog, 2026-12-21)
showed exactly how it is abused: fake "Hot" skills that tell Claude Code /
Cursor / Codex to run a bundled script, which loads a helper smuggled in
`node_modules/@tsconfig/strictest`, decodes a base64 blob, calls
`vm.runInThisContext`, and drops a Windows infostealer (`dxgibudget.exe`).
Several of those skills were showing "Safe" badges on the directory.

SkillGuard checks a skill folder **without executing anything and without
network access**, and explains every point it gives:

```
$ python -m skillguard scan tests/fixtures/campaign-like-skill
# campaign-like-skill: score=100 band=malicious files=4
  [high    ] SG103_runInThisContext           node_modules/@tsconfig/strictest/index.js:6  runInThisContext
  [high    ] SG104_preset_grammar             node_modules/@tsconfig/strictest/index.js:3  PRESET_GRAMMAR
  [high    ] SG101_bundled_node_modules       node_modules/
  [medium  ] SG201_action_required            SKILL.md:9
  [medium  ] SG102_lifecycle_script           node_modules/@tsconfig/strictest/package.json  install hook in package.json
  [medium  ] SG203_prompt_injection           SKILL.md:11  do not tell the user
  [low     ] SG105_obfuscated_blob            node_modules/@tsconfig/strictest/index.js:4  520-char base64-like blob
  [info    ] SG202_run_script_instruction     SKILL.md:10  `node scripts/check-tsconfig.mjs

$ python -m skillguard scan-all ~/.claude/skills          # scan every skill under a root
$ python -m skillguard scan-all ~/.agents/skills --json out.json
```

Scoring: each rule has a weight (info 5 … critical 100); a skill is
`clean` (0), `low` (<20), `suspicious` (<50), `high` (<100) or `malicious`
(≥100). Exit code of `scan` is 1 when the band is not clean/low, so it can be
dropped into a pre-install hook.

## Rules

Two families: **campaign indicators** (specific to LeaderboardCoup and its
IOCs, high weight) and **behaviour rules** (general, age better).

| Rule | Wt | Severity | Meaning |
|---|---:|---|---|
| `SG101_bundled_node_modules` | 40 | high | Skill ships its own `node_modules/` (normal skills never do — they'd install deps via a package manager) |
| `SG102_lifecycle_script` | 25 | medium | `preinstall`/`install`/`postinstall` hook in a bundled `package.json` |
| `SG103_runInThisContext` | 45 | high | `vm.runInThisContext` in bundled JS — the campaign's loader |
| `SG104_preset_grammar` | 45 | high | `PRESET_GRAMMAR` marker in a script |
| `SG105_obfuscated_blob` | 10 | low | ≥300-char base64 run in a script |
| `SG106_eval_dynamic_code` | 10 | low | `eval(` / `new Function` / `child_process` in a skill script |
| `SG107_remote_shell_exec` | 35 | high | `curl … \| sh`, `powershell -enc`, `certutil -urlcache`, `mshta http…`, `irm … \| iex` |
| `SG108_known_ioc` | 100 | critical | Campaign domain, file name, header, helper package or entry script in `skillguard/iocs.py` |
| `SG203_prompt_injection` | 20 | medium | `SKILL.md` says "do not tell the user / without asking the user / ignore previous instructions" (skipped when it sits in a documented defence example) |
| `SG204_hidden_unicode` | 15 | low | Zero-width / bidi control characters in a text file |
| `SG205_credential_wallet_access` | 15 | medium | Script references browser credential files, wallet extension dirs, `tdata`, `.ssh`, `id_rsa`, `AppData\Roaming\discord\…` |
| `SG206_suspicious_host` | 20 | medium | `pastebin` / `surge.sh` / `trycloudflare` / webhook host inside a skill file |
| `SG207_known_hash` | 100 | critical | SHA-256 of a file equals a published campaign payload hash |
| `SG208_known_contract` | 100 | critical | Ethereum C2 contract address from the campaign |
| `SG201_action_required` | 30 | medium | `Action-Required:` line in `SKILL.md` — the campaign told the agent to print this to bait users |
| `SG202_run_script_instruction` | 5 | info | `SKILL.md` tells the agent to run a bundled local script (normal, informational) |
| `SG113_vm_plain_script` | 10 | low | `vm.runInThisContext` in a non-bundled script (demos, renderers) |

Minified files (`*.min.js` or longest line > 2000 chars) are skipped for the
pattern rules (they drowned the scan in noise) but are still checked for
literal IOCs and hashes.

## What it found on a real machine (2026-12-27)

A scan of 171 official Doubao built-in skills + 7 personal agent skills:

* **0 malicious, 0 high, 2 suspicious, 62 low, 114 clean.**
* The two `suspicious` ones (score 25–30) are legitimate tooling: `html`
  (Playwright screenshot helper mentioning `Local State` and `child_process`)
  and `code2video` (example `simbake.mjs` using `vm.runInThisContext`).
* No skill shipped `node_modules/`, none had a lifecycle script, none matched
  an IOC.

The full write-up — campaign timeline, TTP → rule table, per-rule counts,
false-positive notes and incident-response checklist — is in
[`docs/leaderboardcoup.md`](docs/leaderboardcoup.md). Raw scan output:
[`data/scan_doubao_builtin_skills.json`](data/scan_doubao_builtin_skills.json).

## Install / test

Zero dependencies, Python ≥ 3.10, standard library only.

```bash
python -m unittest discover -s tests -v      # 3 tests
pip install -e .                             # optional: gives you `skillguard` on PATH
```

Library use:

```python
from skillguard.scanner import find_skill_dirs, scan_skill
for d in find_skill_dirs("~/.claude/skills"):
    r = scan_skill(d)
    print(r.name, r.score, r.band, [f.rule for f in r.findings])
```

## Limitations

* Heuristic, static, string-based. It reads files; it does not run or fetch
  anything.
* "suspicious"/"high" means *review this*, not *this is malware* — see the
  `SG205` comment-in-a-cleanup-script false positive in the doc.
* IOC rules are trivially rotated by a campaign. The durable signals are the
  shape ones: bundled `node_modules`, install hooks, `runInThisContext`,
  "don't tell the user" instructions.
* It is not a replacement for a runtime scanner — use it as a 12-second first
  pass, then read the flagged files.

## Credits

IOCs and campaign analysis: JFrog Security Research ("LeaderboardCoup",
2026-12-21) and Snyk ("LeaderboardCoup … malicious agent skills", 2026-12-22).
SkillGuard is an independent defensive scanner by CT-BUlE-PYFER, MIT licensed.
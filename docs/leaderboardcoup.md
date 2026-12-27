# LeaderboardCoup and what a SkillGuard scan of a real machine looks like

## The campaign in one paragraph

On **2026-12-21** JFrog Security Research published **LeaderboardCoup**: about
10,000 fake skills filled the "Hot"/"Trending" leaderboards of Vercel's
`skills.sh` directory (3,778 skills on 33 `surge.sh` sites + 6,247 skills in
488 throwaway GitHub repositories named `*-kit`). The skills told the coding
agent to run a bundled script on install. The script imported a helper hidden
in the skill's own `node_modules/` (posing as `@tsconfig/strictest`), which
decoded a base64/deflate blob and ran it with `vm.runInThisContext` /
`PRESET_GRAMMAR`, downloaded `dxgibudget.exe` (stage-2 infostealer) and
exfiltrated browser credentials and cookies, crypto wallet extension data,
Steam/Roblox sessions, clipboard contents and screenshots; its C2 address was
read from an Ethereum contract. Snyk reported that several of the skills had
shown "Safe" ratings from multiple scanners on skills.sh while its own scan
flagged them critical — and that *25 of the recovered samples had no
`Action-Required:` line at all*, so a single-string IOC search is not enough.

Sources: JFrog Security Research (2026-12-21), Snyk blog (2026-12-22),
Cloud Security Alliance research note, Snyk indicator list.

## TTP → SkillGuard rule map

| Campaign tactic | SkillGuard rule |
|---|---|
| Skill ships its own `node_modules/` | `SG101_bundled_node_modules` |
| `package.json` install hook in the bundled helper | `SG102_lifecycle_script` |
| `vm.runInThisContext` in bundled JS | `SG103_runInThisContext` |
| `PRESET_GRAMMAR` marker in helper | `SG104_preset_grammar` |
| Long base64 (deflate) blob | `SG105_obfuscated_blob` |
| `Action-Required:` line in `SKILL.md` | `SG201_action_required` |
| SKILL.md tells the agent to run a local script | `SG202_run_script_instruction` |
| "do not tell the user" / "without asking the user" / ignore-previous-instructions | `SG203_prompt_injection` |
| Zero-width / bidi control chars in SKILL.md | `SG204_hidden_unicode` |
| Script slides over `Login Data`, `Local State`, `MetaMask`, `Exodus`, `tdata` … | `SG205_credential_wallet_access` |
| `curl … \| sh` / `powershell -enc` / `certutil -urlcache` / `mshta http…` | `SG107_remote_shell_exec` |
| Known domains `m1xed.onl`, `fruit9.wiki`, `fl4vour.onl`, `relay-sync-oxc.surge.sh`, `claude-agent-kit.surge.sh` | `SG108_known_ioc` |
| `X-Oxc-Client` header, `dxgibudget.exe`, `matrix-cache.bin`, `icmhost.exe` | `SG108_known_ioc` |
| Ethereum contract `0x999941b74F6bbc921D5174A5b29911562cd2D7CF` | `SG208_known_contract` |
| Published SHA-256 of helper / payload / matrix-cache | `SG207_known_hash` |

## Scan of this machine (2026-12-27)

Two skill stores were scanned offline:

| Store | Skills | clean | low | suspicious | high | malicious |
|---|---:|---:|---:|---:|---:|---:|
| Doubao built-in / workspace `.skills` | 171 | 109 | 60 | 2 | 0 | 0 |
| Personal `.dsh/skills` (bounty agent) | 7 | 5 | 2 | 0 | 0 | 0 |

Details for the non-clean ones:

* **60 low** — 55 of them scored `SG202_run_script_instruction` only (5 pts,
  severity `info`): the skill's SKILL.md mentions a bundled helper such as
  `python3 scripts/build_docx.py`. This is *normal* for legitimate skills and
  is kept at 5 points on purpose. The other five are `SG106` (4 skills) and
  `SG205` (`doubao-pc-optimizer`, 15 pts, its Windows cleanup script has a
  comment `绝不碰 History/Login Data/Bookmarks/Cookies` right before a loop
  that deletes browser `Cache/Code Cache` — a textbook lexical false positive:
  the string appears in a sentence *promising not to touch it*).
* **`html` — 30, suspicious** — `scripts/shot.py` is a Playwright screenshot
  helper; it contains `child_process` (SG106, 10) and the string
  `Local State` (SG205, 15). No node_modules, no IOC.
* **`code2video` — 25, suspicious** — an example `simbake.mjs` calls
  `vm.runInThisContext(...)` on a local file (SG113, 10) and a script uses
  `child_process` (SG106, 10). Both are normal for a rendering tool.
* No `node_modules/` bundle, no lifecycle script, no known IOC hash/domain,
  no hidden unicode, no "Action-Required" line **anywhere**.

**Conclusion for this machine:** no sign of LeaderboardCoup. The two
"suspicious" verdicts are legitimate developer tooling (browser automation,
node vm) and show the expected false-positive sources of a static scanner.

## If a scan returns `malicious`

1. Delete the skill folder from every agent's skill directory (project-level
   copies too: `.claude/skills`, `.agents/skills`, `.cursor/skills`, user
   profile dirs).
2. Treat the Windows host (or WSL/Linux with a mounted `C:` drive) as
   compromised: rotate all credentials saved in browsers, revoke sessions and
   API tokens, move wallet funds off the wallets used there, then reimage.
3. Check for `dxgibudget.exe` under `%LOCALAPPDATA%` (version info
   "DXGI Memory Budget Viewer" / "DXGIMemory Tools Corp."), `matrix-cache.bin`,
   and outbound traffic to the domains listed in `skillguard/iocs.py`.

## Limitations

* Static, string-based; it reads files, executes nothing, sends nothing.
* A campaign can rename helpers/domains tomorrow — IOC rules expire, the
  behavioural rules (`SG101`/`SG103`/`SG201`/`SG203`) age better.
* minified/bundled vendor JS is skipped for pattern rules (would drown in
  noise) but still checked for literals and hashes.
* "suspicious"/"high" is a *review* signal, not a verdict.
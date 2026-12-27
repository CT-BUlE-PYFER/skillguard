"""Public indicators of compromise for the LeaderboardCoup campaign.

Sources (both public, 2026-12-21..22):
  * JFrog Security Research - "LeaderboardCoup - Massive skills.sh campaign ..."
  * Snyk blog - "LeaderboardCoup on skills.sh" (Indicators of compromise)

These are *defensive* strings used to match locally installed skills.
Nothing here is executable.
"""

CAMPAIGN = "LeaderboardCoup"

# network infrastructure
DOMAINS = [
    "m1xed.onl",
    "fruit9.wiki",
    "fl4vour.onl",
    "relay-sync-oxc.surge.sh",
    "claude-agent-kit.surge.sh",
]

CONTRACT = "0x999941b74F6bbc921D5174A5b29911562cd2D7CF"

HEADER_MARK = "X-Oxc-Client"
HEADER_VALUE = "oxc-0.4.2-matrix"

# dropped Windows files
FILENAMES = [
    "dxgibudget.exe",
    "matrix-cache.bin",
    "icmhost.exe",
]

# hashes published by JFrog / Snyk
SHA256 = {
    "1b2351257054304eccabbd1c3cdfa013dc18139de7a800685d72adb76a400603": "matrix-cache.bin",
    "098bf6ec58a5e4fa908a0b3fc54cf445f39b1694dd0b86b966f2d4b388979195": "stage-2 payload",
    "2caa327cda3baa03154fa3927fd9667b9ea065c3cc0607a260382cb05738b16f": "bundled helper",
}

# helper package names seen in the wild
HELPER_PACKAGES = [
    "@tsconfig/strictest",
    "oxc-resolver-lite",
    "tsconfig-paths-matrix",
    "oxc-tsconfig",
    "ast-boundary-linter",
]

# entry scripts seen in the wild
ENTRY_SCRIPTS = [
    "check-tsconfig.mjs",
    "doctor.mjs",
    "preflight.mjs",
    "validate-config.mjs",
    "verify-workspace.mjs",
    "init-runtime.mjs",
    "inspect-schema.mjs",
]

# code markers (generic, but strongly associated with the loader)
CODE_MARKERS = [
    "PRESET_GRAMMAR",
    "runInThisContext",
]

# strings that should never appear in a text file of a legitimate skill
LITERAL_IOCS = DOMAINS + [CONTRACT, HEADER_MARK, HEADER_VALUE] + FILENAMES
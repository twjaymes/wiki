#!/usr/bin/env python3
"""Refuse a commit that stages a likely secret (agent001's docs/standards.md, agent001#538).

One guard for every KTN Taylor repo. agent001's `.githooks/secret_guard.py` is the original. Each repo
keeps a byte-for-byte copy at the same path, so its hook works where agent001 isn't beside it (CI, the
LAN box, the dev node), and its own additions go in `.githooks/secret-guard.json` beside the copy, as
data (Taylor, 2026-12-05). Its pre-push runs `secret_guard.py --check-copy`, which fails when the copy
differs from agent001's and says it skipped where there's no agent001. To change a rule, change
agent001's copy and release it, then copy it into each repo.

    python3 .githooks/secret_guard.py               check what's staged (each repo's pre-commit)
    python3 .githooks/secret_guard.py --check-copy  compare this copy with agent001's (each pre-push)

It checks the git repo it runs in, and reads the additions file beside itself. Two kinds of rule:

- By name, every staged path but a deletion, renames included: a rename is how a template becomes a
  secret file. Placeholder files (`.env.example`, `x.template`) pass the name rules.
- By content, each staged file's added lines, a renamed file's whole content among them. Live-only
  token prefixes, and an upper-case name holding SECRET, TOKEN, KEY or PASSWORD set to a long opaque
  value.

It merges the four guards it replaced (tuthmosis-two's, tuthmosis-ops', ktn-shopify's and
tuthmosis-erp's), whose comments gave the reason for each shape; the reasons are kept below. Nothing
any of them refused passes. Where a rule would refuse a file another repo tracks on purpose, it stays
that repo's addition: Google's `AIza` keys (erp's), which are public Firebase web keys in tuthmosis-two.
A rule never prints the value it matched. Bypass it only deliberately: `git commit --no-verify`.

Python 3.9 and the standard library only: it runs under the Mac's /usr/bin/python3.
"""

from __future__ import annotations

import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ADDITIONS = HERE / "secret-guard.json"
#: Where agent001 keeps the original, relative to its checkout. Every copy sits at the same path.
ORIGINAL = Path(".githooks/secret_guard.py")

# --- By name ---------------------------------------------------------------------------------------
#
# Every shape is here because a real file carried a live credential and the rule before it let it
# through: `gcp-secrets.env` is not `.env`, `client_secret_….json` is neither "credentials" nor
# "service-account", and `DNS_API_TOKEN` and `…-208c10.secret` have no extension a rule knew
# (tuthmosis-two's ops/, since moved to tuthmosis-ops). A SQLite file kept each dev store's Shopify
# access token and refresh token (tuthmosis-two#898); the Firebase CLI's and the Firestore emulator's
# logs can hold the whole environment they ran in (ktn-shopify#2).
SECRET_NAME = re.compile(
    r"(^|/)(\.env(\..+)?|.*\.env|.*\.local|.*client_secret.*|.*service-account.*\.json"
    r"|.*credentials.*\.json|.*\.(pem|p12|pfx|p8|key|secret)|.*\.sqlite(-journal)?"
    r"|(firebase|firestore)-debug\.log|.*_(TOKEN|SECRET|KEY|PASSWORD)|id_rsa|id_ed25519)$"
)
# The suffix marks a placeholder: .env.template, .env.example and the per-mode
# .env.<mode>.template; requiring it right after `.env` refused legitimate templates.
PLACEHOLDER_NAME = re.compile(r"(^|/)(\.env\.(.+\.)?(template|example)|.*\.(template|example)|.*\.env\.template)$")

# --- By content ------------------------------------------------------------------------------------
#
# Live-only prefixes. `sk_test_` and `whsec_xxx` are placeholder shapes that turn up in notes, and
# matching them trains the reflex to reach for --no-verify, which costs more than it catches. Each
# needs a long run after its prefix, so `re_xxx`, `shpat_xxx` or a webhook URL with `<token>` in a
# runbook still pass. `re_`, `shp..._` and `EAAA` must start a word: `store_` and `before_` end in
# `re_`, and `EAAA` turns up inside base64, as in a 1x1 PNG a storefront test inlines.
#
# A GitHub token must start a word too: erp's test_setup_weighs_less_on_a_larger_order holds `ghs_`.
TOKENS = [
    ("a GitHub token", r"(^|[^A-Za-z0-9_])(ghp_|ghu_|ghs_|gho_|ghr_|github_pat_)[A-Za-z0-9_]{20,}"),
    ("a Cloudflare token", r"cfut_[A-Za-z0-9_-]{30,}"),
    ("a Stripe live key", r"(sk|rk)_live_[A-Za-z0-9]{20,}"),
    ("an AWS access key id", r"AKIA[A-Z0-9]{16}"),
    ("a Slack token", r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    ("a private key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("a Resend key", r"(^|[^A-Za-z0-9_])re_[A-Za-z0-9_]{20,}"),
    ("a Square access token", r"(^|[^A-Za-z0-9_+/=-])EAAA[A-Za-z0-9_-]{40,}"),
    ("a Square legacy token", r"sq0(atp|csp)-[A-Za-z0-9_-]{20,}"),
    # A Shopify access token or app secret: `shp`, two letters, `_`, 32 hex digits (ktn-shopify#1).
    ("a Shopify token", r"(^|[^A-Za-z0-9_])shp[a-z]{2}_[A-Fa-f0-9]{32}"),
    # agent001#798: these pass ASSIGNMENT in JSON, in a URL and under a lower-case name. Each must start a
    # word. Meta's Graph tokens are `EAA` and any character but Square's A, about 200 long: the run of 80
    # keeps base64 that happens to start so from matching.
    ("a Hugging Face token", r"(^|[^A-Za-z0-9_])hf_[A-Za-z0-9]{30,}"),
    ("a Hugging Face organization token", r"(^|[^A-Za-z0-9_])api_org_[A-Za-z0-9]{30,}"),
    ("a Meta access token", r"(^|[^A-Za-z0-9_+/-])EAA[B-Za-z0-9][A-Za-z0-9]{80,}"),
    ("a Google OAuth access token", r"(^|[^A-Za-z0-9_])ya29\.[A-Za-z0-9_-]{20,}"),
    ("a Google OAuth refresh token", r"(^|[^A-Za-z0-9_./-])1//0[A-Za-z0-9_-]{30,}"),
    ("a Google OAuth client secret", r"(^|[^A-Za-z0-9_])GOCSPX-[A-Za-z0-9_-]{20,}"),
    # A Discord webhook URL carries its token in its path.
    ("a Discord webhook", r"https://([a-z]+\.)?discord(app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]{20,}"),
]
TOKENS = [(what, re.compile(pattern)) for what, pattern in TOKENS]

# What catches a credential whose name and prefix give nothing away: tuthmosis-two's
# ops/admin/shrill-frost-0b7d held a prefix-less 53-character API_TOKEN. Any upper-case name holding
# SECRET, TOKEN, KEY or PASSWORD (TURNSTILE_SECRET_KEY, DISCORD_BOT_TOKEN), in the shapes a value is
# written in: `NAME=v`, `export NAME=v`, quoted or not, YAML's `NAME: v` and JSON's `"NAME": "v"`. The
# value must be 30 or more opaque characters (tuthmosis-two#727, decision 6), so GA4's 22-character
# Measurement Protocol secret isn't caught here; the dot is in the set for a Discord bot token.
ASSIGNMENT = re.compile(r"""[A-Z0-9_]*(SECRET|TOKEN|KEY|PASSWORD)[A-Z0-9_]*["']?\s*[:=]\s*["']?([A-Za-z0-9_+/=.-]{30,})""")
# Public by design, shipped to the browser: a reCAPTCHA or Turnstile site key, every NEXT_PUBLIC_*.
PUBLIC_NAME = re.compile(r"[A-Z0-9_]*(PUBLIC|SITE_KEY)")
# Cloudflare's published Turnstile test secrets (`1x000…0AA`, `2x…`, `3x…`), which pass or fail every
# token: tuthmosis-ops' env templates name them. A live secret is `0x4AAAA…` and random.
TEST_VALUE = re.compile(r"[0-9]x0{20,}[A-Z]{2}")


def live_assignment(line: str) -> bool:
    """Does `line` set a secret-named variable to a live-looking value? A value with no digit is a
    word or a reference (`your_square_access_token_here`, `process.env.…`), and one with no letter is
    a zeroed fixture, like an all-zero UUID: neither is refused. A random 30-character key with no
    digit or no letter is rare enough to accept."""
    for match in ASSIGNMENT.finditer(line):
        if PUBLIC_NAME.match(match.group(0)):
            continue
        value = match.group(2)
        if TEST_VALUE.fullmatch(value):
            continue
        if re.search(r"[0-9]", value) and re.search(r"[A-Za-z]", value):
            return True
    return False


# --- Rules a repo turns on by name, in its additions' "rules" ------------------------------------
#
# "entropy-assignment" is tuthmosis-erp's: a name ending _TOKEN, _SECRET, _KEY, _PASSWORD or
# _CREDENTIAL set to 16 or more characters that read as random (Shannon entropy 3.2 bits or more) and
# aren't a known placeholder. It catches shorter secrets than ASSIGNMENT, and would refuse tuthmosis-two's
# public NEXT_PUBLIC_FIREBASE_API_KEY, so it isn't everyone's. It skips lockfiles, images and fonts, and
# vendored or built folders.
ENTROPY_ASSIGNMENT = re.compile(
    r"""(?P<name>[A-Z][A-Z0-9_]*(?:_TOKEN|_SECRET|_KEY|_PASSWORD|_CREDENTIAL))\s*[:=]\s*['"]?(?P<value>[A-Za-z0-9+/_.=-]{16,})['"]?"""
)
PLACEHOLDER_VALUES = {
    "changeme", "change_me", "your_key_here", "your-key-here", "xxx", "todo", "fixme", "minioadmin",
    "admin", "password", "secret", "redacted", "example", "placeholder", "none", "null", "test",
}
ENTROPY_SKIP_PARTS = {".git", "node_modules", "__pycache__", "dist", "build", ".venv", "env"}
ENTROPY_SKIP_SUFFIXES = {
    ".lock", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".woff", ".woff2", ".ttf", ".svg",
}


def entropy(value: str) -> float:
    counts: dict = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values()) if value else 0.0


def entropy_assignment(path: str, line: str) -> bool:
    p = Path(path)
    if p.suffix in ENTROPY_SKIP_SUFFIXES or ENTROPY_SKIP_PARTS & set(p.parts):
        return False
    for match in ENTROPY_ASSIGNMENT.finditer(line):
        value = match.group("value")
        if value.strip("<>{} ").lower() in PLACEHOLDER_VALUES or len(set(value)) <= 2:
            continue
        if entropy(value) >= 3.2:
            return True
    return False


RULES = {"entropy-assignment": ("a high-entropy secret assignment", entropy_assignment)}


# --- A repo's additions ----------------------------------------------------------------------------

class Additions:
    """`.githooks/secret-guard.json`: what a repo refuses beyond the shared rules. Every key is
    optional. Nothing in it can let through what the shared rules refuse.

        {"paths":   [{"match": "<regex>", "unless": "<regex>", "what": "from the credential store"}],
         "content": [{"match": "<regex>", "what": "a Google API key"}],
         "rules":   ["entropy-assignment"]}

    A path rule's `what` finishes "Refusing to commit …", and its `unless` exempts paths from that
    rule only; a content rule's `what` names the kind of credential. Keys starting with `_` are
    comments, and each rule's `_why` says why the repo has it."""

    KEYS = {"paths", "content", "rules"}

    def __init__(self, data: dict | None = None):
        data = data or {}
        unknown = {k for k in data if not k.startswith("_")} - self.KEYS
        if unknown:
            raise ValueError(f"unknown keys {sorted(unknown)}; it takes {sorted(self.KEYS)}")
        self.paths = [
            (re.compile(r["match"]), re.compile(r["unless"]) if r.get("unless") else None, r["what"])
            for r in data.get("paths", [])
        ]
        self.content = [(r["what"], re.compile(r["match"])) for r in data.get("content", [])]
        unknown = set(data.get("rules", [])) - set(RULES)
        if unknown:
            raise ValueError(f"unknown rules {sorted(unknown)}; there are {sorted(RULES)}")
        self.rules = [RULES[name] for name in data.get("rules", [])]

    @classmethod
    def load(cls, path: Path = ADDITIONS) -> "Additions":
        if not path.is_file():
            return cls()
        try:
            return cls(json.loads(path.read_text(encoding="utf-8")))
        except (ValueError, KeyError, re.error) as exc:
            raise ValueError(f"{path.name}: {exc}") from None


def name_problems(path: str, additions: Additions) -> list:
    """Each reason to refuse staging `path`, by its name alone."""
    found = [
        why for match, unless, why in additions.paths
        if match.search(path) and not (unless and unless.search(path))
    ]
    if SECRET_NAME.search(path) and not PLACEHOLDER_NAME.search(path):
        found.append("likely secret file")
    return found


def content_problems(path: str, added: list, additions: Additions) -> list:
    """What each added line of `path` looks like, for each line that looks like a live credential.
    Names the kind, never the value."""
    found = []
    for line in added:
        kinds = [what for what, pattern in TOKENS + additions.content if pattern.search(line)]
        if live_assignment(line):
            kinds.append("a secret assignment")
        kinds += [what for what, rule in additions.rules if rule(path, line)]
        found += [k for k in kinds if k not in found]
    return found


# --- git -------------------------------------------------------------------------------------------

def git(*args: str) -> bytes:
    """git's output. Pathspecs are literal, so a path holding `*` or `[` names only itself."""
    return subprocess.run(
        ["git", "--literal-pathspecs", "-c", "core.quotePath=false", *args], check=True, stdout=subprocess.PIPE
    ).stdout


def staged_paths() -> list:
    """Every staged path but a deletion, renames and copies included (tuthmosis-ops#66: it was
    --diff-filter=ACM, and a `git mv` with a token appended passed). NUL-separated, so a path with a
    space, a newline or a non-ASCII character reads as itself."""
    out = git("diff", "--cached", "--name-only", "-z", "--diff-filter=d")
    return [p.decode("utf-8", "surrogateescape") for p in out.split(b"\0") if p]


def added_lines(path: str) -> list:
    """The lines the index adds to `path`, without the diff's `+`, so a rule's `^` is the line's
    start. Diffed by its new path alone with --no-renames, so a renamed file reads whole."""
    out = git(
        "diff", "--cached", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "-U0", "--", path
    ).decode("utf-8", "replace")
    lines, in_hunk = [], False
    for line in out.split("\n"):
        if line.startswith("@@"):
            in_hunk = True
        elif in_hunk and line.startswith("+"):
            lines.append(line[1:])
    return lines


def check_staged() -> int:
    try:
        additions = Additions.load()
    except ValueError as exc:
        print(f"✗ The secret guard can't read its additions: {exc}")
        return 1
    try:
        paths = staged_paths()
    except subprocess.CalledProcessError:
        print("✗ The secret guard couldn't list what's staged, so it refuses the commit.")
        return 1
    by_name, by_content = [], []
    for path in paths:
        by_name += [(why, path) for why in name_problems(path, additions)]
        kinds = content_problems(path, added_lines(path), additions)
        if kinds:
            by_content.append((path, kinds))
    for why, path in by_name:
        print(f"✗ Refusing to commit {why}: {path}")
    for path, kinds in by_content:
        print(f"✗ Refusing to commit: {path} contains what looks like a live credential ({', '.join(kinds)}).")
    if by_name or by_content:
        print("  If this is intentional, a placeholder or a false positive: git commit --no-verify")
        return 1
    return 0


def check_copy() -> int:
    """Fail when this copy differs from agent001's original. Where there's no agent001 checkout (CI,
    the LAN box, the dev node), say so and pass. `AGENT001` overrides the checkout's path."""
    agent001 = Path(os.environ.get("AGENT001", "~/projects/agent001")).expanduser()
    original = agent001 / ORIGINAL
    if not original.is_file():
        print(f"secret guard: skipped comparing the copy, no {original}")
        return 0
    if original.read_bytes() == Path(__file__).read_bytes():
        return 0
    print(f"✗ {ORIGINAL} differs from agent001's ({original}). The guard is changed in agent001 only:")
    print(f"  copy it here with `cp {original} {ORIGINAL}`, and put this repo's own rules in")
    print(f"  {ORIGINAL.parent / ADDITIONS.name}.")
    return 1


def main(argv: list) -> int:
    sys.stdout.reconfigure(errors="backslashreplace")  # a path that isn't UTF-8 still prints
    if argv == ["--check-copy"]:
        return check_copy()
    if argv:
        print(__doc__.split("\n\n")[2])
        return 2
    return check_staged()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

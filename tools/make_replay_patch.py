"""Regenerate the recorded demo fix patch from the buggy demo app.

Usage: python tools/make_replay_patch.py
"""

from __future__ import annotations

import difflib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "src" / "erasureproof" / "demo" / "site" / "app.py"
PATCH = ROOT / "src" / "erasureproof" / "fixes" / "demo-hardening.patch"

REPLACEMENTS: list[tuple[str, str]] = [
    (
        "import argparse\nimport json\nimport os\nimport secrets\n",
        "import argparse\nimport json\nimport os\nimport re\nimport secrets\n",
    ),
    (
        '''    def append_log(self, line: str) -> None:
        with (self.logs / "app.log").open("a", encoding="utf-8") as handle:
            handle.write(f"{utcnow()} {line}\\n")
''',
        '''    def append_log(self, line: str) -> None:
        # FIX: mask direct identifiers before they reach the log sink.
        line = re.sub(r"[\\w.+-]+@[\\w.-]+", "[redacted-email]", line)
        line = re.sub(r"(?<!\\d)(?:\\+?\\d[\\d\\s-]{8,}\\d)(?!\\d)", "[redacted-phone]", line)
        with (self.logs / "app.log").open("a", encoding="utf-8") as handle:
            handle.write(f"{utcnow()} {line}\\n")
''',
    ),
    (
        '''        with data.connect() as conn:
            conn.execute("DELETE FROM support_tickets WHERE user_id = ?", (user_id,))
            # BUG 1: soft delete keeps name, email and phone in the users row.
            conn.execute("UPDATE users SET deleted_at = ? WHERE id = ?", (utcnow(), user_id))
        # BUG 2: the search index is never updated.
        # BUG 3: the session cache file is never purged.
        # BUG 4c: raw identity values appended to the erasure log.
        data.append_log(f"account_erased user_id={user_id} email={user['email']} phone={user['phone']}")
''',
        '''        with data.connect() as conn:
            conn.execute("DELETE FROM support_tickets WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            # FIX: hard-delete the account row instead of leaving a soft-deleted PII trail.
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))

        # FIX: purge every session cache file belonging to the erased user.
        for cache_file in data.cache.glob("session-*.json"):
            try:
                cached = json.loads(cache_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if cached.get("user_id") == user_id:
                cache_file.unlink(missing_ok=True)

        # FIX: rewrite the search index without the erased user's documents.
        index_path = data.search / "orders.jsonl"
        if index_path.exists():
            kept: list[str] = []
            for line in index_path.read_text(encoding="utf-8").splitlines():
                try:
                    document = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if document.get("user_id") != user_id:
                    kept.append(line)
            index_path.write_text(
                ("\\n".join(kept) + "\\n") if kept else "", encoding="utf-8"
            )

        # FIX: append_log now masks direct identifiers before writing.
        data.append_log(f"account_erased user_id={user_id} email={user['email']} phone={user['phone']}")
''',
    ),
    (
        '''                {
                    "id": user["id"],
                    "email": user["email"],
                    "phone": user["phone"],
                }
''',
        '''                {
                    "id": user["id"],
                    "email": mask_email(user["email"]),
                    "phone": mask_phone(user["phone"]),
                }
''',
    ),
]


def main() -> None:
    original = APP.read_text(encoding="utf-8")
    fixed = original
    for old, new in REPLACEMENTS:
        count = fixed.count(old)
        if count != 1:
            raise SystemExit(f"expected exactly one occurrence, found {count}:\n{old[:120]}")
        fixed = fixed.replace(old, new)
    diff = difflib.unified_diff(
        original.splitlines(keepends=True),
        fixed.splitlines(keepends=True),
        fromfile="a/app/app.py",
        tofile="b/app/app.py",
        n=3,
    )
    patch_text = "".join(diff)
    PATCH.parent.mkdir(parents=True, exist_ok=True)
    PATCH.write_text(patch_text, encoding="utf-8", newline="\n")
    print(f"wrote {PATCH} ({len(patch_text.splitlines())} lines)")


if __name__ == "__main__":
    main()

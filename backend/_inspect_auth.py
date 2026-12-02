import os
from pathlib import Path

root = Path(__file__).resolve().parent
print("backend dir:", root)
print(".env exists:", (root / ".env").exists())
print("waf.db exists:", (root / "waf.db").exists())
print("root waf.db exists:", (root.parent / "waf.db").exists())

env_path = root / ".env"
if env_path.exists():
    print("----- .env (keys only / non-secret flags) -----")
    for line in env_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        key, val = s.split("=", 1)
        key = key.strip()
        if key.upper() in {"SECRET_KEY", "ADMIN_PASSWORD"}:
            print(f"{key}=<redacted len={len(val.strip())}>")
        else:
            print(f"{key}={val}")

import sqlite3

for dbp in [root / "waf.db", root.parent / "waf.db"]:
    if dbp.exists():
        print("----- db:", dbp, "-----")
        c = sqlite3.connect(str(dbp))
        try:
            rows = c.execute(
                "SELECT id, username, role, length(hashed_pw), substr(hashed_pw,1,7) FROM users"
            ).fetchall()
            print("users:", rows)
        except Exception as e:
            print("query failed:", type(e).__name__, e)

try:
    import bcrypt
    import passlib
    print("bcrypt", getattr(bcrypt, "__version__", "unknown"))
    print("passlib", passlib.__version__)
    about = getattr(bcrypt, "__about__", None)
    print("bcrypt.__about__", about)
except Exception as e:
    print("import bcrypt/passlib failed:", type(e).__name__, e)

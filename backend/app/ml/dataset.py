"""
ml/dataset.py — Synthetic training dataset generator.

Since we cannot include a real attack dataset (licensing, safety), this module
generates a CLEARLY LABELLED synthetic dataset of benign and suspicious request strings.

⚠️  IMPORTANT:
    This dataset is for local DEMONSTRATION and EDUCATION only.
    It does NOT represent real-world attack traffic accurately.
    A production WAF would use datasets like CSIC 2010, CICIDS-2017, etc.
    (licensed separately and not included here).

The feature engineering converts raw request strings into numerical features
that a scikit-learn classifier can process.
"""
import re
import numpy as np
from dataclasses import dataclass
from typing import List, Tuple

# ── Sample data ───────────────────────────────────────────────────────────────

BENIGN_SAMPLES = [
    "GET /index.html HTTP/1.1",
    "GET /about HTTP/1.1",
    "GET /contact HTTP/1.1",
    "POST /login name=alice&pass=hello123",
    "GET /search?q=python+tutorial",
    "GET /api/products?page=1&limit=10",
    "POST /register email=test@example.com&age=25",
    "GET /images/logo.png",
    "GET /css/style.css",
    "POST /feedback message=great+website",
    "GET /blog/post-1",
    "GET /shop?category=books&sort=price",
    "POST /order item=123&qty=2",
    "GET /profile?user=bob",
    "GET /download?file=report.pdf",
    "POST /comment author=alice&text=Nice+post",
    "GET /news?tag=technology",
    "GET /help/faq",
    "POST /subscribe email=user@example.com",
    "GET /products?color=blue&size=M",
]

MALICIOUS_SAMPLES = [
    # SQLi
    "GET /search?q=1+UNION+SELECT+username,password+FROM+users--",
    "GET /login?id=1+OR+1=1",
    "POST /login username=admin'--&password=x",
    "GET /item?id=1;DROP+TABLE+products--",
    "GET /api?filter=1+AND+SLEEP(5)--",
    "GET /user?id=1+UNION+SELECT+null,null,@@version--",
    # XSS
    "POST /comment body=<script>alert('xss')</script>",
    "GET /page?name=<img+src=x+onerror=alert(1)>",
    "GET /search?q=javascript:alert(document.cookie)",
    "POST /form data=<iframe+src=evil.com>",
    # Path Traversal
    "GET /file?name=../../etc/passwd",
    "GET /download?path=..\\..\\windows\\system32\\drivers\\etc\\hosts",
    "GET /read?file=%2e%2e%2fetc%2fshadow",
    "GET /asset?name=....//....//etc/passwd",
    # Command Injection
    "POST /ping host=127.0.0.1;+whoami",
    "POST /lookup domain=example.com+&&+cat+/etc/passwd",
    "POST /exec cmd=ls+-la+/",
    "POST /run input=test;+id",
    # Oversized / malformed
    "GET /search?q=" + "A" * 2000,
    "POST /data body=" + "X" * 5000,
]

# ── Feature Extraction ────────────────────────────────────────────────────────

def extract_features(request_str: str) -> np.ndarray:
    """
    Extract numerical features from a raw request string.
    Returns a 1D numpy array of floats.

    Features:
      0: Total length
      1: Number of special characters (; & | ` $ ( ))
      2: Contains SQL keywords (UNION, SELECT, DROP, OR, AND)
      3: Contains script/onerror/javascript
      4: Contains path traversal (../ ..\)
      5: Contains shell commands (whoami, cat, ls, id)
      6: URL encoding ratio (%XX sequences)
      7: Length of longest repeating character run
      8: Ratio of uppercase to total alpha characters
      9: Contains numeric-equal pattern (n=n for SQLi)
    """
    s = request_str.lower()
    n = len(request_str)

    # Feature 0: length (normalised to 0-1 over 5000 chars)
    f0 = min(n / 5000.0, 1.0)

    # Feature 1: special character density
    specials = sum(1 for c in request_str if c in ";|&`$(){}[]<>'\"")
    f1 = min(specials / max(n, 1), 1.0)

    # Feature 2: SQL keywords
    sql_kw = ["union", "select", "drop", "insert", "update", "delete",
               "from", "where", "or 1=1", "and 1=1", "sleep(", "benchmark(",
               "information_schema", "--", "xp_cmdshell", "exec("]
    f2 = float(any(kw in s for kw in sql_kw))

    # Feature 3: XSS patterns
    xss_kw = ["<script", "onerror=", "javascript:", "<iframe", "alert(",
               "document.cookie", "eval(", "onload="]
    f3 = float(any(kw in s for kw in xss_kw))

    # Feature 4: path traversal
    f4 = float("../" in s or "..\\" in s or "%2e%2e" in s or "etc/passwd" in s)

    # Feature 5: shell commands
    shell_kw = ["whoami", "; cat ", "&& cat", "| cat", "ls -", "; id", "&& id",
                "wget ", "curl ", "/bin/bash", "cmd.exe"]
    f5 = float(any(kw in s for kw in shell_kw))

    # Feature 6: URL encoding ratio
    encoded_count = len(re.findall(r"%[0-9a-fA-F]{2}", request_str))
    f6 = min(encoded_count / max(n / 3, 1), 1.0)

    # Feature 7: longest repeating run (normalised)
    max_run = 1
    cur_run = 1
    for i in range(1, len(request_str)):
        if request_str[i] == request_str[i - 1]:
            cur_run += 1
            max_run = max(max_run, cur_run)
        else:
            cur_run = 1
    f7 = min(max_run / 100.0, 1.0)

    # Feature 8: uppercase ratio
    alpha = sum(1 for c in request_str if c.isalpha())
    upper = sum(1 for c in request_str if c.isupper())
    f8 = upper / max(alpha, 1)

    # Feature 9: numeric equality pattern (common in SQLi)
    f9 = float(bool(re.search(r"\d\s*=\s*\d", request_str)))

    return np.array([f0, f1, f2, f3, f4, f5, f6, f7, f8, f9], dtype=np.float32)


def build_dataset() -> Tuple[np.ndarray, np.ndarray]:
    """
    Build the full feature matrix X and label vector y.

    Labels:
      0 = benign
      1 = malicious
    """
    X, y = [], []
    for sample in BENIGN_SAMPLES:
        X.append(extract_features(sample))
        y.append(0)
    for sample in MALICIOUS_SAMPLES:
        X.append(extract_features(sample))
        y.append(1)

    return np.array(X, dtype=np.float32), np.array(y, dtype=np.int32)

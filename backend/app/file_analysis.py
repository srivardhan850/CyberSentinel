import hashlib
import math
from collections import Counter


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    frequencies = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in frequencies.values())


def inspect_file(filename: str, data: bytes) -> dict:
    value = entropy(data)
    lower = filename.lower()
    score = 15 if lower.endswith((".exe", ".dll", ".js", ".vbs", ".ps1")) else 0
    score += 35 if value > 7.2 else 10 if value > 6.5 else 0
    score = min(score, 100)
    return {
        "filename": filename,
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),  # nosec B324: identifier only, not security use
        "file_size": len(data),
        "entropy": f"{value:.2f}",
        "threat_score": score,
        "risk_level": "high" if score >= 40 else "medium" if score >= 15 else "low",
    }

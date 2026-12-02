"""Privacy-conscious JSONL forensic tracing for selected SliKube methods."""

from datetime import datetime, timezone
from functools import wraps
import hashlib
import json
import os
from pathlib import Path
from threading import Lock
from time import perf_counter


DEFAULT_LOG = Path("artifacts/forensics.jsonl")
LOG_ENVIRONMENT_VARIABLE = "SLIKUBE_FORENSICS_LOG"
_WRITE_LOCK = Lock()


def summarize_value(value):
    """Describe an input without storing credentials or manifest contents."""
    summary = {"type": type(value).__name__}
    if isinstance(value, (str, bytes)):
        raw = value.encode("utf-8", errors="replace") if isinstance(value, str) else value
        summary.update(
            {
                "length": len(value),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        )
    elif isinstance(value, (list, tuple, set, frozenset, dict)):
        summary["length"] = len(value)
    elif isinstance(value, (int, float, bool)) or value is None:
        summary["value"] = value
    return summary


def log_path():
    return Path(os.environ.get(LOG_ENVIRONMENT_VARIABLE, DEFAULT_LOG))


def _write_event(event):
    destination = log_path()
    destination.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(event, sort_keys=True, ensure_ascii=True)
    with _WRITE_LOCK, destination.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(serialized + "\n")


def forensic_trace(function):
    """Record calls, returns, and exceptions while redacting sensitive values."""

    @wraps(function)
    def wrapper(*args, **kwargs):
        started = perf_counter()
        base_event = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "function": f"{function.__module__}.{function.__name__}",
            "arguments": [summarize_value(value) for value in args],
            "keyword_names": sorted(kwargs),
        }
        try:
            result = function(*args, **kwargs)
        except Exception as error:
            _write_event(
                {
                    **base_event,
                    "event": "exception",
                    "exception_type": type(error).__name__,
                    "elapsed_ms": round((perf_counter() - started) * 1000, 3),
                }
            )
            raise
        _write_event(
            {
                **base_event,
                "event": "return",
                "result": summarize_value(result),
                "elapsed_ms": round((perf_counter() - started) * 1000, 3),
            }
        )
        return result

    return wrapper

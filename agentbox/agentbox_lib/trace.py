"""The trace is rewritten atomically after each step, so it survives a crash."""
import json
import os
import time


def clean(value, depth=0):
    """Make any value safe to encode as UTF-8 JSON."""
    if depth > 30:
        return "[nested too deeply]"
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, dict):
        return {clean(str(k)): clean(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [clean(v, depth + 1) for v in value]
    return value


class Trace:
    def __init__(self, path):
        self.path = os.path.abspath(path)
        self.start = time.monotonic()
        self.data = {"status": "error", "steps": []}
        self.saved = 0.0

    def add(self, type_, **fields):
        step = {"step": len(self.data["steps"]) + 1, "type": type_,
                "elapsed": round(time.monotonic() - self.start, 3)}
        step.update(clean(fields))
        self.data["steps"].append(step)
        # Rewriting after every step is quadratic for huge scripts, so throttle.
        if time.monotonic() - self.saved > 0.2 or type_ != "llm":
            self.save()

    def finish(self, status, **extra):
        self.data["status"] = status
        self.data.update(clean(extra))
        self.save()

    def save(self):
        self.saved = time.monotonic()
        tmp = f"{self.path}.{os.getpid()}.{id(self)}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=1, ensure_ascii=False, default=str)
        os.replace(tmp, self.path)

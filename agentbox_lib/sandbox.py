"""One throw-away, locked-down container per agent run."""
import json
import os
import subprocess
import uuid

IMAGE = os.environ.get("AGENTBOX_IMAGE", "agentbox-sandbox")


class SandboxError(RuntimeError):
    pass


class SandboxTimeout(Exception):
    pass


class Sandbox:
    def __init__(self, lifetime):
        self.name = "agentbox-" + uuid.uuid4().hex[:12]
        self.lifetime = int(lifetime) + 60  # self-destructs even if we are killed

    def start(self, timeout):
        cmd = [
            "docker", "run", "-d", "--rm", "--name", self.name,
            "--network", "none",
            "--read-only",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--user", "65534:65534",
            "--pids-limit", "128",
            "--memory", "256m", "--memory-swap", "256m",
            "--cpus", "1",
            "--log-driver", "none",
            "--tmpfs", "/workspace:rw,nosuid,nodev,noexec,size=64m,nr_inodes=8192,mode=1777",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16m,nr_inodes=4096,mode=1777",
            "--pull", "never",
            IMAGE, "python3", "-I", "-S", "/agentbox/helper.py", "init", str(self.lifetime),
        ]
        try:
            done = subprocess.run(cmd, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise SandboxTimeout() from None
        except OSError as e:
            raise SandboxError(f"cannot run docker: {e}") from None
        if done.returncode != 0:
            raise SandboxError("cannot start sandbox (did you run ./setup.sh?): "
                               + done.stderr.decode("utf-8", "replace").strip())

    def call(self, request, timeout):
        """Returns (ok, result). Raises SandboxTimeout if the deadline passes."""
        cmd = ["docker", "exec", "-i", "-w", "/workspace", self.name,
               "python3", "-I", "-S", "/agentbox/helper.py"]
        try:
            done = subprocess.run(cmd, input=json.dumps(request).encode(),
                                  capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise SandboxTimeout() from None
        try:
            reply = json.loads(done.stdout)
            return bool(reply["ok"]), reply["result"]
        except (ValueError, KeyError, TypeError):
            return False, f"tool process died (exit status {done.returncode})"

    def alive(self):
        try:
            done = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", self.name],
                                  capture_output=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return done.stdout.strip() == b"true"

    def destroy(self):
        try:
            subprocess.run(["docker", "rm", "-f", self.name], capture_output=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            pass

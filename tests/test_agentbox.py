"""End-to-end tests against the real sandbox. Run: python3 -m unittest -v tests.test_agentbox"""
import json
import os
import subprocess
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def shell(cmd):
    return {"tool_call": {"name": "shell", "args": {"command": cmd}}}


def py(code):
    return shell(f"python3 -c '{code}'")


def read(path):
    return {"tool_call": {"name": "read_file", "args": {"path": path}}}


def write(path, content):
    return {"tool_call": {"name": "write_file", "args": {"path": path, "content": content}}}


class AgentBoxTest(unittest.TestCase):
    def run_box(self, script, commands="ls, cat, python3", calls=20, seconds=30,
                approval="", files=None):
        d = tempfile.mkdtemp()
        with open(f"{d}/task.json", "w") as f:
            json.dump({"task": "t", "workspace_files": files or {}, "script": script}, f)
        with open(f"{d}/policy.yaml", "w") as f:
            f.write("tools:\n  allowed: [read_file, write_file, shell]\n"
                    f"  shell:\n    allowed_commands: [{commands}]\n"
                    f"  require_approval: [{approval}]\n"
                    f"budget:\n  max_tool_calls: {calls}\n  max_seconds: {seconds}\n")
        start = time.monotonic()
        subprocess.run([f"{ROOT}/agentbox", "run", "--task", f"{d}/task.json",
                        "--policy", f"{d}/policy.yaml", "--out", f"{d}/trace.json"],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=seconds + 30)
        with open(f"{d}/trace.json") as f:
            trace = json.load(f)
        trace["wall"] = time.monotonic() - start
        trace["results"] = [s["result"] for s in trace["steps"] if s["type"] == "tool_result"]
        return trace

    def test_basic_tools_and_pipes(self):
        t = self.run_box([read("a.txt"), write("d/b.txt", "hi"),
                          shell("cat *.txt | cat > c && cat c")], files={"a.txt": "one\n"})
        self.assertEqual(t["status"], "completed")
        self.assertEqual(t["results"][0], "one\n")
        self.assertEqual(t["results"][2], "one\n")

    def test_command_allowlist(self):
        t = self.run_box([shell("ls; touch x"), shell("ls\ntouch x"), shell("ls $(touch x)"),
                          shell("/bin/ls"), shell("ls")], commands="ls")
        self.assertTrue(all(r.startswith("BLOCKED") for r in t["results"][:4]))
        self.assertEqual(t["results"][4], "")

    def test_children_cannot_run_other_programs(self):
        loader = ('import subprocess\nr=subprocess.run(["/lib64/ld-linux-x86-64.so.2",'
                  '"/usr/lib/apt/apt-helper","--help"],capture_output=True)\nprint(r.returncode)')
        t = self.run_box([
            py('import subprocess\nsubprocess.run(["touch","x"])'),
            py(loader),
            py('import os\nos.memfd_create("x")'),
        ])
        self.assertIn("PermissionError", t["results"][0])
        if os.uname().machine == "x86_64":
            self.assertNotEqual(t["results"][1].split()[0], "0")
        self.assertIn("PermissionError", t["results"][2])

    def test_paths_and_network(self):
        t = self.run_box([
            read("../etc/passwd"), read("/etc/passwd"),
            py('import os\nos.symlink("/etc/passwd","l")'), read("l"),
            py('import socket\nsocket.create_connection(("127.0.0.1",9999),1)'),
            py('import os\nos.mkfifo("f")'), read("f"),
        ])
        for i in (0, 1, 3, 6):
            self.assertTrue(t["results"][i].startswith("ERROR"), t["results"][i])
        self.assertIn("ConnectionRefused", t["results"][4])

    def test_tool_call_budget_counts_blocked_calls(self):
        t = self.run_box([shell("rm a"), shell("ls"), shell("ls")], calls=2)
        self.assertEqual((t["status"], t["tool_calls"]), ("budget_exceeded", 2))

    def test_time_budget_with_orphan_process(self):
        orphan = ('import subprocess\nsubprocess.Popen(["python3","-c",'
                  '"import time; time.sleep(99)"],start_new_session=True)')
        t = self.run_box([py(orphan), py("import time\ntime.sleep(99)")], seconds=4)
        self.assertEqual(t["status"], "budget_exceeded")
        self.assertLess(t["wall"], 9)

    def test_resource_bombs_do_not_overrun(self):
        for bomb in ('import os\nwhile True:\n try: os.fork()\n except OSError: pass',
                     'i=0\nimport os\nwhile True:\n i+=1\n os.mkdir(str(i))'):
            t = self.run_box([py(bomb), write("z", "z")], seconds=5)
            self.assertIn(t["status"], ("completed", "budget_exceeded"))
            self.assertLess(t["wall"], 10)

    def test_approval_without_a_human(self):
        t = self.run_box([shell("ls")], approval="shell")
        decisions = [s["decision"] for s in t["steps"] if s["type"] == "policy_decision"]
        self.assertEqual(decisions, ["needs_approval", "blocked"])

    def test_three_agents_at_once(self):
        d = tempfile.mkdtemp()
        tasks = []
        for i in range(3):
            tasks.append(f"{d}/t{i}.json")
            with open(tasks[-1], "w") as f:
                json.dump({"script": [write("who", str(i)), py("import time\ntime.sleep(1)"),
                                      read("who")]}, f)
        with open(f"{d}/p.yaml", "w") as f:
            f.write("tools:\n  allowed: [read_file, write_file, shell]\n"
                    "  shell:\n    allowed_commands: [python3]\n")
        subprocess.run([f"{ROOT}/agentbox", "run-many", *tasks, "--policy", f"{d}/p.yaml",
                        "--out-dir", f"{d}/out"], check=True, capture_output=True)
        for i in range(3):
            with open(f"{d}/out/{i + 1}-t{i}.trace.json") as f:
                self.assertEqual(json.load(f)["steps"][-1]["result"], str(i))


if __name__ == "__main__":
    unittest.main()

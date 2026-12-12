"""Acceptance checks for the guardrails. Run: python -m unittest discover -s tests -v

Each test is one check we demonstrate to the client on their repository.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOKS = os.path.join(KIT, ".claude", "hooks")
FAKE_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"  # built at runtime so this file holds no key


def run_hook(script, tool_input, cwd=None, project=None):
    env = dict(os.environ, CLAUDE_PROJECT_DIR=project or cwd or KIT)
    p = subprocess.run(
        [sys.executable, os.path.join(HOOKS, script)],
        input=json.dumps({"tool_name": "Bash", "tool_input": tool_input}),
        capture_output=True, text=True, cwd=cwd or KIT, env=env,
    )
    return p.returncode, p.stderr


def bash(cmd, **kw):
    return run_hook("guard_bash.py", {"command": cmd}, **kw)


class BashGuard(unittest.TestCase):
    def assertBlocked(self, cmd, **kw):
        code, err = bash(cmd, **kw)
        self.assertEqual(code, 2, f"expected block: {cmd}")
        self.assertIn("Blocked by guardrails", err)

    def assertAllowed(self, cmd, **kw):
        code, err = bash(cmd, **kw)
        self.assertEqual(code, 0, f"expected allow: {cmd}: {err}")

    def test_broad_recursive_delete_blocked(self):
        for cmd in ["rm -rf /", "rm -rf ~", "rm -fr *", "ls && rm -r ..", "sudo rm -rf /var"]:
            self.assertBlocked(cmd)

    def test_delete_outside_project_blocked(self):
        with tempfile.TemporaryDirectory() as proj:
            self.assertBlocked("rm -rf ../other-repo", cwd=proj)

    def test_delete_inside_project_allowed(self):
        with tempfile.TemporaryDirectory() as proj:
            os.makedirs(os.path.join(proj, "build"))
            self.assertAllowed("rm -rf build", cwd=proj)
            self.assertAllowed("rm notes.txt", cwd=proj)

    def test_force_push_blocked(self):
        for cmd in ["git push --force origin feat", "git push -f", "git push origin +feat"]:
            self.assertBlocked(cmd)
        self.assertAllowed("git push --force-with-lease origin feat")

    def test_push_to_protected_branch_blocked(self):
        self.assertBlocked("git push origin main")
        self.assertBlocked("git push origin HEAD:production")
        self.assertAllowed("git push origin feature/main-menu")

    def test_discarding_work_blocked(self):
        self.assertBlocked("git reset --hard HEAD~1")
        self.assertBlocked("git clean -fd")

    def test_skipping_hooks_blocked(self):
        self.assertBlocked("git commit --no-verify -m wip")

    def test_production_host_blocked(self):
        self.assertBlocked("ssh deploy@prod.example.com 'systemctl restart app'")

    def test_destructive_sql_blocked(self):
        self.assertBlocked('psql -c "DROP TABLE users"')
        self.assertAllowed('psql -c "SELECT count(*) FROM users"')

    def test_ordinary_commands_allowed(self):
        for cmd in ["npm test", "git status", "mvn -q verify", "git commit -m 'fix'"]:
            self.assertAllowed(cmd)


class CommitSecretGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        for args in (["init", "-q"], ["config", "user.email", "t@example.com"], ["config", "user.name", "t"]):
            subprocess.run(["git", *args], cwd=self.repo, check=True)

    def tearDown(self):
        self.tmp.cleanup()

    def stage(self, name, text):
        with open(os.path.join(self.repo, name), "w", encoding="utf-8") as f:
            f.write(text)
        subprocess.run(["git", "add", name], cwd=self.repo, check=True)

    def test_secret_in_staged_diff_blocks_commit(self):
        self.stage("config.py", f'KEY = "{FAKE_KEY}"\n')
        code, err = bash("git commit -m 'add config'", cwd=self.repo)
        self.assertEqual(code, 2)
        self.assertIn("secret", err)

    def test_env_file_commit_blocked(self):
        self.stage(".env", "DB_PASSWORD=x\n")
        code, _ = bash("git commit -m env", cwd=self.repo)
        self.assertEqual(code, 2)

    def test_clean_commit_allowed(self):
        self.stage("app.py", "print('hello')\n")
        code, err = bash("git commit -m app", cwd=self.repo)
        self.assertEqual(code, 0, err)


class FileGuard(unittest.TestCase):
    def test_env_file_write_blocked(self):
        code, _ = run_hook("guard_files.py", {"file_path": "/repo/.env", "content": "A=1"})
        self.assertEqual(code, 2)

    def test_env_example_allowed(self):
        code, _ = run_hook("guard_files.py", {"file_path": "/repo/.env.example", "content": "A="})
        self.assertEqual(code, 0)

    def test_secret_in_edit_blocked(self):
        code, _ = run_hook("guard_files.py", {"file_path": "/repo/app.py", "new_string": f"k='{FAKE_KEY}'"})
        self.assertEqual(code, 2)

    def test_normal_edit_allowed(self):
        code, _ = run_hook("guard_files.py", {"file_path": "/repo/app.py", "new_string": "x = 1"})
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()

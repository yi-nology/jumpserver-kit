#!/usr/bin/env python3
"""release.py 的回归测试：mcp.json 只在 current **真的**指到新目录时才迁到 current。

    python3 script/test_release.py

为什么盯这件事：独立审阅（2026-12-25）发现，publish 建不了软链时 current 不换靶、
但 publish 不算失败 ⇒ 发版链若照迁，配置就被指到一个不存在的路径（下一次启动 ENOENT）——
正是这个改动要消灭的事故。不跑发版链的任何一步（不 build、不 push、不发布）。
"""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def load():
    spec = importlib.util.spec_from_file_location("release", os.path.join(HERE, "release.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Sandbox:
    """临时运行时根（三份时间戳目录）+ 临时 mcp.json。不碰任何真实配置。"""

    def __init__(self, test):
        self.dir = tempfile.mkdtemp(prefix="release-test-")
        test.addCleanup(shutil.rmtree, self.dir, True)
        self.root = os.path.join(self.dir, "jumpserver-exec-runtime")
        self.old, self.new, self.pinned = "20260101-000001", "20260101-000002", "20251231-000000"
        for s in (self.old, self.new, self.pinned):
            os.makedirs(os.path.join(self.root, s))
        self.config = os.path.join(self.dir, "mcp.json")
        self.mod = load()
        self.mod.MCP_JSON, self.mod.DRY = self.config, False
        self.write()

    def cmd(self, stamp, runtime=None, binary="jumpserver-exec"):
        return os.path.join(runtime or self.root, stamp, binary)

    def write(self):
        old = self.cmd(self.old)
        mgmt = self.cmd("20261224-133127", os.path.join(self.dir, "jumpserver-mgmt-runtime"),
                        "jumpserver-mgmt")
        servers = {
            "jms-exec": {"command": old, "env": {"A": "1"}},
            "jms-exec-1060": {"command": old},
            "jms-exec-canary": {"command": self.cmd(self.pinned)},
            "jumpserver": {"command": mgmt},
            "on-path": {"command": "/usr/local/bin/jumpserver-exec"},
        }
        with open(self.config, "w", encoding="utf-8") as f:
            json.dump({"mcpServers": servers}, f, ensure_ascii=False)

    def servers(self):
        with open(self.config, encoding="utf-8") as f:
            return json.load(f)["mcpServers"]

    def repoint(self, binary=None):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.mod.repoint_mcp_config("jms-exec", binary or self.cmd(self.new))
        return buf.getvalue()


class RepointTests(unittest.TestCase):
    def setUp(self):
        self.sb = Sandbox(self)

    def test_followers_go_to_current_when_current_really_points_there(self):
        os.symlink(self.sb.new, os.path.join(self.sb.root, "current"))
        out = self.sb.repoint()
        s, stable = self.sb.servers(), self.sb.cmd("current")
        self.assertEqual((s["jms-exec"]["command"], s["jms-exec"]["env"]), (stable, {"A": "1"}))
        self.assertEqual(s["jms-exec-1060"]["command"], stable)                    # 同目录的跟随者
        self.assertEqual(s["jms-exec-canary"]["command"], self.sb.cmd(self.sb.pinned))   # 钉版
        self.assertTrue(s["jumpserver"]["command"].endswith("/jumpserver-mgmt"))    # 别的服务
        self.assertEqual(s["on-path"]["command"], "/usr/local/bin/jumpserver-exec")
        self.assertIn("钉版不动：jms-exec-canary", out)
        self.assertIn("都已经指着", self.sb.repoint())                             # 幂等

    def test_never_points_a_connection_at_a_current_that_is_not_a_pointer(self):
        # current 是个真目录（publish 按设计拒绝换靶，且不算发布失败）⇒ 条目指时间戳路径。
        os.makedirs(os.path.join(self.sb.root, "current"))
        out = self.sb.repoint()
        s, stamp = self.sb.servers(), self.sb.cmd(self.sb.new)
        self.assertEqual((s["jms-exec"]["command"], s["jms-exec-1060"]["command"]), (stamp, stamp))
        self.assertEqual(s["jms-exec-canary"]["command"], self.sb.cmd(self.sb.pinned))
        self.assertIn("current 没有指到", out)

    def test_current_pointing_somewhere_else_also_falls_back_to_the_timestamp_path(self):
        os.symlink(self.sb.old, os.path.join(self.sb.root, "current"))
        self.sb.repoint()
        self.assertEqual(self.sb.servers()["jms-exec"]["command"], self.sb.cmd(self.sb.new))

    def test_without_any_current_pointer_entries_still_follow_the_new_release(self):
        self.sb.repoint()
        self.assertEqual(self.sb.servers()["jms-exec"]["command"], self.sb.cmd(self.sb.new))

    def test_dry_run_touches_nothing_and_lists_no_fake_migrations(self):
        self.sb.mod.DRY = True
        with open(self.sb.config, encoding="utf-8") as f:
            before = f.read()
        out = self.sb.repoint("<dry-run 占位>")
        with open(self.sb.config, encoding="utf-8") as f:
            self.assertEqual(f.read(), before)
        self.assertNotIn("→", out)
        self.assertIn("(--dry)", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)

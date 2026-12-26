#!/usr/bin/env python3
"""release.py 里发布那一步的回归测试：它只是 Go 子命令的薄壳。

    python3 script/test_release.py

为什么壳这么薄还要盯：判读不能错——子命令说「没起来」时链必须停住（绝不能把
连接文件指向一个起不来的二进制）；结论缺字段也要停住；人的进度行要原样转出来；
而「发布成功、只是连接文件没迁成」（退出码 1 + ok=true + repoint_error）是**另一种
状态**：链要继续走，还得把真实状态说出来 —— 说反了（「别指向一个起不来的二进制」）
会把人引去回滚一个其实好好的版本。
发布与迁移的**逻辑**在二进制里（kit 的 pkg/integrations），由 go test 盯。
这里不跑发版链的任何一步（不 build、不 push、不发布真东西）：子命令是假的。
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


class PublishStepTests(unittest.TestCase):
    """一个假的仓根：bin/jumpserver-exec 是脚本，按测试的吩咐说话、退出。"""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="release-test-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        os.makedirs(os.path.join(self.dir, "bin"))
        self.mod = load()
        self.mod.DRY = False
        self.mod.MCP_JSON = os.path.join(self.dir, "mcp.json")   # 不碰真配置
        self.binary = os.path.join(self.dir, "bin", "jumpserver-exec")

    def fake(self, stdout="", stderr="", rc=0, record_args=False):
        """假的 `runtime publish --json`：stdout 只有 JSON，stderr 是人的进度行。"""
        with open(self.binary, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\n")
            if record_args:
                f.write("printf '%%s\\n' \"$@\" > '%s'\n" % os.path.join(self.dir, "args.txt"))
            if stderr:
                f.write("cat >&2 <<'PROGRESS'\n%s\nPROGRESS\n" % stderr.rstrip("\n"))
            if stdout:
                f.write("cat <<'JSON'\n%s\nJSON\n" % stdout.rstrip("\n"))
            f.write("exit %d\n" % rc)
        os.chmod(self.binary, 0o755)

    def publish(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            res = self.mod.publish(self.dir, "exec")
        return res, buf.getvalue()

    def conclusion(self, **override):
        res = {"ok": True, "binary": "/r/20260102-030405/jumpserver-exec",
               "connection_path": "/r/current/jumpserver-exec"}
        res.update(override)
        return res

    def test_reads_the_json_and_passes_the_progress_lines_through(self):
        res = self.conclusion(repoint={"changed": ["jms-exec", "jms-exec-1060"]})
        self.fake(stdout=json.dumps(res), stderr="  using build: x\n    OK   /r/…\n")
        got, out = self.publish()
        self.assertEqual(got, res)
        self.assertIn("OK   /r/…", out)          # 人读的进度行不丢

    def test_stops_when_the_subcommand_failed(self):
        self.fake(stderr="    FAIL /r/…\n  ⚠️ 新二进制没起来：别把连接文件指向它，先看上面的失败原因。\n",
                  rc=1)
        with self.assertRaises(SystemExit) as caught:
            self.publish()
        self.assertIn("退出码 1", str(caught.exception))
        self.assertIn("别把连接文件指向它", str(caught.exception))   # 它自己说的话带出来

    def test_stops_when_a_conclusion_field_is_missing(self):
        for missing in ("binary", "connection_path"):
            res = self.conclusion()
            del res[missing]
            self.fake(stdout=json.dumps(res))
            with self.assertRaises(SystemExit) as caught:
                self.publish()
            self.assertIn("缺 " + missing, str(caught.exception))

    def test_stops_and_says_so_when_the_subcommand_says_it_did_not_start(self):
        # 键在、值是假：说「没起来」，别报成「缺 ok」（键其实在）。
        self.fake(stdout=json.dumps(self.conclusion(ok=False)), stderr="    FAIL /r/…\n")
        with self.assertRaises(SystemExit) as caught:
            self.publish()
        self.assertIn("没起来", str(caught.exception))
        self.assertNotIn("缺 ok", str(caught.exception))

    def test_goes_on_when_only_the_migration_failed(self):
        # 退出码 1 + ok=true + repoint_error：新版已发布、current 已换靶，只是连接
        # 文件没迁成。链继续走（返回结论），并把真实状态说出来 —— 不说成「起不来」。
        res = self.conclusion(repoint_error="/x/mcp.json 含注释；写回会丢注释")
        self.fake(stdout=json.dumps(res), stderr="  ⚠️ 新版已经发布、current 已换靶到 2026…\n", rc=1)
        got, out = self.publish()
        self.assertEqual(got, res)
        self.assertIn("连接文件没迁", out)
        self.assertIn(res["connection_path"], out)            # 指着 current 的条目重启即新版
        self.assertIn("链继续走", out)
        self.assertNotIn("起不来", out)
        self.assertNotIn("链在此停住", out)

    def test_stops_when_the_exit_is_nonzero_and_the_publish_is_not_ok(self):
        # ok=false / 没有 JSON / 用法错误（退出码 2）：都停住，且把状态与续走的路说清楚。
        for stdout, rc in (("{}", 1), ("", 1), (json.dumps(self.conclusion(ok=False)), 1), ("", 2)):
            self.fake(stdout=stdout, rc=rc)
            with self.assertRaises(SystemExit) as caught:
                self.publish()
            msg = str(caught.exception)
            self.assertIn("退出码 %d" % rc, msg)
            self.assertIn("上一版", msg)                      # current 没换靶：没人被指坏
            self.assertIn("runtime publish --json --repoint", msg)   # 续走：单跑这一步
            self.assertIn("不要重跑整条链", msg)
            self.assertEqual("用法错误" in msg, rc == 2)

    def test_names_an_empty_stdout_as_empty(self):
        self.fake(stdout="", rc=0)
        with self.assertRaises(SystemExit) as caught:
            self.publish()
        self.assertIn("不是 JSON", str(caught.exception))
        self.assertIn("stdout 为空", str(caught.exception))

    def test_stops_when_the_output_is_not_json(self):
        self.fake(stdout="oops, not json")
        with self.assertRaises(SystemExit) as caught:
            self.publish()
        self.assertIn("不是 JSON", str(caught.exception))

    def test_dry_run_runs_nothing(self):
        self.mod.DRY = True
        self.fake(record_args=True, stdout=json.dumps(self.conclusion()))
        res, out = self.publish()
        self.assertEqual((res["binary"], res["connection_path"]), ("<dry-run 占位>",) * 2)
        self.assertIn("--dry", out)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "args.txt")))   # 子命令根本没跑

    def test_dry_run_skips_the_doctor(self):
        # doctor 要**真登录堡垒机**；--dry 是「只看步骤」，不是「顺带自检」。
        self.mod.DRY = True
        with open(self.mod.MCP_JSON, "w", encoding="utf-8") as f:
            json.dump({"mcpServers": {"jms-exec": {"command": "x", "env": {"JUMPSERVER_URL": "https://jms.example"}}}}, f)
        self.fake(record_args=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.mod.pre_push_checks(self.dir, "exec")
        self.assertFalse(os.path.exists(os.path.join(self.dir, "args.txt")))   # 子命令根本没跑
        self.assertIn("跳过 doctor", buf.getvalue())
        self.assertIn("JUMPSERVER_URL", buf.getvalue())                         # 「注入面」仍然亮出来

    def test_invokes_the_subcommand_with_the_repoint_arguments(self):
        self.fake(record_args=True, stdout=json.dumps(self.conclusion()))
        self.publish()
        with open(os.path.join(self.dir, "args.txt"), encoding="utf-8") as f:
            args = f.read().split("\n")
        self.assertEqual(args, ["runtime", "publish", "--json", "--repoint",
                                self.mod.MCP_JSON, "--server", "jms-exec", ""])


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
"""check_tool_docs.py 的自测：钉住「带注释标记块不被静默跳过」等判据。

跑法：python3 script/test_check_tool_docs.py
"""
import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_tool_docs as checker  # noqa: E402


class CheckToolDocsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.policy = root / "policy.go"
        self.policy.write_text(
            'var Table = reg.PolicyTable{\n'
            '\t"jmsx_exec": {Risk: jms.Risk_write},\n'
            '\t"jmsx_pool_status": {Risk: jms.Risk_read},\n'
            '}\n',
            encoding="utf-8",
        )
        self.doc = root / "README.md"

    def run_checker(self, *extra):
        argv = [
            "check_tool_docs.py",
            "--policy", str(self.policy),
            "--prefix", "jmsx",
            str(self.doc),
        ] + list(extra)
        old = sys.argv
        sys.argv = argv
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                checker.main()
        except SystemExit as e:
            return e.code or 0, out.getvalue()
        finally:
            sys.argv = old
        return 0, out.getvalue()

    def test_bare_block_passes(self):
        self.doc.write_text(
            "<!-- tools:exec -->\n`jmsx_exec` `jmsx_pool_status`\n<!-- /tools:exec -->\n",
            encoding="utf-8",
        )
        rc, out = self.run_checker()
        self.assertEqual(rc, 0, out)
        self.assertIn("2 个工具 × 1 个标记块", out)

    def test_annotated_block_is_checked_not_skipped(self):
        # 回归：README 的 <!-- tools:exec（机械守卫核对…） --> 曾被正则静默跳过，
        # 漏了 jmsx_pool_status 也报绿。
        self.doc.write_text(
            "<!-- tools:exec（机械守卫核对本块工具集合与注册表一致） -->\n"
            "`jmsx_exec`\n"
            "<!-- /tools:exec -->\n",
            encoding="utf-8",
        )
        rc, out = self.run_checker()
        self.assertEqual(rc, 1, out)
        self.assertIn("jmsx_pool_status", out)

    def test_ascii_parenthesized_note_passes(self):
        self.doc.write_text(
            "<!-- tools:exec (guard checks this block) -->\n"
            "`jmsx_exec` `jmsx_pool_status`\n"
            "<!-- /tools:exec -->\n",
            encoding="utf-8",
        )
        rc, out = self.run_checker()
        self.assertEqual(rc, 0, out)

    def test_unparenthesized_note_fails_closed(self):
        self.doc.write_text(
            "<!-- tools:exec 备注 -->\n`jmsx_exec` `jmsx_pool_status`\n<!-- /tools:exec -->\n",
            encoding="utf-8",
        )
        rc, out = self.run_checker()
        self.assertEqual(rc, 1, out)
        self.assertIn("无法识别的工具表标记", out)

    def test_mismatched_open_close_names_fail_closed(self):
        self.doc.write_text(
            "<!-- tools:exec -->\n`jmsx_exec` `jmsx_pool_status`\n<!-- /tools:mgmt -->\n",
            encoding="utf-8",
        )
        rc, out = self.run_checker()
        self.assertEqual(rc, 1, out)
        self.assertIn("无法识别的工具表标记", out)

    def test_count_must_match_registry(self):
        self.doc.write_text(
            "<!-- tools:exec -->\n`jmsx_exec` `jmsx_pool_status`\n<!-- /tools:exec -->\n",
            encoding="utf-8",
        )
        rc, out = self.run_checker("--count", "18")
        self.assertEqual(rc, 1, out)
        self.assertIn("--count 18 与注册表实际工具数 2 不一致", out)

    def test_count_inside_block_must_match_registry(self):
        self.doc.write_text(
            "<!-- tools:exec -->\n共 18 个工具：`jmsx_exec` `jmsx_pool_status`\n<!-- /tools:exec -->\n",
            encoding="utf-8",
        )
        rc, out = self.run_checker("--count", "2")
        self.assertEqual(rc, 1, out)
        self.assertIn("口径「18 个工具」≠ 注册表 2", out)


if __name__ == "__main__":
    unittest.main()

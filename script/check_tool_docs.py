#!/usr/bin/env python3
"""工具表 ↔ 注册表 机械一致性守卫。

加一个工具的实录：代码 1 处注册，文档要同步改 6 处（AGENTS 工具数口径×4、
README 工具表与目录树、skills 工具表与示例）——全靠手工，漏一处就是漂，
漂了的文档会教错下一个 agent。这道守卫把「文档里声明的工具集合」钉在
「注册表的实际集合」上：名字缺失/多余都红。

用法（在工具仓根目录，如 jumpserver-exec）：

    python3 ../jumpserver-kit/script/check_tool_docs.py \
        --policy internal/service/policy/policy.go \
        --count 19 \
        --docs AGENTS.md README.md skills/

机制：

  - 注册表口径：--policy 指到的 Go 文件里的键集合（policy 是工具目录的
    风险侧权威，policy_test 钉的就是它；也可指向 swagger 生成物等）。
    键抽取的正则与 Go map 字面量形状绑定（"tool_name": {），改形状要同步。
  - 文档侧：显式标记块框住要核对的段落，守卫只核块内集合，散文不动：

        <!-- tools:exec -->
        ...（表格、示例、目录树，凡块内出现的 tool name 都算声明）...
        <!-- /tools:exec -->

    标记后允许跟一段括号说明（全角或半角），例如：

        <!-- tools:exec（机械守卫核对本块工具集合与注册表一致） -->

    ⚠️ 无法识别的 tools 标记（例如没加括号的说明、开闭块名不一致）**报错**，
    不静默跳过 —— 曾经因为正则不认括号说明，README 整块被跳过还报绿。
  - 给了 --count 时，先核它与注册表实际工具数一致，再核块内的「N 个工具」。

退出码 0 = 一致；1 = 有漂移（打印每个缺失/多余与文件位置）。
"""
import argparse
import os
import re
import sys
from pathlib import Path

# 开闭标记都允许带一段括号说明；闭块名用 \1 钉住与开块同名，
# 防止 <!-- tools:exec --> 跨到 <!-- /tools:mgmt --> 把中间全文吞成一个块。
BLOCK_RE = re.compile(
    r"<!--\s*tools:([a-z-]+)(?:\s*[（(][^）)]*[）)])?\s*-->"
    r"(.*?)"
    r"<!--\s*/tools:\1(?:\s*[（(][^）)]*[）)])?\s*-->",
    re.S,
)
# 任何长得像 tools 标记的注释都要有着落：没被 BLOCK_RE 吃掉的就是写坏了的标记。
MARKER_RE = re.compile(r"<!--[^>]*?/?tools:[^>]*?-->", re.S)


def registry_names(policy_path, prefix):
    """从 Go 文件抽注册表键集合（形状绑定：`"name": {`）。"""
    body = Path(policy_path).read_text(encoding="utf-8")
    names = set(re.findall(r'"(%s[a-z0-9_]+)"\s*:\s*\{' % re.escape(prefix), body))
    return names


def doc_blocks(docs_roots):
    """收集所有标记块：返回 ([(file, plane, block_body)], [无法识别的标记...])。"""
    blocks = []
    bad_markers = []
    for root in docs_roots:
        if os.path.isfile(root):
            files = [root]
        else:
            files = []
            for base, _, names in os.walk(root):
                files += [os.path.join(base, n) for n in names
                          if n.endswith((".md", ".txt"))]
        for f in sorted(files):
            text = Path(f).read_text(encoding="utf-8", errors="replace")
            spans = []
            for m in BLOCK_RE.finditer(text):
                blocks.append((f, m.group(1), m.group(2)))
                spans.append(m.span())
            for mm in MARKER_RE.finditer(text):
                if not any(start <= mm.start() < end for start, end in spans):
                    bad_markers.append(
                        f"{f}: 无法识别的工具表标记 {mm.group(0)!r}"
                        "（说明须放括号内，且开闭块名一致，如 <!-- tools:exec（备注） --> ... <!-- /tools:exec -->）"
                    )
    return blocks, bad_markers


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--policy", required=True,
                    help="注册表来源 Go 文件（相对工具仓根）")
    ap.add_argument("--prefix", default="jms",
                    help="工具名前缀（默认 jms）")
    ap.add_argument("--count", type=int, default=None,
                    help="工具数口径；给定时先核它与注册表实际数量一致，再核块内的「N 个工具」")
    ap.add_argument("docs", nargs="+", help="要核对的文档文件或目录")
    args = ap.parse_args()

    names = registry_names(args.policy, args.prefix)
    if not names:
        sys.exit(f"❌ 注册表抽取为空（{args.policy}）——形状绑定漂了，先修脚本。")

    problems = []
    if args.count is not None and args.count != len(names):
        problems.append(
            f"--count {args.count} 与注册表实际工具数 {len(names)} 不一致"
            "（CI 传参本身已漂移）"
        )

    blocks, bad_markers = doc_blocks(args.docs)
    problems.extend(bad_markers)
    if not blocks:
        problems.append("没有任何 <!-- tools:* --> 标记块——文档还没接线，"
                        "在 AGENTS/README/skills 的工具表段落加上标记块。")
    for f, plane, body in blocks:
        seen = set(re.findall(r"\b(%s[a-z0-9_]+)\b" % re.escape(args.prefix), body))
        missing = sorted(names - seen)
        extra = sorted(seen - names)
        for n in missing:
            problems.append(f"{f} [tools:{plane}]: 工具 {n} 在注册表里，标记块没提")
        for n in extra:
            problems.append(f"{f} [tools:{plane}]: 工具 {n} 在标记块里，注册表没有")
        if args.count is not None:
            for m in re.finditer(r"(\d+)\s*个工具", body):
                if int(m.group(1)) != args.count:
                    problems.append(
                        f"{f} [tools:{plane}]: 口径「{m.group(1)} 个工具」≠ 注册表 {len(names)}"
                    )

    if problems:
        print(f"❌ 工具表漂移（{len(problems)} 处）：")
        for p in problems:
            print("  - " + p)
        sys.exit(1)
    print(f"✓ 工具表一致：{len(names)} 个工具 × {len(blocks)} 个标记块"
          + (f"，口径 {args.count}" if args.count is not None else ""))


if __name__ == "__main__":
    main()

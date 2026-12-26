#!/usr/bin/env python3
"""变异测试：明文凭据那条守卫是不是真的会红。

为什么它在仓里：一条「看起来在管」的守卫，如果没人证明它会红，那它就是
一句安慰话。本仓的历史里真的躺过一枚堡垒机管理员的令牌（发布脚本与 e2e
测试里都有），它是被人**手工翻历史**才发现的 —— 构建、抓包、审计都没
报 ⇒ 那条守卫当时根本不存在。

⚠️ 这条守卫是**新加**的，所以它也得自证会红。

用法（在底座仓根目录）：

    python3 script/mutate-credential-guard.py       # 跑全部变异
    python3 script/mutate-credential-guard.py -v    # 顺带打印每个变异做了什么

工作集（哪些仓参与这一轮）：

    JMS_SIBLING_ROOTS=/path/to/jumpserver-mgmt:/path/to/jumpserver-exec

没有这个环境变量时用同级目录约定（见 script/workset.py）。

⚠️ **为什么用整仓副本**（而不是 overlay）：这条守卫**在运行时扫源码树**
⇒ overlay 只影响编译器、看不见运行时的读盘 ⇒ 用 overlay 注入的源码树
变异**根本不会落地** ⇒ 每一条都会「仍绿」⇒ 报告会说「守卫全是假的」而
真相是「它压根没扫到变异」。

⚠️ **变异落在服务仓里**：守卫的**体**在底座（pkg/arch），而**入口**在两个
服务仓的 internal/arch/ 里 ⇒ 「实现只有一份、两个入口都接上了它」这件事，
只能靠「改服务仓的工作树 ⇒ 服务仓那条守卫变红」来证明。

⚠️ 本脚本源码里**不许出现**连续的长十六进制串：底座自己那条守卫会扫
kit 仓的工作树 ⇒ 一枚写在脚本里的「假凭据」也会被它当成泄漏。⇒ 这里的
凭据是**拼**出来的。
"""
import filecmp
import os
import shutil
import subprocess
import sys

# 同仓的另一个脚本：工作集的定义。
# ⚠️ 与守卫是同一套约定，别另造一份 —— 一份拷贝会漂，而漂了的那份决定
# 报告对着的是哪一份代码。
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import workset

# ⚠️ realpath, NOT abspath: macOS 的 /tmp 是 /private/tmp 的符号链接，
# 而路径对不上时 go 命令会**默默地**按错误的路径找包。
OUT = os.path.realpath("/tmp/jms-mutants-credential")

ROOTS = workset.roots(__file__)

# 副本里三个仓**保持原来的目录名**并排放在 OUT/ws/ 下 ⇒ 守卫的同级目录
# 约定在副本里照样成立。
WS = os.path.join(OUT, "ws")
COPY_ROOTS = [os.path.join(WS, os.path.basename(r)) for r in ROOTS]
COPY_SIBLING_ENV = ":".join(COPY_ROOTS)

MGMT = "jumpserver-mgmt"
EXEC = "jumpserver-exec"
KIT = "jumpserver-kit"

# The guard: one name, three entry points (the kit itself and the two
# services).
GUARD = "TestThePlaintextCredentialsAreNotInTheRepository"

# A credential-shaped value, assembled so that this script holds no
# forty-hex literal of its own.
#
# ⚠️ It is NOT a real credential: it is the same shape, so the guard has
# to treat it as one.
LEAK = "a1b2c3d4" * 5

# A credential-shaped value that is NOT hex (base64), assembled so that this
# script holds no such literal of its own.
B64 = "EMrb0obFo0sJqh6KjNz9WThsO9gh4P1Lrk0" + "/1SgcXno="


def repo_by_name(name):
    """按仓名找到**副本**里那个仓。

    ⚠️ 副本，不是真仓：变异写在副本里 ⇒ 测试必须跑在副本上 ⇒ 跑在真仓上
    看到的永远是**未变异**的代码 ⇒ 每条变异都会「仍绿」。
    """
    for r in ROOTS:
        if os.path.basename(r) == name:
            return os.path.join(WS, os.path.basename(r))
    if name == KIT:
        # CI 把底座 checkout 到 kit/（目录名不是仓名）⇒ 底座就是**本仓**，
        # 按脚本自己的位置认，不靠目录名（2026-11-06 CI 首跑实测）。
        own = workset.own_root(__file__)
        return os.path.join(WS, os.path.basename(own))
    raise SystemExit("⚠️  工作集里没有 %s 这个仓（工作集：%s）" % (name, ", ".join(ROOTS)))


def make_copy():
    """Copy every repository of the working set into OUT/ws — the real ones
    are never touched."""
    if os.path.exists(WS):
        shutil.rmtree(WS)
    os.makedirs(WS)
    for src, dst in zip(ROOTS, COPY_ROOTS):
        shutil.copytree(src, dst,
                        ignore=shutil.ignore_patterns(".git", "__pycache__", "node_modules"))

    # ⚠️ go.work 不入库：CI 的三个 checkout 之间没有工作区关系，服务副本
    #   会经 go.mod require 从**代理解析 kit**——对 kit 副本源码的 overlay
    #   变异根本到不了编译里（2026-11-06 实测：「词表」变异本地红、CI 绿；
    #   本地每个服务仓有一份不入库的 go.work 才被 copytree 一起带进副本）。
    #   副本必须自己接成工作区：WS/go.work 兜底（副本自带 go.work 时以离
    #   构建目录更近的那份为准，两者等价）。
    with open(os.path.join(WS, "go.work"), "w") as f:
        f.write("go 1.26.0\n\nuse (\n")
        for r in COPY_ROOTS:
            f.write("\t./" + os.path.basename(r) + "\n")
        f.write(")\n")
    # 工作区把三仓的 require 并成一张 MVS 图 ⇒ go.work.sum 必须盖住全集，
    # 否则副本里的离线构建（GOPROXY=off）在底座抬了地板的版本上编译失败
    # （2026-11-07 实录：guardx v0.23/oekit v0.37 让 version-guard 的 canary
    # 编译失败、整轮数字作废）。
    subprocess.run(["go", "work", "sync"], cwd=WS, check=True)
    # ⚠️ go work sync 会把工作区并集构建清单**写回各成员的 go.mod**（它的
    # 本职）⇒ 副本的 go.mod/go.sum 与真仓不再逐字节相同 ⇒ 收尾的「真仓未被
    # 触碰」逐字节核对误报。构建清单的信息已经落在 go.work.sum 与 module
    # cache 里，测试又是 -mod=readonly 跑的 ⇒ 把副本的 go.mod/go.sum 按真仓
    # 原样恢复，两边都满足。
    for src, dst in zip(ROOTS, COPY_ROOTS):
        for name in ("go.mod", "go.sum", "go.work", "go.work.sum"):
            a = os.path.join(src, name)
            b = os.path.join(dst, name)
            if os.path.exists(a):
                shutil.copy2(a, b)
            elif os.path.exists(b):
                os.remove(b)


def write_in(repo, relpath, content):
    """在**副本**里写一个文件，返回它的绝对路径。"""
    p = os.path.join(repo_by_name(repo), relpath)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(content)
    return p


def clean_in(repo, relpath):
    """删掉副本里那个文件（上一条变异留下的）。"""
    p = os.path.join(repo_by_name(repo), relpath)
    if os.path.exists(p):
        os.remove(p)


# The mutations: each one breaks ONE rule, and the guard has to go red.
#
# (名字, 仓, {相对路径: 内容}, 期望)
M = []


def mut(name, repo, files, expect="red"):
    M.append((name, repo, files, expect))


# M1 「发布脚本里写死了令牌」：这正是本仓历史上真实发生过的事 —— 令牌被
# 写进当时的发布脚本（script/publish-mcp.py；发布逻辑现已并入二进制的
# `runtime publish` 子命令，那份脚本不在了），然后一个 push 就把它公开了。
mut("发布脚本里写死了令牌", MGMT, {
    "script/leaked.py":
        "# a credential typed into a file\n"
        "JUMPSERVER_TOKEN = \"" + LEAK + "\"\n",
})

# M2 同一条规则在执行面那边也要有人守：底座的体是**一份**，两个入口都得
# 接上它 ⇒ 改执行面的工作树，执行面那条守卫必须红。
mut("执行面的脚本里写死了令牌", EXEC, {
    "script/leaked.py":
        "# a credential typed into a file\n"
        "JUMPSERVER_TOKEN = \"" + LEAK + "\"\n",
})

# M3 「私钥块」：私钥不进仓，形状本身就说明了一切，不需要语境。
mut("仓里躺着一个私钥块", MGMT, {
    "deploy/leaked.pem":
        # jms:allow-credential
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEpAIBAAKCAQEA\n"
        "-----END RSA PRIVATE KEY-----\n",
})

# M4 底座自己也守着：kit 仓的工作树同样不许有明文凭据。
mut("底座仓里写死了令牌", KIT, {
    "script/leaked.py":
        "# a credential typed into a file\n"
        "JUMPSERVER_TOKEN = \"" + LEAK + "\"\n",
})

# M5 边界（登记在案，必须仍然绿）：**形状**像凭据但**语境**不是 —— 一枚
# commit SHA 与一个 digest 都不是凭据。⚠️ 这一条钉住的是「判据没有把
# 整个仓库的哈希都当成凭据」：守卫一旦收紧成「看见长十六进制就报」，
# .github/workflows/ 里的每一个 pin 都会把它叫醒。
mut("边界：一枚 commit SHA（仍然绿）", MGMT, {
    ".github/workflows/pin.yml":
        "jobs:\n"
        "  build:\n"
        "    steps:\n"
        "      - uses: actions/checkout@" + LEAK + " # v7\n",
}, expect="green")

# M6 边界（仍然绿）：键名不是凭据 ⇒ 值再长也不是凭据。
mut("边界：非凭据键下的长摘要（仍然绿）", MGMT, {
    "docs/digest.md":
        "digest: " + LEAK + "\n",
}, expect="green")

# M7 边界（仍然绿）：**文件里没有**那个值，就不是这个守卫的事 —— 值是运行
# 时拼起来的，静态读树看不见它。
mut("边界：值是运行时拼起来的（仍然绿）", MGMT, {
    "script/assembled.py":
        "value = \"" + LEAK[:20] + "\" + \"" + LEAK[20:] + "\"\n",
}, expect="green")

# M8 「事故原形之一：缩写键名」。真实泄漏在 e2e 测试里写的是 TOK = "…" ⇒
# 共享词表不认识这个缩写 ⇒ 只认共享词表的守卫会**看不见事故本身**。
mut("事故原形：缩写键名 TOK", MGMT, {
    "e2e_test.py":
        "TOK = \"" + LEAK + "\"\n",
})

# M9 「事故原形之二：位置参数」。真实泄漏在发布脚本里是
# env.setdefault("JUMPSERVER_TOKEN", "…") ⇒ 键与值之间是**逗号**，不是
# 冒号或等号 ⇒ 只认「键=值」的守卫会看不见它。
mut("事故原形：位置参数", MGMT, {
    "script/publish.py":
        "    env.setdefault(\"JUMPSERVER_TOKEN\", \"" + LEAK + "\")\n",
})

# M10 「事故原形之三：shell 默认值」。真实泄漏在 shell 脚本里是
# JUMPSERVER_TOKEN="$JUMPSERVER_TOKEN:-…}" ⇒ 值躲在花括号与 ":-" 后面。
mut("事故原形：shell 默认值", MGMT, {
    "script/verify.sh":
        "JUMPSERVER_TOKEN=\"$JUMPSERVER_TOKEN:-" + LEAK + "}\"\n",
})

# M11 「JSON 成员」：JSON 里键与冒号之间隔着一个闭引号 ⇒ 不容忍它的
# 规则看不见整个 JSON 形态。
mut("JSON 成员里的凭据", MGMT, {
    "config.json":
        "{\"token\": \"" + LEAK + "\"}\n",
})

# M12 「不是十六进制的凭据」：base64 形态的密钥（GitHub PAT / AWS secret
# 那一类）不是十六进制 ⇒ 只认 hex 的规则看不见它们。
mut("非十六进制的凭据（base64）", MGMT, {
    "script/deploy.py":
        "secret = \"" + B64 + "\"\n",
})

# M13 「点文件」：.env.secrets 这类点开头的文件只有靠「点文件一律读」
# 才会被读进来（.env 单独在名单里，.env.secrets 不在任何名单里）⇒
# 删掉那条分支，这个变异就仍绿。
mut("点文件里的凭据（.env.secrets）", MGMT, {
    ".env.secrets":
        "JUMPSERVER_TOKEN = \"" + LEAK + "\"\n",
})

# M14 「事故原形之三的独占形态：单横线默认值」。⚠️ 夹具用 "${VAR-…}"
# 不用 "${VAR:-…}"：「:-」那个形态键值规则也会偶然命中 ⇒ 删掉默认值
# 规则它照样红 ⇒ 钉不住。单横线只有默认值规则看得见。
mut("事故原形：shell 单横线默认值", MGMT, {
    "script/verify.sh":
        "JUMPSERVER_TOKEN=\"${JUMPSERVER_TOKEN-" + LEAK + "}\"\n",
})

# M15 「提到标记的散文不是标记」：文档里讲解豁免标记的那一行不得豁免
# 任何东西 ⇒ 它下面那行凭据必须仍然红（钉住标记锚定，别退回 Contains）。
mut("散文提到豁免标记（仍须红）", MGMT, {
    "docs/marker.md":
        "the marker is called jms:allow-credential\n"
        "TOK = \"" + LEAK + "\"\n",
})

# M16 「Go 短声明」：token := "…" ⇒ 分隔符表少了「:=」这一行就整行看不见。
# ⚠️ 夹具路径别叫 main.go：mgmt/exec 仓根**真有** main.go ⇒ 会覆盖副本里
# 的真文件、清理时又删掉它 ⇒ 收尾核对会误报「真仓被改」。
mut("Go 短声明里的凭据", MGMT, {
    "mutant/leaked.go":
        "package main\n\nfunc main() {\n\ttoken := \"" + LEAK + "\"\n\t_ = token\n}\n",
})

# M17 「URL 内嵌凭据」：db://deploy:<…>@host —— 这个形态没有键名（deploy
# 是用户名）⇒ 只认键名的规则看不见它。
mut("URL 内嵌的凭据", MGMT, {
    "conf/db.py":
        "dsn = \"db://deploy:" + LEAK + "@db.internal\"\n",
})

# M18 「没有白名单后缀的私钥文件」：~/.ssh/id_rsa 那一类 —— PEM 头规则
# 认得出它，但文件得先被读进来（无后缀 + PEM 头嗅探）。
mut("无后缀文件里的私钥（id_rsa）", MGMT, {
    "deploy/id_rsa":
        # jms:allow-credential
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEpAIBAAKCAQEA\n"
        "-----END RSA PRIVATE KEY-----\n",
})

# M19 「Go 反引号原始字符串」：const token = `…` ⇒ 值的可选引号类少了
# 反引号，这一行就看不见。（反引号写成 \x60：本脚本自己不许带它。）
mut("反引号原始字符串里的凭据", MGMT, {
    "mutant/leaked.go":
        "package main\n\nconst token = \x60" + LEAK + "\x60\n",
})

# M20 「空白分隔」：.netrc 的 machine … password <…> ⇒ 键与值之间只有空格。
mut(".netrc 里空白分隔的凭据", MGMT, {
    ".netrc":
        "machine db.internal login deploy password " + LEAK + "\n",
})

# M21 「已知名字的变体」：Dockerfile.prod ⇒ 白名单只认精确名与后缀，
# 变体名要有前缀变体规则才被读进来。
mut("变体名文件里的凭据（Dockerfile.prod）", MGMT, {
    "deploy/Dockerfile.prod":
        "FROM x\nENV JUMPSERVER_TOKEN=" + LEAK + "\n",
})

# M22 「查询串参数」：?token=<JWT> ⇒ 键值规则看不见 URL（scheme:value
# 把整条放走），JWT 还带点。⚠️ 第一段刻意短且全小写 ⇒ 键值规则的值
# 形态（截到第一个点、要 16 位）不认它 ⇒ 只有查询串规则能命中 ⇒
# 这条钉的就是那条规则。
JWT = ("eyj" + "." + "abcdefghijklmnopqrstuvwx" + "." +
       "ABCDEFGHIJKLMNOPQRSTUVWX0123456789abcd")
mut("查询串里的 JWT", MGMT, {
    "docs/url.md":
        "url = \"https://host/api?token=" + JWT + "&a=1\"\n",
})

# M23 边界（仍然绿）：文档里的 URL —— https://user:password@host 是「讲
# URL 怎么写」，不是泄漏：password 是个词，不是不透明值。
mut("边界：文档里的 URL（仍然绿）", MGMT, {
    "docs/uri.md":
        "connect with https://user:password@host/db\n",
}, expect="green")

# M24 「裸标记行不是标记」：文档里「可用标记」清单那一行（标记独占一行、
# 没有注释前缀）不得豁免下一行 ⇒ 下一行的凭据必须仍然红。
mut("裸标记行豁免了下一行（仍须红）", MGMT, {
    "docs/markers.md":
        "jms:allow-credential\n"
        "TOK = \"" + LEAK + "\"\n",
})

def run_one(name, repo, files, expect, verbose):
    """Run one mutation. Returns "red", "green" or "build-failed"."""
    for rel in files:
        clean_in(repo, rel)
    for rel, content in files.items():
        write_in(repo, rel, content)
    repo_dir = repo_by_name(repo)
    cmd = ["go", "test", "-v", "./internal/arch/", "-run", "^" + GUARD + "$"]
    try:
        p = subprocess.run(
            cmd, cwd=repo_dir, capture_output=True, text=True,
            env={**os.environ, "GOFLAGS": "-mod=readonly", "GOPROXY": "off",
                 "PWD": repo_dir, "JMS_SIBLING_ROOTS": COPY_SIBLING_ENV})
    finally:
        for rel in files:
            clean_in(repo, rel)
    out = p.stdout + p.stderr
    # ⚠️ The test has to have RUN. A -run pattern that matches nothing exits 0 —
    # and "nothing ran, so it is green" is exactly how a mutation sweep lies.
    ran = ("--- PASS: " + GUARD) in out or ("--- FAIL: " + GUARD) in out
    if not ran:
        if "build failed" in out or "[setup failed]" in out or "cannot use" in out:
            if verbose:
                print("🧱 %s: 编译失败（编译器逮住了改动，测试没跑到 —— 不算守卫立功）" % name)
            return "build-failed"
        print("⚠️  %s: 测试**没跑**（internal/arch/ 里没有 %s）—— 这个变异不算数" % (name, GUARD))
        return "green"
    red = p.returncode != 0
    if verbose:
        if expect == "red":
            print(("✅" if red else "❌") + " %s: %s %s"
                  % (name, GUARD, "变红" if red else "仍绿 —— 守卫是假的"))
        else:
            print(("✔️" if not red else "⬆️") + " %s: %s %s"
                  % (name, GUARD, "仍绿（边界没变）" if not red else "变红了 ⇒ 边界收紧了（或坏了）"))
    return "red" if red else "green"


def main():
    verbose = "-v" in sys.argv
    make_copy()
    # ⚠️ canary：先跑一条**必须变红**的。它不红 ⇒ 副本没生效 / 测试没跑到 ⇒
    # 后面每一条都会「仍绿」⇒ 报告会说「守卫全是假的」而真相是「什么都没跑」。
    canary = M[0]
    print("先跑 canary：")
    outcome = run_one(canary[0], canary[1], canary[2], canary[3], True)
    if outcome != "red":
        print("⚠️  canary 没变红 ⇒ 这一轮的数字不算数（副本或测试没生效）")
        return 1
    print()
    survivors = []
    build_failed = []
    for name, repo, files, expect in M:
        outcome = run_one(name, repo, files, expect, verbose)
        if outcome == "green" and expect == "red":
            survivors.append(name)
        elif outcome == "build-failed":
            build_failed.append(name)
        elif outcome == "red" and expect == "green":
            survivors.append(name)   # the boundary got tighter
    total = len(M)
    caught = total - len(survivors) - len(build_failed)
    print()
    print("%d/%d 个变异被**测试**杀掉" % (caught, total))
    if build_failed:
        print("另有 %d/%d 个变异编译失败（编译器逮住，测试没跑到 —— 不算守卫立功）："
              % (len(build_failed), total))
        for n in build_failed:
            print("   -", n)
    if survivors:
        print()
        print("❌ 这些变异**仍绿** —— 守卫是假的：")
        for n in survivors:
            print("   -", n)
    # ⚠️ 真仓一个字节都没碰：逐字节核对。
    dirty = []
    for src, dst in zip(ROOTS, COPY_ROOTS):
        for dirpath, dirnames, filenames in os.walk(src):
            dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__")]
            for fn in filenames:
                a = os.path.join(dirpath, fn)
                b = os.path.join(dst, os.path.relpath(a, src))
                if not os.path.exists(b) or not filecmp.cmp(a, b, shallow=False):
                    dirty.append(os.path.relpath(a, src))
    if dirty:
        print()
        print("⚠️  真仓被改了（%d 个文件）—— 这一轮的数字不算数：" % len(dirty))
        for d in dirty[:20]:
            print("   -", d)
        return 1
    print()
    print("🔍 真仓未被触碰：%d 个仓逐字节未变（变异全在 %s 里）" % (len(ROOTS), WS))
    return 1 if survivors else 0


if __name__ == "__main__":
    sys.exit(main())

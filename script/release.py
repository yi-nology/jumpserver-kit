#!/usr/bin/env python3
"""发版链编排：把「改源码 ≠ 生效」那条长链固化成一条命令。

用法（在任意一个仓根目录跑都行，脚本自己按同级目录约定找齐三仓）：

    # 发底座：commit 已在树上 ⇒ 打 tag 推远端
    python3 ../jumpserver-kit/script/release.py kit v0.8.1

    # 发服务：可选 --kit 先把 require 抬到已发布的底座版本
    python3 ../jumpserver-kit/script/release.py exec 0.12.0 --kit v0.8.1
    python3 ../jumpserver-kit/script/release.py mgmt 0.12.0 --kit v0.8.1

    # 只看步骤不动手：
    python3 ../jumpserver-kit/script/release.py exec 0.12.0 --dry

为什么它在仓里（而不是继续靠 memory 里的清单）：这条链有 20+ 步，顺序错一步
就假红——「先 build 再打 tag」会被版本守卫拦、「go mod download 不带
GOWORK=off」会被 go.work 静默跳过、「publish 完不改 mcp.json」会让真调
永远打在旧二进制上（连接文件指向稳定指针 current 之后，这一步只需要做一次）。
每一步的坑都是真踩过的；踩过的坑应该变成代码，不是变成下一次还会再踩的记忆。

链的形状（服务仓；底座 = 预检 → CHANGELOG 切段 → tag → push）：
    1.  预检：工作树干净、在 main、tag 不存在
    2.  CHANGELOG 切段：[Unreleased] 的非空小节 → [X.Y.Z] - 今天
        （本来就空则跳过，不动文件、不产生空提交；kit 链切段后有改动
        会收进一个独立提交再打 tag）
    3.  [--kit] 抬 require → GOWORK=off 补 go.sum → 同步 restore 清单
    4.  抬 main.go 的 Version 常量
    5.  重生成 swagger（版本进了 OpenAPI，守卫逐字节比对）
    6.  commit（把 3-5 的改动收进一个提交）
    7.  tag —— 顺序是刻意的：**先 tag 再 build**（版本守卫拿
        git describe --exact-match 比对，build 时 HEAD 上必须有 tag）
    8.  build.sh（编译 + 全量测试含 -race；绿之前什么都不往外推）
    9.  **push 前自检**：--doctor（真 koko 登录；--no-doctor 可跳；--dry 跳过 ——
        它要真登录堡垒机，而 --dry 是「只看步骤」）+
        本地 bin 冒烟（tools/list + dry_run 探针）——这两步失败时 tag
        还只在本地，撤掉重发即可；推上远端才发现冒烟红就收不回了
        （0.12.0 首发的实录）
    10. push main + tag（网络抖动是这条链的日常：3 次退避重试，
        只对传输类失败重试，远端拒绝直接停）
    11. runtime publish（二进制自己的子命令，`--json` 交回结论）：拷进新时间戳
        目录（不覆盖旧二进制）、启动自检、把 <运行时根>/current 软链换靶到新目录、
        清理没人指向的旧副本
    12. ~/.minimax/mcp.json：同一个子命令顺手把跟随本服务的条目（正主、已指着
        current 的、与正主指着同一目录的 —— 如 jms-exec-1060）指到新版本；能迁
        就迁到 current ⇒ 以后每次发版都不再改这个文件。指着别的时间戳目录的条目
        是钉版，不动。⚠️ current 没真的指到新目录时不迁（条目指时间戳路径），
        绝不指死路径 —— 这条核实在 Go 里，脚本只读它的结论。
        （发布与迁移的**逻辑只有一份**，在二进制里；这个脚本是编排，不是实现。）
        ⚠️ 子命令的非零退出分两种：`ok=true` + `repoint_error` = 新版已发布、
        只是连接文件没迁成 ⇒ 链**继续走**，末尾点名要手工改什么；其余（ok=false、
        用法错误、发布本身失败）才停 —— 那时 current 还指着上一版，谁都没被指坏。
    13. JSON-RPC 冒烟（经连接文件真正启动的那条路径）：tools/list 数工具 +
        exec 多验一次 dry_run（环境变量从 mcp.json 该 server 的 env 块继承——
        脚本不碰凭据，只复用配置里已有的）

⚠️ 冒烟通过 ≠ 生效：MCP 工具目录是客户端启动时缓存的，**要重启会话**。
脚本最后会把这句话再打印一遍。
"""
import datetime
import json
import os
import re
import subprocess
import sys
import time

# ---- 工作集 -----------------------------------------------------------------

HERE = os.path.dirname(os.path.realpath(__file__))
KIT = os.path.realpath(os.path.join(HERE, ".."))
WORKSET = os.path.dirname(KIT)  # 三仓同级
EXEC = os.path.join(WORKSET, "jumpserver-exec")
MGMT = os.path.join(WORKSET, "jumpserver-mgmt")

REPOS = {
    "kit": KIT,
    "exec": EXEC,
    "mgmt": MGMT,
}

# MCP 配置名 ≠ 仓名（这套名字是当初配置时定的，改配置的代价大于记一张表）。
MCP_JSON = os.path.expanduser("~/.minimax/mcp.json")
MCP_SERVER_NAME = {"exec": "jms-exec", "mgmt": "jumpserver"}

# 工具数钉值（policy 守卫的对外口径；改了工具就要来这里对齐）。
# ⚠️ exec 是 **19**（带 REST 凭据的实例，如 jms-exec）/ **18**（无 REST 凭据的
#    实例，如 jms-exec-1060 —— jmsx_inventory 是条件工具）。发版链冒烟走的是
#    mcp.json 里 `jms-exec` 那一块的 env（带凭据）⇒ 对得上的数是 19。
TOOL_COUNT = {"exec": 19, "mgmt": 102}

# 冒烟时 exec 的 dry_run 探针：必判 READ（危险分类回归的第一个信号）。
SMOKE_PROBE = {"asset": "smoke-probe", "command": "df -h", "dry_run": True}

DRY = "--dry" in sys.argv


# ---- 小工具 -----------------------------------------------------------------

def run(cmd, cwd=None, env=None, capture=True):
    """跑一条命令；--dry 模式下只打印。失败抛异常（链就此停住）。"""
    shown = " ".join(cmd) if isinstance(cmd, list) else cmd
    where = f"  [{os.path.relpath(cwd, WORKSET)}]" if cwd else ""
    print(f"  $ {shown}{where}")
    if DRY:
        return ""
    p = subprocess.run(cmd, cwd=cwd, env=env, text=True,
                       capture_output=capture)
    if p.returncode != 0:
        out = (p.stdout or "") + (p.stderr or "")
        raise SystemExit(f"❌ 命令失败（exit {p.returncode}），链在此停住：\n{out[-2000:]}")
    return p.stdout or ""


def git(repo, *args):
    return run(["git", *args], cwd=repo)


def replace_once(path, pattern, repl, what):
    """正则替换**一处**；零处或多处都拒动（锚点漂移宁可停住也不瞎改）。"""
    body = open(path, encoding="utf-8").read()
    new, n = re.subn(pattern, repl, body)
    if n != 1:
        raise SystemExit(f"❌ {what}: 模式命中 {n} 处（期望 1 处），锚点漂移，停住。")
    if not DRY:
        open(path, "w", encoding="utf-8").write(new)


_STEP = [0]


def step(title):
    _STEP[0] += 1
    print(f"\n── 步骤 {_STEP[0]} · {title} " + "─" * max(4, 60 - len(title)))


def tree_dirty(repo):
    out = subprocess.run(["git", "status", "--porcelain"],
                         cwd=repo, capture_output=True, text=True).stdout
    return [l for l in out.splitlines() if l.strip()]


# ---- 各步骤 -----------------------------------------------------------------

def preflight(repo, version):
    step("预检：干净树 / main / tag 不存在")
    dirty = tree_dirty(repo)
    if dirty:
        raise SystemExit(f"❌ 工作树不干净（{len(dirty)} 处）。发版从一个干净的提交开始：\n"
                         + "\n".join("   " + l for l in dirty[:10]))
    branch = subprocess.run(["git", "branch", "--show-current"], cwd=repo,
                            capture_output=True, text=True).stdout.strip()
    if branch != "main":
        raise SystemExit(f"❌ 不在 main 上（在 {branch!r}）。发版只从 main 发。")
    tag = "v" + version if not version.startswith("v") else version
    exists = subprocess.run(["git", "rev-parse", "--verify", "--quiet", tag],
                            cwd=repo).returncode == 0
    if exists:
        raise SystemExit(f"❌ tag {tag} 已存在。要重打先手动删（git tag -d {tag}），别覆盖。")
    print(f"  ✓ 树干净、在 main、{tag} 未占用")


def bump_kit_require(repo, kit_version):
    """抬 require → 补 go.sum → 同步 restore 清单（三方一致守卫盯着）。"""
    step(f"抬底座 require 到 {kit_version}（go.mod / go.sum / restore 清单）")
    replace_once(os.path.join(repo, "go.mod"),
                 r"(github\.com/yi-nology/jumpserver-kit\s+)v\d+\.\d+\.\d+",
                 rf"\g<1>{kit_version}", "go.mod 的 kit require")
    run(["go", "mod", "download", "github.com/yi-nology/jumpserver-kit"],
        cwd=repo, env={**os.environ, "GOWORK": "off"})
    # download 会静默半途（goproxy 流错误实录）⇒ 立刻校验内容哈希真的
    # 落了盘，把发现点从发版中段（offline_build_check）提到抬 require 的
    # 当下——越早发现，重跑的成本越低。
    wanted = f"github.com/yi-nology/jumpserver-kit {kit_version} h1:"
    if wanted not in open(os.path.join(repo, "go.sum"), encoding="utf-8").read():
        raise SystemExit(f"❌ go.mod 要求 {kit_version} 但 go.sum 里没有它的 h1 内容哈希"
                         "（网络抖动静默半途？）——重跑本命令。")
    replace_once(os.path.join(repo, "script/restore-go-modcache.sh"),
                 r'github\.com/yi-nology/jumpserver-kit@v\d+\.\d+\.\d+',
                 f"github.com/yi-nology/jumpserver-kit@{kit_version}",
                 "restore 清单的 kit 版本")


def bump_version_constant(repo, version):
    step(f"抬 Version 常量到 {version}")
    replace_once(os.path.join(repo, "main.go"),
                 r'const Version = "[^"]+"',
                 f'const Version = "{version}"', "main.go 的 Version 常量")


def regen_openapi(repo):
    if not os.path.exists(os.path.join(repo, "script/gen-openapi.sh")):
        return
    step("重生成 swagger（版本进了 OpenAPI，守卫逐字节比对）")
    run(["./script/gen-openapi.sh"], cwd=repo)


def commit(repo, message):
    step("提交")
    git(repo, "add", "-A")
    # 重跑场景：前一轮停在 push 之后某步、改动已提交 ⇒ 这里无事可做，
    # 「nothing to commit」是就位不是失败——继续（tag/构建在后面照走）。
    p = subprocess.run(["git", "commit", "-m", message], cwd=repo,
                       capture_output=True, text=True)
    if p.returncode != 0 and "nothing to commit" not in (p.stdout + p.stderr):
        raise SystemExit(f"❌ git commit 失败：\n{(p.stdout + p.stderr)[-500:]}")
    print("  ✓ 提交就位" if p.returncode == 0 else "  ✓ 无新改动（前一轮已提交），继续")


def tag(repo, version):
    step(f"打 tag v{version} —— 先于 build：版本守卫要 HEAD 上有 tag")
    git(repo, "tag", "v" + version)


def build(repo):
    step("build.sh：编译 + 全量测试（绿之前不往外推任何东西）")
    run(["./script/build.sh"], cwd=repo, capture=False)


def cut_changelog(repo, version):
    """把 [Unreleased] 下的非空小节切进新版本段（Keep a Changelog 的纪律）。

    发版忘切 CHANGELOG 是每次都会再犯的手活（0.12.0 实录：exec 条目发完
    还躺在 Unreleased、mgmt 压根没记）——脚本做，比人记可靠。Unreleased
    本来就空 ⇒ 跳过（不动文件、不产生空提交）。
    """
    path = os.path.join(repo, "CHANGELOG.md")
    if not os.path.exists(path):
        print("  - 无 CHANGELOG.md，跳过切段")
        return
    body = open(path, encoding="utf-8").read()
    start = body.find("## [Unreleased]")
    if start < 0:
        print("  - 无 [Unreleased] 段，跳过切段")
        return
    nxt = body.find("\n## ", start + len("## [Unreleased]"))
    if nxt < 0:
        nxt = len(body)
    section = body[start:nxt]
    # 非空判定：除标题与空模板小节（### 变更 / ### 新增 / ### 修复 这类
    # 空壳行）之外还有内容，才算有东西可切。
    lines = [l for l in section.splitlines()
             if l.strip() and not l.startswith("## [Unreleased]")
             and not re.fullmatch(r"###\s*\S+", l.strip())]
    if not lines:
        print("  - [Unreleased] 已空，跳过切段")
        return
    # 切进新段的内容去掉「后面没有内容的 ### 小节」空壳——空壳属于
    # Unreleased 的模板形状，不属于发出去的版本段。
    kept, sect_lines = [], section[len("## [Unreleased]"):].splitlines()
    i = 0
    while i < len(sect_lines):
        l = sect_lines[i]
        if re.fullmatch(r"###\s+\S+", l.strip()):
            j = i + 1
            while j < len(sect_lines) and not sect_lines[j].strip():
                j += 1
            if j < len(sect_lines) and sect_lines[j].strip() \
                    and not sect_lines[j].strip().startswith("###"):
                kept.append(l)
            i = j
            continue
        kept.append(l)
        i += 1
    today = datetime.date.today().isoformat()
    # 新的 [Unreleased] 模板沿用**原有的小节标题**（顺序与名字都照抄）：
    # 写死「变更/新增/修复」三条会把仓里自己加的小节（exec 的「### 已知缺口」）
    # 悄悄删掉 —— 发一次版，模板就少一节，而没人看得见。
    headers = [l.strip()[4:].strip() for l in sect_lines
               if re.fullmatch(r"###\s+\S+", l.strip())]
    if not headers:
        headers = ["变更", "新增", "修复"]
    template = "## [Unreleased]\n\n" + "".join(f"### {h}\n\n" for h in headers)
    new_section = (
        template
        + f"## [{version}] - {today}\n"
        + "\n".join(kept).strip("\n")
        + "\n"
    )
    print(f"  切段：Unreleased 的 {len(lines)} 行内容 → [{version}] - {today}")
    if not DRY:
        open(path, "w", encoding="utf-8").write(
            body[:start] + new_section + body[nxt:].lstrip("\n"))


def push(repo, version):
    step("push main + tag（网络抖动是这个链的日常，包退避重试）")
    if DRY:
        # ⚠️ 这一步原先在 --dry 下也**真推**（它直接调 subprocess，没走 run()）：
        #    预演会把 main 推上远端，而 tag 还不存在 ⇒ 报
        #    「src refspec vX.Y.Z does not match any」—— 一个把「推了一半」说成
        #    「预演失败」的假红。预演不许动远端。
        print(f"  $ git push origin main v{version}  （--dry 不推）")
        return
    attempt, last = 1, None
    while attempt <= 3:
        p = subprocess.run(
            ["git", "push", "origin", "main", "v" + version], cwd=repo,
            capture_output=True, text=True)
        if p.returncode == 0:
            print(f"  ✓ push 成功" + ("（第 %d 次）" % attempt if attempt > 1 else ""))
            return
        last = (p.stdout or "") + (p.stderr or "")
        # 只对传输类失败重试：远端拒绝（非 fast-forward、保护分支）重试
        # 也一样拒，直接停。
        if "rejected" in last or "protected" in last:
            break
        print(f"  ✗ 第 {attempt} 次失败：{last.strip().splitlines()[-1] if last.strip() else '?'}")
        if attempt < 3:
            wait = 5 * attempt
            print(f"    {wait}s 后重试……")
            if not DRY:
                time.sleep(wait)
        attempt += 1
    raise SystemExit(f"❌ push 三次未过（或被远端拒绝），链在此停住：\n{last[-1500:]}")


def _parse_publish_json(stdout):
    """stdout 整体是**一个** JSON 对象才算；不是就返回 None（原因由调用方按状态说）。"""
    if not (stdout or "").strip():
        return None
    try:
        res = json.loads(stdout)
    except ValueError:
        return None
    return res if isinstance(res, dict) else None


def publish(repo, which):
    """发布走二进制自己的 `runtime publish --json`：拷进新时间戳目录、启动自检、
    current 换靶、清理没人指向的旧副本、把 mcp.json 的跟随条目迁过去。

    发布与迁移的**逻辑只有一份**（在 Go 里）；这里只读它的结论。
    人的进度行在 --json 模式下走 stderr ⇒ 原样转出来，stdout 只有那一个 JSON。

    ⚠️ 退出码非零有**两种截然不同**的状态，别说混：
      · `ok=true` 且带 `repoint_error`：新版已发布、current 已换靶，只是连接文件
        没迁成 —— 链**继续走**（冒烟走连接文件该指的那条路径），末尾点名要手工改什么；
      · 其余（`ok=false`、用法错误、发布本身失败）：新二进制没被指过去，链**停住**，
        此刻 current 还指着上一版 ⇒ 指着 current 的条目不受影响。
    """
    step("runtime publish（新时间戳目录，current 换靶，连接文件跟随条目迁移）")
    binary = os.path.join(repo, "bin", BIN_NAME[which])
    cmd = [binary, "runtime", "publish", "--json",
           "--repoint", MCP_JSON, "--server", MCP_SERVER_NAME[which]]
    if DRY:
        print(f"  $ {' '.join(cmd)}  （--dry 不发布、不改配置）")
        return {"ok": True, "binary": "<dry-run 占位>",
                "connection_path": "<dry-run 占位>"}
    import subprocess as sp
    p = sp.run(cmd, cwd=repo, capture_output=True, text=True)
    sys.stdout.write(p.stderr or "")
    res = _parse_publish_json(p.stdout)
    if p.returncode != 0:
        if res is not None and res.get("ok") and res.get("repoint_error"):
            via = res.get("connection_path") or "(见 runtime status)"
            print(f"\n  ⚠️ 新版已发布（current 已换靶），但连接文件没迁：{res['repoint_error']}")
            print(f"     ⇒ 已经指着 {via} 的条目重启会话即新版；")
            print("       其余跟随条目请手工把 command 改成它（`runtime status` 列出谁指着哪）。链继续走。")
            return res
        lines = ["❌ runtime publish 退出码 %d，链在此停住。" % p.returncode,
                 "   状态：tag 已推；连接文件**没有**指向新二进制（它没起来，或发布本身失败）；",
                 "        current 没换靶 ⇒ 指着 current 的条目重启会话仍是**上一版**，不受影响。"]
        if p.returncode == 2:
            lines.append("        退出码 2 是用法错误：旗标名对不上，多半是这份脚本与二进制的版本不一致。")
        lines += ["   续走：看下面的失败原因，修好以后 ./script/build.sh，再**单跑**发布这一步",
                  f"        {binary} runtime publish --json --repoint {MCP_JSON} --server {MCP_SERVER_NAME[which]}",
                  "        （tag 已在远端：不要重跑整条链、不要再打 tag），然后重启会话。",
                  (p.stderr or "")[-1500:]]
        raise SystemExit("\n".join(lines))
    # 结论缺任何一项都不往下走：后面两步（冒烟、汇报）全靠它们。
    if res is None:
        raise SystemExit("❌ runtime publish 的 --json 输出不是 JSON，停住：\n"
                         + ("（stdout 为空）" if not (p.stdout or "").strip()
                            else (p.stdout or "")[-500:]))
    if not res.get("ok"):
        raise SystemExit("❌ 子命令说新二进制没起来（ok=false），停住 —— 别把连接文件指向它：\n"
                         + json.dumps(res, ensure_ascii=False))
    for key in ("binary", "connection_path"):
        if not res.get(key):
            raise SystemExit(f"❌ 发布结论缺 {key}，停住：\n"
                             f"{json.dumps(res, ensure_ascii=False)}")
    return res


BIN_NAME = {"exec": "jumpserver-exec", "mgmt": "jumpserver-mgmt"}


def mcp_entry(server_name):
    """mcp.json 里该 server 的配置块（command/env 都在里面）。"""
    with open(MCP_JSON, encoding="utf-8") as f:
        cfg = json.load(f)

    def find(o):
        if isinstance(o, dict):
            if server_name in o and isinstance(o[server_name], dict) \
                    and "command" in o[server_name]:
                return o[server_name]
            for v in o.values():
                r = find(v)
                if r:
                    return r
        if isinstance(o, list):
            for v in o:
                r = find(v)
                if r:
                    return r
        return None

    entry = find(cfg)
    if entry is None:
        raise SystemExit(f"❌ {MCP_JSON} 里找不到 server {server_name!r}，停住（手工接线，别猜）。")
    return entry


def offline_build_check(repo, version):
    """push 前的离线构建核对：把工作区掩护拿掉（GOWORK=off + GOPROXY=off）。

    ⚠️ 为什么必须有这一步：本地开发用 go.work，依赖经工作区并集解析、
    module cache 又是热的——go.sum 缺 h1 内容哈希这类问题在本地**永远
    看不见**，CI 的 Release vet 才炸（0.14.1 两轮 tag 漂移的根因）。
    go.sum 缺口在这里**当场自愈合**：补全后重试，绿了就 fold 进 release
    提交（tag 同步重打——还没推，安全）。restore 清单类的缺口不自动修，
    那是要 deliberate 同步的东西，停住报清楚。
    """
    step("离线构建核对（GOWORK=off + GOPROXY=off——CI 的判据搬到 push 前）")
    env = {**os.environ, "GOWORK": "off", "GOPROXY": "off", "GOFLAGS": "-mod=readonly"}

    def once():
        import subprocess as sp
        return sp.run(["go", "build", "./..."], cwd=repo, capture_output=True, text=True, env=env)

    p = once()
    if p.returncode == 0:
        print("  ✓ 离线可构建（go.sum 完整）")
        return
    if DRY:
        print("  $ go build ./...（--dry 不真跑）")
        return
    if "missing go.sum entry" not in (p.stderr or ""):
        raise SystemExit(f"❌ 离线构建失败（不是 go.sum 问题）：\n{(p.stderr or '')[-800:]}")
    print("  ⚠️ go.sum 缺内容哈希（CI 上才炸的那类）——补全后重试")
    run(["go", "mod", "download"], cwd=repo, env={**os.environ, "GOWORK": "off"})
    p2 = once()
    if p2.returncode != 0:
        raise SystemExit(f"❌ 补全后仍离线构建失败（restore 清单可能也要同步）：\n{(p2.stderr or '')[-800:]}")
    run(["git", "add", "go.sum", "go.mod"], cwd=repo)
    run(["git", "commit", "--amend", "--no-edit"], cwd=repo)
    # tag 打在旧提交上 ⇒ 同步重打（还没推）
    run(["git", "tag", "-d", "v" + version], cwd=repo)
    run(["git", "tag", "v" + version], cwd=repo)
    print("  ✓ 补全已 fold 进 release 提交，tag 已同步重打")


def free_the_port(entry_env):
    """doctor/冒烟要起的二进制绑 JMS_HTTP_ADDR——残留进程占着端口时整条
    链假红（0.14.2 实录）。发版前清掉那个端口上的 leftovers。"""
    addr = (entry_env or {}).get("JMS_HTTP_ADDR", "")
    port = addr.rsplit(":", 1)[-1] if ":" in addr else ""
    if not port.isdigit():
        return
    if DRY:
        print(f"  (--dry 不动端口 {port}；真跑时会清理其上的残留进程)")
        return
    import subprocess as sp
    p = sp.run(["lsof", "-ti", ":" + port], capture_output=True, text=True)
    pids = [x for x in p.stdout.split() if x.isdigit()]
    if pids:
        print(f"  ⚠️ 端口 {port} 有 {len(pids)} 个残留进程（上一轮 doctor/冒烟的）——清理")
        sp.run(["kill", "-9"] + pids, capture_output=True)


def pre_push_checks(repo, which):
    """push 前的自检：--doctor（真 koko 登录）+ 本地 bin 冒烟。

    顺序是刻意的：这两步失败时 tag 还只在本地，撤掉重发即可；
    推上远端之后才发现冒烟红，收不回（0.12.0 首发的实录）。
    --no-doctor 跳过 doctor（无堡垒机网络/凭据的机器上发版用）。
    """
    binary = os.path.join(repo, "bin", BIN_NAME[which])
    if not os.path.exists(binary) and not DRY:
        raise SystemExit(f"❌ 找不到 {binary}——先 build 再自检。")
    # doctor 与冒烟的环境凭据都从 mcp.json 该 server 的 env 块继承
    #（脚本不碰凭据，只复用配置里已有的）——doctor 尤其需要：没有 JMS_*
    # 环境就报「bastion not set」，那不是真红，是本机配置的形状。
    entry = mcp_entry(MCP_SERVER_NAME[which])
    # doctor 与冒烟走 stdio：HTTP 面（JMS_HTTP_ADDR）与它们无关，却会让进程
    # 常驻监听——带着它跑完 doctor，端口就被 doctor 自己占着，紧随的冒烟
    # 必撞「address already in use」（0.14.2/0.14.3/0.14.4 三连实录）。
    # 剥掉这两个 HTTP 面变量再跑。
    plain_env = {k: v for k, v in entry.get("env", {}).items()
                 if k not in ("JMS_HTTP_ADDR", "JMS_HTTP_TOKEN")}
    # --dry 也要把「注入面」亮出来：doctor/冒烟会用哪些键、缺了哪些——
    # 缺失键在真跑时才 WARN（delegation secret 这类）就太晚。
    env_keys = sorted(entry.get("env", {}).keys())
    missing = [k for k in ("JMS_BASTION_HOST", "JMS_KOKO_USER", "JMS_KOKO_KEY",
                           "JUMPSERVER_URL", "JUMPSERVER_TOKEN") if k not in env_keys]
    print(f"  注入 env 键：{', '.join(env_keys) if env_keys else '（无）'}")
    if missing:
        print(f"  ⚠️ mcp.json 缺这些键：{', '.join(missing)}（doctor 会因此报 FAIL/WARN）")
    if DRY:
        # doctor 要**真登录堡垒机**：--dry 是「只看步骤」，不是「顺带自检」。
        print("  - --dry：跳过 doctor（它要真登录堡垒机）")
    elif "--no-doctor" not in sys.argv:
        step("--doctor：接线 + 堡垒机自检（真 koko 登录；--no-doctor 可跳）")
        import subprocess as sp
        p = sp.run([binary, "--doctor"], cwd=repo,
                   env={**os.environ, **plain_env})
        if p.returncode != 0:
            raise SystemExit(f"❌ --doctor 退出码 {p.returncode}，链停住（tag 还在本地，可撤）。")
    else:
        print("  - --no-doctor：跳过 doctor")
    local_entry = {"command": binary, "env": plain_env}
    smoke(MCP_SERVER_NAME[which], local_entry, which, label="本地 bin（push 前）")


def smoke(server_name, entry, which, label="运行时目录"):
    step(f"JSON-RPC 冒烟（{label}）：tools/list 数工具" +
              (" + dry_run 探针" if which == "exec" else ""))
    env = dict(os.environ)
    env.update(entry.get("env", {}))
    script = (
        "import json,subprocess,sys\n"
        "p=subprocess.Popen([sys.argv[1]],stdin=subprocess.PIPE,"
        "stdout=subprocess.PIPE,text=True,env=" + repr(env) + ")\n"
        "def rpc(i,m,pa=None):\n"
        " r={'jsonrpc':'2.0','id':i,'method':m}\n"
        " if pa is not None:r['params']=pa\n"
        " p.stdin.write(json.dumps(r)+'\\n');p.stdin.flush()\n"
        " while True:\n"
        "  l=p.stdout.readline()\n"
        "  if not l:sys.exit('eof')\n"
        "  try:r=json.loads(l)\n"
        "  except:continue\n"
        "  if r.get('id')==i:return r\n"
        "init=rpc(1,'initialize',{'protocolVersion':'2024-11-05','capabilities':{},"
        "'clientInfo':{'name':'release-smoke','version':'1'}})\n"
        "print('version:',init['result']['serverInfo']['version'])\n"
        "p.stdin.write(json.dumps({'jsonrpc':'2.0','method':'notifications/initialized'})+'\\n');p.stdin.flush()\n"
        "n=len(rpc(2,'tools/list')['result']['tools'])\n"
        "print('tools:',n)\n"
    )
    if which == "exec":
        script += (
            "r=rpc(3,'tools/call',{'name':'jmsx_exec','arguments':json.loads("
            + repr(json.dumps(SMOKE_PROBE)) + ")})\n"
            "sc=r['result'].get('structuredContent',{})\n"
            "print('probe:',sc.get('risk'),'would:',sc.get('would_execute'))\n"
        )
    script += "p.terminate()\n"
    tmp = os.path.join(os.path.realpath("/tmp"), "jms-release-smoke.py")
    if not DRY:
        open(tmp, "w").write(script)
        run(["python3", tmp, entry["command"]], capture=False)
        os.unlink(tmp)


# ---- 入口 -------------------------------------------------------------------

def main():
    args = [a for a in sys.argv[1:] if a != "--dry"]
    if len(args) < 2:
        raise SystemExit(__doc__)
    which, version = args[0], args[1]
    kit = None
    if "--kit" in args:
        kit = args[args.index("--kit") + 1]
    if which not in REPOS:
        raise SystemExit(f"❌ 不认识 {which!r}；要 kit / exec / mgmt 之一。")
    if not re.fullmatch(r"v?\d+\.\d+\.\d+", version):
        raise SystemExit(f"❌ 版本号 {version!r} 不像 semver（0.12.0 这样写）。")
    version = version.lstrip("v")
    repo = REPOS[which]

    print(f"发版：{which} v{version}" + (f"（底座 {kit}）" if kit else "") +
          ("　【--dry 只看步骤】" if DRY else ""))

    preflight(repo, version)
    if which == "kit":
        cut_changelog(repo, version)
        if tree_dirty(repo):
            # 切段产生了改动：收进一个提交再打 tag。
            git(repo, "add", "-A")
            git(repo, "commit", "-m", f"changelog: 切段 v{version}")
        tag(repo, version)
        # 底座没有二进制与发布面：changelog 切段 → tag → push 即完成。
        push(repo, version)
        print(f"\n✅ kit v{version} 已推。两个服务仓接着各自发（--kit v{version}）。")
        return
    cut_changelog(repo, version)
    if kit:
        bump_kit_require(repo, kit)
    bump_version_constant(repo, version)
    regen_openapi(repo)
    commit(repo, f"release v{version}" +
           (f"：底座抬 {kit}" if kit else ""))
    tag(repo, version)
    build(repo)
    offline_build_check(repo, version)
    # push 前自检（doctor + 本地 bin 冒烟）：失败时 tag 还只在本地。
    entry = mcp_entry(MCP_SERVER_NAME[which])
    free_the_port(entry.get("env", {}))
    pre_push_checks(repo, which)
    push(repo, version)
    res = publish(repo, which)
    entry = mcp_entry(MCP_SERVER_NAME[which])
    free_the_port(entry.get("env", {}))
    runtime_entry = dict(entry)
    runtime_entry["env"] = {k: v for k, v in entry.get("env", {}).items()
                            if k not in ("JMS_HTTP_ADDR", "JMS_HTTP_TOKEN")}
    # 冒烟走连接文件**真正启动**的那条路径：迁移之后是稳定指针；publish 没能换靶
    # （建不了软链）时是时间戳路径 —— 哪一条由 runtime publish 说了算（判据与
    # 迁移同一条，在它里面核实）。
    via = res["connection_path"]
    binary = res["binary"]
    runtime_entry["command"] = via
    smoke(MCP_SERVER_NAME[which], runtime_entry, which,
          label="运行时目录复验" + ("（经 current）" if via != binary else ""))

    want = TOOL_COUNT[which]
    repoint = res.get("repoint") or {}
    print(f"\n✅ {which} v{version} 全链走完：tag 已推、二进制 {binary}")
    print(f"   连接文件启动的是 {via}")
    if repoint.get("changed"):
        print(f"   mcp.json 迁移了 {len(repoint['changed'])} 条：{', '.join(repoint['changed'])}")
    for line in repoint.get("pinned", []):
        print(f"   钉版不动：{line}")
    if res.get("prune_failed"):
        for stamp, why in sorted(res["prune_failed"].items()):
            print(f"   ⚠️ 旧副本 {stamp} 没删掉：{why}（下一次发布会再试）")
    if (res.get("provenance") or {}).get("modified"):
        print("   ⚠️ 二进制来自脏工作树（vcs.modified=true）：它不是任何一个 commit 的可追溯产物")
    print(f"   工具数应为 {want}（冒烟输出对不上就回查 policy 守卫）")
    if res.get("repoint_error"):
        print(f"\n⚠️ 连接文件**没有迁**：{res['repoint_error']}")
        print(f"   新版已经在 {via} 上；请手工把跟随条目的 command 改成它（`{BIN_NAME[which]} runtime status` 列出谁指着哪）。")
    print("⚠️ 需要重启会话才生效：MCP 工具目录是客户端启动时缓存的。")

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""变异测试：发布逻辑（`pkg/integrations` 的 runtime / readers / repoint）的规矩会不会变红。

为什么它在仓里：清理会**删目录**、迁移会**改写一份带着凭据的连接文件** ——
每条规矩（有人指着的不删、读不了就整轮不删、current 没真的换靶就不迁、起不来
就别让人去指它……）都是独立审阅与实测踩出来的。一条规矩如果没人证明
「拿掉它，测试会红」，那它就只是一句注释。

用法（在底座仓根目录）：

    python3 script/mutate-runtime.py            # 跑全部变异
    python3 script/mutate-runtime.py -v         # 顺带打印每个变异做了什么
    python3 script/mutate-runtime.py --list     # 只列变异，不跑

做法：把本仓拷到 /tmp 的一份副本里（GOWORK=off：按本仓自己的地板），在副本里
每次改**一处**、跑盯着它的那几条测试。**真仓一个字节都不碰**（副本做法保证；
末尾仍核对 `git status` 没变）。测试**变红** = 那条规矩有人盯；**仍绿** = 没人盯
（列出来，非零退出）。开跑前先过对照（未变异必须绿）与 canary（必然红的一条，
证明变异真的落到了被编译的代码上）。

⚠️ 登记在案的边界（一）：「整组杀之后再补一刀」那条变异只在 macOS 上断言。它依赖
内核里 fork 与 kill(-pgid) 的竞态（刚出生、还没挂进进程组的子进程收不到那一刀），
实测 macOS 上约一半概率命中；别的内核未必复现得出来 ⇒ 那里只报告、不判红 ——
但豁免要拿证据：那条测试必须在输出里**真的跑过并且过了**；被改名、被 Skip、
-run 没匹配上，都仍算漏网。「只杀进程不杀组」那条不依赖竞态，各平台都断言。

⚠️ 登记在案的边界（二）：「等一个空闲名字要**有界**」这条没法变异 —— 把上界
拿掉的变异是个死循环，测试不是变红而是挂起。它由 TestPublishStopsWaitingWhenEveryNameIsTaken
的断言本身盯着（恰好尝试 stampAttempts 次之后报错），不在这里的清单里。
"""
import argparse
import os
import re
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import workset

# ⚠️ realpath, NOT abspath：macOS 的 /tmp 是 /private/tmp 的符号链接。
OUT = os.path.realpath("/tmp/jms-mutants-runtime")
ROOT = workset.own_root(__file__)
COPY = os.path.join(OUT, os.path.basename(ROOT))
PKG = "./pkg/integrations/"

TEARDOWN = "TestLaunchCheckTeardownIsBoundedAndLeavesNoOrphan"
ENV_REPOINT = "TestRepointFollowersGoToCurrentWhenCurrentReallyPointsThere"

# 每条变异 = 一处改动 + 盯着它的测试。-run 的正则只选那几条 ⇒ 一轮几分钟跑完。
# (名字, 文件, 旧, 新, 测试正则, 这条规矩是什么)
MUTATIONS = [
    # ---- 对照与 canary ----
    ("canary-never-answers", "runtime_publish.go",
     "func isRPCAnswer(s string) bool {\n", "func isRPCAnswer(s string) bool {\n\treturn false\n",
     "TestLaunchCheckAnsweredInitialize", "canary：谁都不算应答 ⇒ 必然红，证明变异真的落地了"),

    # ---- 清理：删的都是没人指向的旧副本 ----
    ("prune-forgets-current-target", "runtime.go",
     "\t\tif len(pointed[s]) == 0 && s != cur {\n", "\t\tif len(pointed[s]) == 0 && s != cur && false {\n",
     "TestCurrentIsNotAVersionAndItsTargetIsKept", "current 指着的那一份也要留（跟随者都靠它启动）"),
    ("prune-keeps-one-more", "runtime.go",
     "\trecent := o.Keep\n", "\trecent := o.Keep + 1\n",
     "TestPruneKeepsLastThreeAndTheOneJustPublished", "保留的份数是 Keep，不多不少"),
    ("prune-ignores-why", "runtime.go",
     "\tif why != \"\" {\n\t\treturn pruneOutcome{Skipped: why}\n", "\tif why != \"\" {\n\t\treturn pruneOutcome{}\n",
     "TestPruneSkipsTheWholeRoundWhenTheConfigIsUnreadable", "判不出来就什么都不删"),
    ("readers-unreadable-no-skip", "readers.go",
     "\tif len(scan.Failed) > 0 {\n\t\tfiles := make([]string, 0, len(scan.Failed))\n",
     "\tif false {\n\t\tfiles := make([]string, 0, len(scan.Failed))\n",
     "TestPruneSkipsTheWholeRoundWhenAReaderIsUnreadable", "有连接文件读不了 ⇒ 整轮不删"),
    ("readers-config-not-json-no-skip", "readers.go",
     "\tif _, ok := scan.Docs[o.mcpConfig()]; !ok {\n", "\tif false {\n",
     "TestPruneSkipsTheWholeRoundWhenTheConfigIsNotJSON", "正牌连接文件读不到 / 不是 JSON ⇒ 整轮不删"),
    ("readers-no-root-containment", "readers.go",
     "\tif err != nil || rel == \".\" || rel == \"..\" || strings.HasPrefix(rel, \"..\"+string(filepath.Separator)) {\n"
     "\t\treturn \"\", false\n\t}\n",
     "\tif err != nil || len(rel) < 0 {\n\t\treturn \"\", false\n\t}\n",
     "TestPruneIgnoresOtherServicesAndThePath", "只认落进**本服务**运行时根的路径"),
    ("stamps-count-symlinks", "runtime.go",
     "\t\tif !stampRE.MatchString(e.Name()) || !e.IsDir() {\n", "\t\tif !stampRE.MatchString(e.Name()) {\n",
     "TestSymlinkShapedStampIsNotAVersion", "软链不算版本"),
    ("stamps-any-directory", "runtime.go",
     "\t\tif !stampRE.MatchString(e.Name()) || !e.IsDir() {\n", "\t\tif !e.IsDir() {\n",
     "TestPruneOnlyTouchesStampShapedDirectories", "只认时间戳形状的目录，别的永不碰"),
    # ---- 稳定指针 ----
    ("point-clobbers-something-real", "runtime.go",
     "\tif fi, err := os.Lstat(link); err == nil && fi.Mode()&os.ModeSymlink == 0 {\n", "\tif false {\n",
     "TestNeverClobbersSomethingRealNamedCurrent",
     "current 被真东西（目录 / 普通文件）占着时不动它（文件那一条才是这道防线真正挡的）"),
    ("point-leaves-stale-tmp", "runtime.go",
     "\t\t\t_ = os.Remove(s)\n", "\t\t\t_ = s\n",
     "TestStaleTempLinkIsCleanedUp", "上次崩在半路的临时软链顺手清掉"),
    ("point-absolute-target", "runtime.go",
     "\tif err := osSymlink(stamp, tmp); err != nil {\n",
     "\tif err := osSymlink(filepath.Join(root, stamp), tmp); err != nil {\n",
     "TestRepointIsRelativeAndLeavesNoTempFile", "软链的靶是相对的 ⇒ 运行时根搬走仍有效"),
    # ---- 发布 ----
    ("publish-points-current-after-failed-launch", "runtime_publish.go",
     "\tif res.Launch.OK {\n\t\tres.CurrentWhy = o.pointCurrent(stamp)\n",
     "\tif true {\n\t\tres.CurrentWhy = o.pointCurrent(stamp)\n",
     "TestPublishFailedLaunchNeverTellsYouToWireIt", "起不来就不换靶"),
    ("publish-reuses-a-taken-stamp", "runtime_publish.go",
     "\t\tcase err == nil:\n\t\t\treturn stamp, dest, nil\n",
     "\t\tcase err == nil || err != nil:\n\t\t\treturn stamp, dest, nil\n",
     "TestPublishWaitsForAFreshStampInsteadOfOverwriting", "同一秒内发两次要等一个新名字，不原地覆盖"),
    ("launchenv-keeps-http-face", "runtime_publish.go",
     "\tfor _, k := range []string{\"JMS_HTTP_ADDR\", \"JMS_HTTP_TOKEN\"} {\n", "\tfor _, k := range []string{} {\n",
     "TestLaunchEnvPrecedenceAndTheHTTPFace", "自检走 stdio，不带 HTTP 面的变量"),
    ("launchenv-config-wins", "runtime_publish.go",
     "\t\tif _, have := env[k]; !have {\n\t\t\tenv[k] = v\n\t\t}\n", "\t\tenv[k] = v\n",
     "TestLaunchEnvPrecedenceAndTheHTTPFace", "进程里已有的键优先，连接文件只补缺的"),
    # ---- 启动自检 ----
    ("launch-noise-is-an-answer", "runtime_publish.go",
     "\tif json.Unmarshal([]byte(s), &m) != nil {\n\t\treturn false\n\t}\n",
     "\tif json.Unmarshal([]byte(s), &m) != nil {\n\t\treturn true\n\t}\n",
     "TestLaunchCheckNoiseAloneIsNotAnAnswer", "非 JSON 的杂音不算应答"),
    ("launch-any-id-answers", "runtime_publish.go",
     "\tif m.ID == nil || m.ID.String() != \"1\" {\n\t\treturn false\n\t}\n",
     "\tif false {\n\t\treturn false\n\t}\n",
     "TestLaunchCheckIgnoresAnAnswerToAnotherRequest", "id 对不上的不算应答"),
    ("launch-crash-is-by-design", "runtime_publish.go",
     "\tif strings.Contains(text, \"panic:\") || strings.Contains(text, \"goroutine \") {\n", "\tif false {\n",
     "TestLaunchCheckCrashed", "崩了要说崩了，不能说成「按设计拒绝服务」"),
    ("launch-silent-exit-is-ok", "runtime_publish.go",
     "\t\treturn LaunchResult{Reason: \"它退了，但没有输出\"}\n", "\t\treturn LaunchResult{OK: true}\n",
     "TestLaunchCheckExitedSilently", "没说话就退 = 起不来"),
    ("teardown-kills-only-the-process", "runtime_proc_unix.go",
     "\terr := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)\n", "\terr := syscall.Kill(cmd.Process.Pid, syscall.SIGKILL)\n",
     TEARDOWN, "收尾整组杀，它留下的子进程一并收掉"),
    # ---- 扫描：谁指着谁 ----
    ("status-stamps-null", "readers.go",
     "\tif stamps == nil {\n\t\tstamps = []string{}\n", "\tif false {\n\t\tstamps = []string{}\n",
     "TestStatusJSONCarriesEmptyListsNotNulls", "运行时根还不存在时 stamps 是 []，不是 null"),
    ("text-scan-forward-slash-only", "readers.go",
     "`[/\\\\](\\d{8}-\\d{6}|current)[/\\\\]", "`/(\\d{8}-\\d{6}|current)/",
     "TestTextReaderWithBackslashPathsStillProtects", "文本 reader 里反斜杠分隔的路径也认"),
    ("escaped-backslashes-not-restored", "readers.go",
     "), `\\\\`, `\\`)\n", "), `\\\\`, `\\\\`)\n",
     "TestTextReaderWithBackslashPathsStillProtects", "JSON 文本里转义的反斜杠先还原"),
    ("exists-judges-relative-paths", "readers.go",
     "\tif cmd == \"\" || (cmd[0] != '/' && cmd[0] != '~' && cmd[0] != os.PathSeparator) {\n\t\treturn nil\n\t}\n",
     "\tif false {\n\t\treturn nil\n\t}\n",
     "TestRelativeCommandIsUnknownNotMissing", "相对路径以客户端自己的 cwd 为基准 ⇒ 判不了，不报假 MISSING"),
    ("argv-array-unrecognized", "readers.go",
     "\tcase []any:\n\t\tif len(c) > 0 {\n", "\tcase []any:\n\t\tif len(c) < 0 {\n",
     "TestArgvArrayCommandIsRecognized", "argv 数组形态的 command（MiMo 等）：可执行文件在第 0 个"),
    ("escaped-slashes-not-restored", "readers.go",
     r'''strings.ReplaceAll(raw, `\/`, "/")''', "raw",
     "TestEscapedSlashesInTextReaderStillProtect", "手写 jsonc 里转义的斜杠先还原"),
    ("status-does-not-count-missing", "readers.go",
     "\t\t\t\tmark = \"MISSING\"\n\t\t\t\tres.Missing++\n", "\t\t\t\tmark = \"MISSING\"\n",
     "TestStatusNamesTheConnectionFileWhoseBinaryIsGone", "指着不存在的二进制 ⇒ 退出码 1"),
    # ---- 换靶撞上另一个发布者 / 清理删不掉 ----
    ("point-no-readback", "runtime.go",
     "\tif got := o.currentTarget(); got != stamp {\n", "\tif got := o.currentTarget(); got != stamp && false {\n",
     "TestPointCurrentReportsWhenTheLinkDoesNotEndUpOnThisStamp", "rename 之后读回核对：报成功就得真的指到这一份"),
    ("point-deletes-fresh-foreign-tmp", "runtime.go",
     "\t\tif fi, err := os.Lstat(s); err == nil && !fi.ModTime().After(cutoff) {\n",
     "\t\tif fi, err := os.Lstat(s); err == nil && (!fi.ModTime().After(cutoff) || true) {\n",
     "TestPointCurrentLeavesAFreshTempLinkOfAnotherPublisherAlone", "刚建的临时软链是别人正在用的，不删"),
    ("prune-ignores-remove-errors", "runtime.go",
     "\t\tif err := os.RemoveAll(filepath.Join(o.runtimeRoot(), s)); err != nil {\n",
     "\t\tif err := os.RemoveAll(filepath.Join(o.runtimeRoot(), s)); err != nil && false {\n",
     "TestPruneReportsADirectoryItCouldNotRemove", "删不掉的目录不能报成「已删」"),
    ("publish-stamp-race-is-an-error", "runtime_publish.go",
     "\t\tcase errors.Is(err, fs.ErrExist):\n", "\t\tcase errors.Is(err, fs.ErrExist) && false:\n",
     "TestPublishTakesANewNameWhenAnotherPublisherWonThisSecond", "名字刚被别人抢走就等下一个，不报错"),
    # ---- 启动自检：「按设计拒绝」只有缺配置一种 ----
    ("launch-any-exit-is-by-design", "runtime_publish.go",
     "\tif configVariable.MatchString(text) {\n", "\tif true {\n",
     "TestLaunchCheckFatalWithoutANamedVariableIsAFailure", "启动即退、没点名缺哪个配置项 ⇒ 当它起不来"),
    ("launch-reason-is-the-noise-line", "runtime_publish.go",
     "\t\tif strings.HasPrefix(l, \"FATAL\") {\n", "\t\tif false {\n",
     "TestLaunchCheckReasonIsTheFatalLineNotTheNoiseAboveIt", "原因取 FATAL 那一行，不是上面的杂音"),
    ("launch-write-failure-is-a-failure", "runtime_publish.go",
     "\t\tstdinErr = err\n",
     "\t\tstdinErr = err\n\t\tstop()\n\t\treturn LaunchResult{Reason: \"起不来：写 stdin 失败：\" + err.Error()}\n",
     "TestLaunchCheckClassifiesByItsWordsWhenItBeatsTheRequest", "写不进 stdin 不是「起不来」的证据：它多半已经退了，听它怎么说"),
    ("launch-hides-the-failed-write", "runtime_publish.go",
     "\t\tif stdinErr != nil {\n\t\t\twhy += ", "\t\tif false {\n\t\t\twhy += ",
     "TestLaunchCheckNamesAFailedWriteWhenItStaysAlive", "活着但写不进去 ⇒ 超时的原因里附上这件事"),
    # ---- 连接文件迁移 ----
    ("repoint-argv-not-migrated", "repoint.go",
     "func cmdOf(v any) string { return commandString(v) }\n",
     "func cmdOf(v any) string {\n\tif _, ok := v.([]any); ok {\n\t\treturn \"\"\n\t}\n\treturn commandString(v)\n}\n",
     "TestRepointRewritesArgvFormCommands", "argv 数组形态的 command 也要迁（与扫描同一个判据）"),
    ("repoint-argv-rewrites-whole-command", "repoint.go",
     "\tif argv, ok := entry[\"command\"].([]any); ok {\n", "\tif argv, ok := entry[\"command\"].([]any); ok && false {\n",
     "TestRepointRewritesArgvFormCommands", "argv 形态只换第 0 个元素，其余参数留着"),
    ("repoint-tilde-not-followed", "repoint.go",
     "\t\t\tcmd := expandTilde(opts.home(), cmdOf(raw))\n", "\t\t\tcmd := cmdOf(raw)\n",
     "TestRepointTreatsATildeLiteralUnderTheRootAsAFollower", "`~` 开头的 command 展开之后再认"),
    ("entryenv-missing-file-is-not-json", "repoint.go",
     "\tcase errors.Is(err, fs.ErrNotExist):\n", "\tcase false:\n",
     "TestEntryEnvSaysWhenTheFileIsMissing", "连接文件不存在就说不存在，别说成「不是合法 JSON」"),
    ("entryenv-hides-non-string-values", "repoint.go",
     "\t\t\t\tnotStrings = append(notStrings, k)\n", "\t\t\t\t_ = k\n",
     "TestEntryEnvNamesTheValuesThatAreNotStrings", "env 里不是字符串的值要点名，别静默跳过"),
    ("repoint-json-carries-env", "repoint.go",
     "\tEnv map[string]string `json:\"-\"`\n", "\tEnv map[string]string `json:\"env,omitempty\"`\n",
     "TestRepointResultJSONNeverCarriesTheEntryEnv", "迁移结论的 JSON 不带正主条目的 env（里面是凭据）"),
    ("repoint-trusts-the-caller", "repoint.go",
     "\tpointed := opts.Stable != \"\" && sameFile(opts.Stable, opts.Binary)\n", "\tpointed := opts.Stable != \"\"\n",
     "TestRepointCurrentPointingSomewhereElseFallsBackToTheTimestampPath",
     "current 没真的指到新目录就不迁到它（核实在这里，不信调用方）"),
    ("repoint-moves-pinned-entries", "repoint.go",
     "\t\t\t\t(underRoot && cmd == was))\n", "\t\t\t\t(underRoot && (cmd == was || true)))\n",
     ENV_REPOINT, "指着别的目录的条目是钉版，不动"),
    ("repoint-drops-comments", "repoint.go",
     "\t\tif hadComments {\n", "\t\tif false && hadComments {\n",
     "TestRepointRefusesToRewriteAConfigWithComments", "带注释的配置写回会丢注释 ⇒ 停住"),
    ("hint-for-any-binary", "repoint.go",
     "\tif !stampRE.MatchString(filepath.Base(dir)) {\n\t\treturn \"\"\n\t}\n", "\tif false {\n\t\treturn \"\"\n\t}\n",
     "TestPinnedHintNamesTheStablePointerWithoutRewriting", "只有时间戳路径才是钉版"),
    ("repoint-no-backup", "install.go",
     "\tif _, err := os.Stat(path); err == nil {\n\t\tbackup = backupPath(path)\n", "\tif false {\n\t\tbackup = backupPath(path)\n",
     ENV_REPOINT, "改写连接文件前先备份"),
]

# 只在 macOS 上断言的那一条（见文件头的「登记在案的边界」）。
DARWIN_ONLY = [
    ("teardown-no-second-kill", "runtime_publish.go",
     "\t_ = killGroup(cmd)\n\t_ = cmd.Wait()\n\t_ = killGroup(cmd)\n}\n", "\t_ = killGroup(cmd)\n\t_ = cmd.Wait()\n}\n",
     TEARDOWN, "整组杀撞上 fork 时漏网的那个，等 Wait 回来再补一刀"),
]


def git_status():
    p = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True)
    return p.stdout


def make_copy():
    shutil.rmtree(OUT, ignore_errors=True)
    os.makedirs(OUT)
    shutil.copytree(ROOT, COPY, ignore=shutil.ignore_patterns(".git", "bin", "dist"))


def go_test(run_regex):
    """在副本里跑 pkg/integrations 的测试（未变异的地板：GOWORK=off、离线）。"""
    cmd = ["go", "test", PKG, "-count=1", "-v"]
    if run_regex:
        cmd += ["-run", run_regex]
    return subprocess.run(cmd, cwd=COPY, capture_output=True, text=True,
                          env={**os.environ, "GOWORK": "off", "GOFLAGS": "-mod=readonly",
                               "GOPROXY": "off"})


def failing_tests(p):
    return sorted(set(re.findall(r"^--- FAIL: (\S+)", p.stdout + p.stderr, re.M)))


def main():
    ap = argparse.ArgumentParser(description="发布逻辑的变异测试（pkg/integrations）")
    ap.add_argument("-v", "--verbose", action="store_true", help="打印每个变异做了什么")
    ap.add_argument("--list", action="store_true", help="只列变异，不跑")
    args = ap.parse_args()

    everything = MUTATIONS + DARWIN_ONLY
    names = [m[0] for m in everything]
    if len(set(names)) != len(names):
        raise SystemExit("❌ 变异名字有重复：%s" % sorted(n for n in names if names.count(n) > 1))
    if args.list or args.verbose:
        for name, rel, _old, _new, run, what in everything:
            print(f"  {name:<42} {rel:<24} {what}")
        print(f"  共 {len(everything)} 条（其中 {len(DARWIN_ONLY)} 条只在 macOS 断言）")
    if args.list:
        return 0

    # 每条的 -run 正则至少要匹配一个**真实存在**的测试函数：没匹配上时 go test 是
    # 「ok [no tests to run]」—— 退出码 0，看着像没被杀，其实根本没跑。
    tests = set()
    for f in os.listdir(os.path.join(ROOT, "pkg", "integrations")):
        if f.endswith("_test.go"):
            with open(os.path.join(ROOT, "pkg", "integrations", f), encoding="utf-8") as fh:
                tests.update(re.findall(r"^func (Test\w+)\(", fh.read(), re.M))
    for name, _rel, _old, _new, run, _what in everything:
        if not any(re.search(run, t) for t in tests):
            raise SystemExit(f"❌ {name}: -run {run!r} 匹配不到任何测试函数（现有 {len(tests)} 个）")
    print(f"-run 正则静态核对：{len(everything)} 条各自匹配到真实测试 ✓")

    before = git_status()
    make_copy()
    print(f"副本：{COPY}")
    control = go_test(None)
    if control.returncode != 0:
        print((control.stdout + control.stderr)[-3000:])
        raise SystemExit("❌ 对照就红：未变异的 pkg/integrations 测试没全过，先修它再谈变异")
    print("对照：未变异，全绿 ✓\n")

    boundary, survivors = [], []
    for name, rel, old, new, run, what in everything:
        path = os.path.join(COPY, "pkg", "integrations", rel)
        with open(path, encoding="utf-8") as f:
            src = f.read()
        n = src.count(old)
        if n != 1:
            raise SystemExit(f"❌ {name}: 要改的那处在 {rel} 里出现 {n} 处（期望恰好 1 处）—— 变异脚本漂了")
        with open(path, "w", encoding="utf-8") as f:
            f.write(src.replace(old, new))
        try:
            p = go_test(run)
        finally:
            with open(path, "w", encoding="utf-8") as f:   # 立刻还原，成败都不留
                f.write(src)
        out = p.stdout + p.stderr
        if "[build failed]" in out or "syntax error" in out:
            print(f"  ✗ {name}: 变异本身编不过（不是测试的功劳）\n{out[-800:]}")
            return 1
        killed = p.returncode != 0
        if killed:
            detail = "、".join(failing_tests(p)[:3])
            print(f"  ✓ {name:<42} 红：{detail}")
        elif (name in [m[0] for m in DARWIN_ONLY] and sys.platform != "darwin"
              and f"--- PASS: {run} " in out):
            # 豁免要拿证据：那条测试**真的跑过并且过了**才算「这个内核复现不出那个竞态」；
            # 测试被改名、被 Skip、-run 没匹配上，都仍是漏网。
            print(f"  ○ {name:<42} 仍绿：登记在案的边界（测试跑过且过了；这个内核复现不出那个竞态），不判红")
            boundary.append(name)
        else:
            print(f"  ✗ {name:<42} 仍绿：没人盯着「{what}」")
            survivors.append(name)
        if args.verbose:
            print(f"      {rel}: {old.strip()[:90]!r}")

    print()
    total = len(everything)
    print(f"{total - len(survivors) - len(boundary)}/{total - len(boundary)} 条被杀"
          + (f"，{len(boundary)} 条按边界只报告" if boundary else ""))
    if survivors:
        print("仍绿的变异：\n  " + "\n  ".join(survivors))
        print("⇒ 这些规矩没有测试盯着：要么补测试，要么把规矩从注释里删掉。")
    if git_status() != before:
        print("❌ 真仓的 git status 变了——脚本写了不该写的地方")
        return 1
    print("真仓未动 ✓")
    return 1 if survivors else 0


if __name__ == "__main__":
    sys.exit(main())

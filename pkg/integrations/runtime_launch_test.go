//go:build !windows

package integrations

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 启动自检与发布主流程。
//
// 「假的服务二进制」是 shell 脚本：这里验的是 launchCheck 的判据与 Publish 的
// 顺序（起得来才换靶），不是 MCP 服务本身。

const rpcAnswer = `{"jsonrpc":"2.0","id":1,"result":{"capabilities":{}}}`

// answeringServer 应答 initialize 之后多活一会儿（自检读完就杀）。
const answeringServer = "#!/bin/sh\necho '" + rpcAnswer + "'\nsleep 5\n"

// generous 是**只验分类、不验超时**的那些用例给的上限（= 生产的默认 15s）。
//
// ⚠️ 别把它们收紧成 1~3 秒：起一个进程的耗时有一条长尾（同一台闲置的 Mac 上
// 300 次 spawn：中位 2.4ms、p99 6.4ms、最大 159ms；连着几百次 fork/kill 的压力
// 下见过一次 >3s 的停顿）。分类用例该只在**分类错了**的时候红，不该替机器的
// 打嗝买单。超时行为另有短超时的用例盯着（AliveButSilent / ClosedStdout…）。
const generous = 15 * time.Second

func quickLaunch(t *testing.T, body string, timeout time.Duration) LaunchResult {
	t.Helper()
	return launchCheck(scriptBinary(t, filepath.Join(t.TempDir(), "svc"), body),
		[]string{"PATH=/usr/bin:/bin"}, timeout)
}

func shortenExitWait(t *testing.T) {
	t.Helper()
	old := exitWait
	exitWait = 300 * time.Millisecond
	t.Cleanup(func() { exitWait = old })
}

func TestLaunchCheckAnsweredInitialize(t *testing.T) {
	r := quickLaunch(t, answeringServer, generous)
	if !r.OK || !r.Answered || r.Reason != "" {
		t.Fatalf("%+v; want an answered launch", r)
	}
}

func TestLaunchCheckSkipsNoiseBeforeTheAnswer(t *testing.T) {
	// stdout 上的非 JSON 杂音不是应答，但也不该把后面的真应答挡掉。
	r := quickLaunch(t, "#!/bin/sh\necho 'WARNING: some banner'\necho '"+rpcAnswer+"'\nsleep 5\n", generous)
	if !r.OK || !r.Answered {
		t.Fatalf("%+v; noise before the answer must not hide it", r)
	}
}

func TestLaunchCheckNoiseAloneIsNotAnAnswer(t *testing.T) {
	// 只会打印横幅、从不答话的进程不算起得来（Python 版看到非空行就算，这里收紧）。
	r := quickLaunch(t, "#!/bin/sh\necho 'WARNING: some banner'\nsleep 30\n", 500*time.Millisecond)
	if r.OK || !strings.Contains(r.Reason, "不应答 initialize") {
		t.Fatalf("%+v; a banner is not an answer", r)
	}
}

func TestLaunchCheckIgnoresAnAnswerToAnotherRequest(t *testing.T) {
	r := quickLaunch(t, `#!/bin/sh
echo '{"jsonrpc":"2.0","id":2,"result":{}}'
sleep 30
`, 500*time.Millisecond)
	if r.OK || !strings.Contains(r.Reason, "不应答 initialize") {
		t.Fatalf("%+v; an answer whose id does not match is not an answer", r)
	}
}

func TestLaunchCheckRefusedByDesign(t *testing.T) {
	// 它自己说明了为什么不做 ⇒ 二进制起得来，缺的是配置。
	r := quickLaunch(t, "#!/bin/sh\necho 'JUMPSERVER_URL is required' >&2\nexit 1\n", generous)
	if !r.OK || r.Answered || !strings.Contains(r.Reason, "按设计拒绝服务") || !strings.Contains(r.Reason, "JUMPSERVER_URL is required") {
		t.Fatalf("%+v; want OK-by-design with its own words", r)
	}
}

func TestLaunchCheckClassifiesByItsWordsWhenItBeatsTheRequest(t *testing.T) {
	// 它退得比我们发请求还快（真二进制缺配置时十几毫秒就退）⇒ 写 stdin 撞上
	// broken pipe。写不进去**不是**「起不来」的证据：结论要按它自己的话说。
	// （CI 的 amd64 runner 上真出过：被报成「起不来：写 stdin 失败」。）
	failTheWrite(t)
	cases := []struct {
		script string
		ok     bool
		want   string
	}{
		{"#!/bin/sh\necho 'JUMPSERVER_URL is required' >&2\nexit 1\n", true, "按设计拒绝服务"},
		{"#!/bin/sh\nprintf 'panic: boom\\n' >&2\nexit 2\n", false, "它崩了：panic: boom"},
		{"#!/bin/sh\nexit 7\n", false, "它退了，但没有输出"},
	}
	for _, c := range cases {
		if r := quickLaunch(t, c.script, generous); r.OK != c.ok || !strings.Contains(r.Reason, c.want) {
			t.Fatalf("%+v; want OK=%v and %q in the reason", r, c.ok, c.want)
		}
	}
}

func TestLaunchCheckNamesAFailedWriteWhenItStaysAlive(t *testing.T) {
	// 它还活着、只是不读 stdin：等到超时，原因里附上写入失败这件事。
	failTheWrite(t)
	r := quickLaunch(t, "#!/bin/sh\nsleep 30\n", 500*time.Millisecond)
	if r.OK || !strings.HasPrefix(r.Reason, "不应答 initialize（进程还活着）") ||
		!strings.Contains(r.Reason, "写 stdin 失败：write |1: broken pipe") {
		t.Fatalf("%+v; want the alive verdict with the failed write named", r)
	}
}

// failTheWrite 让「发请求」确定性地失败（等价于被检进程已经退了、管道断了）。
func failTheWrite(t *testing.T) {
	t.Helper()
	real := writeRequest
	writeRequest = func(io.Writer, string) (int, error) { return 0, errors.New("write |1: broken pipe") }
	t.Cleanup(func() { writeRequest = real })
}

func TestLaunchCheckCrashed(t *testing.T) {
	r := quickLaunch(t, "#!/bin/sh\nprintf 'panic: boom\\n\\ngoroutine 1 [running]:\\nmain.main()\\n' >&2\nexit 2\n", generous)
	if r.OK || !strings.HasPrefix(r.Reason, "它崩了：panic: boom") {
		t.Fatalf("%+v; want a crash report", r)
	}
}

func TestLaunchCheckExitedSilently(t *testing.T) {
	r := quickLaunch(t, "#!/bin/sh\nexit 7\n", generous)
	if r.OK || r.Reason != "它退了，但没有输出" {
		t.Fatalf("%+v; want the silent-exit verdict", r)
	}
}

func TestLaunchCheckAliveButSilent(t *testing.T) {
	r := quickLaunch(t, "#!/bin/sh\nsleep 30\n", 500*time.Millisecond)
	if r.OK || r.Reason != "不应答 initialize（进程还活着）" {
		t.Fatalf("%+v; want the alive-but-silent verdict", r)
	}
}

func TestLaunchCheckClosedStdoutButStillAlive(t *testing.T) {
	shortenExitWait(t)
	started := time.Now()
	r := quickLaunch(t, "#!/bin/sh\nexec 1>&-\nsleep 30\n", 5*time.Second)
	if r.OK || !strings.Contains(r.Reason, "进程还活着") {
		t.Fatalf("%+v; want the still-alive verdict", r)
	}
	if time.Since(started) > 3*time.Second {
		t.Fatalf("waited %s for a process that only closed stdout; the wait must be bounded", time.Since(started))
	}
}

func TestLaunchCheckCannotStart(t *testing.T) {
	if r := launchCheck(filepath.Join(t.TempDir(), "nope"), nil, time.Second); r.OK || !strings.HasPrefix(r.Reason, "起不来") {
		t.Fatalf("%+v; want cannot-start", r)
	}
	notExecutable := filepath.Join(t.TempDir(), "svc")
	if err := os.WriteFile(notExecutable, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := launchCheck(notExecutable, nil, time.Second); r.OK || !strings.HasPrefix(r.Reason, "起不来") {
		t.Fatalf("%+v; want cannot-start for a non-executable file", r)
	}
}

// ---- 发布主流程 ----------------------------------------------------------------

func TestPublishPointsCurrentAndReportsTheConnectionPath(t *testing.T) {
	sb := newSandbox(t)
	src := scriptBinary(t, filepath.Join(sb.dir, "build", testBin), answeringServer)
	opts := sb.opts()
	opts.Now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	res, err := Publish(opts, src)
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(sb.root, "20260102-030405", testBin)
	stable := filepath.Join(sb.root, "current", testBin)
	if !res.OK || !res.Launch.Answered || res.Binary != bin || res.Stamp != "20260102-030405" {
		t.Fatalf("%+v", res)
	}
	if !res.CurrentPointed || res.Current != stable || res.ConnectionPath != stable {
		t.Fatalf("%+v; the connection path must be the stable pointer once current moved", res)
	}
	if target, err := os.Readlink(filepath.Join(sb.root, "current")); err != nil || target != "20260102-030405" {
		t.Fatalf("readlink = %q, %v; want a relative target", target, err)
	}
	fi, err := os.Stat(bin)
	if err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("published binary mode %v, %v; want 0755", fi, err)
	}
	out := sb.out.String()
	if !strings.Contains(out, "OK   "+bin) || !strings.Contains(out, "mcp update name="+testBin+" command="+stable) {
		t.Fatalf("output:\n%s", out)
	}
	if strings.Contains(out, "DIRTY") || res.Provenance.Modified {
		t.Fatalf("a shell script has no vcs stamp; output:\n%s", out)
	}
}

func TestPublishFailedLaunchNeverTellsYouToWireIt(t *testing.T) {
	// 新二进制起不来（没说话就退）⇒ 不能还在教人把连接文件指向它，current 也不换靶。
	sb := newSandbox(t)
	src := scriptBinary(t, filepath.Join(sb.dir, testBin), "#!/bin/sh\nexit 7\n")
	res, err := Publish(sb.opts(), src)
	if err != nil {
		t.Fatal(err)
	}
	out := sb.out.String()
	if res.OK || res.CurrentPointed || res.ConnectionPath != "" || res.Current != "" {
		t.Fatalf("%+v; a binary that did not start must not be wired", res)
	}
	if strings.Contains(out, "mcp update") || !strings.Contains(out, "别把连接文件指向它") || !strings.Contains(out, "FAIL ") {
		t.Fatalf("output:\n%s", out)
	}
	if _, err := os.Lstat(filepath.Join(sb.root, "current")); !os.IsNotExist(err) {
		t.Fatalf("current was created after a failed launch (%v)", err)
	}
}

func TestPublishWaitsForAFreshStampInsteadOfOverwriting(t *testing.T) {
	// 时间戳只到秒：同一秒内发两次会算出同一个目录名 ⇒ 第二份要等一个新名字，
	// 而不是盖掉第一份（原地覆盖正是发布要避开的那件事）。
	sb := newSandbox(t)
	sb.stamp(t, "20260101-000001")
	if err := os.WriteFile(sb.at("20260101-000001"), []byte("first\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	names := []string{"20260101-000001", "20260101-000001", "20260101-000002"}
	opts := sb.opts()
	opts.Now = func() time.Time {
		n := names[0]
		names = names[1:]
		parsed, err := time.Parse("20060102-150405", n)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	var slept []time.Duration
	opts.Sleep = func(d time.Duration) { slept = append(slept, d) }
	src := scriptBinary(t, filepath.Join(sb.dir, testBin), "#!/bin/sh\nexit 7\n")
	res, err := Publish(opts, src)
	if err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(sb.at("20260101-000001"))
	if err != nil || string(first) != "first\n" {
		t.Fatalf("the first copy was overwritten: %q, %v", first, err)
	}
	if res.Stamp != "20260101-000002" || res.Binary != sb.at("20260101-000002") {
		t.Fatalf("%+v; want the second stamp", res)
	}
	// 第二次仍然算出同一个名字 ⇒ 再等一次；第三次才拿到新名字。
	if !reflect.DeepEqual(slept, []time.Duration{200 * time.Millisecond, 200 * time.Millisecond}) {
		t.Fatalf("slept %v; want a wait per colliding name", slept)
	}
}

func TestPublishSaysWhyItDidNotPrune(t *testing.T) {
	sb := newSandbox(t)
	fiveStamps(t, sb)
	if err := os.Remove(sb.config); err != nil {
		t.Fatal(err)
	}
	src := scriptBinary(t, filepath.Join(sb.dir, testBin), answeringServer)
	res, err := Publish(sb.opts(), src)
	if err != nil {
		t.Fatal(err)
	}
	if res.PruneSkipped == "" || len(res.Pruned) != 0 || !strings.Contains(sb.out.String(), "NOT pruning old runtimes") {
		t.Fatalf("%+v, output:\n%s", res, sb.out.String())
	}
	if got := sb.ready(t).stampDirs(); len(got) != 6 { // 五份旧的 + 刚发布的
		t.Fatalf("left %v", got)
	}
}

func TestPublishNamesWhatItKeptBecauseSomeonePointsAtIt(t *testing.T) {
	sb := newSandbox(t)
	stamps := fiveStamps(t, sb)
	sb.writeConfig(t, map[string]any{"jms-exec": map[string]any{"command": sb.at(stamps[0])}})
	src := scriptBinary(t, filepath.Join(sb.dir, testBin), answeringServer)
	res, err := Publish(sb.opts(), src)
	if err != nil {
		t.Fatal(err)
	}
	// 因「还有人指着」而留下的要说出来：那是连接文件在钉版本，不是清理漏了。
	if len(res.KeptPointed[stamps[0]]) != 1 || !strings.Contains(sb.out.String(), "kept "+stamps[0]+": still pointed at by ") {
		t.Fatalf("kept %v, output:\n%s", res.KeptPointed, sb.out.String())
	}
	if len(res.Pruned) != 2 || !strings.Contains(sb.out.String(), "pruned 2 old runtime dir(s), kept the last 3") {
		t.Fatalf("pruned %v, output:\n%s", res.Pruned, sb.out.String())
	}
}

func TestPublishMissingSourceIsAnError(t *testing.T) {
	sb := newSandbox(t)
	if _, err := Publish(sb.opts(), filepath.Join(sb.dir, "nope")); err == nil || !strings.Contains(err.Error(), "MISSING") {
		t.Fatalf("Publish of a missing source = %v; want a MISSING error", err)
	}
	if entries, _ := os.ReadDir(sb.root); len(entries) != 0 {
		t.Fatalf("a missing source left something behind: %v", entries)
	}
}

func TestPublishCurrentUnavailableFallsBackToTheStampPath(t *testing.T) {
	// current 被一个真目录占着 ⇒ 换靶失败（不算发布失败）⇒ 连接文件只能指时间戳路径。
	sb := newSandbox(t)
	if err := os.Mkdir(filepath.Join(sb.root, "current"), 0o755); err != nil {
		t.Fatal(err)
	}
	src := scriptBinary(t, filepath.Join(sb.dir, testBin), answeringServer)
	res, err := Publish(sb.opts(), src)
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || res.CurrentPointed || res.CurrentWhy == "" || res.Current != "" || res.ConnectionPath != res.Binary {
		t.Fatalf("%+v; want the stamp path as the connection path", res)
	}
	stable := filepath.Join(sb.root, "current", testBin)
	if out := sb.out.String(); !strings.Contains(out, "current 没能换靶") || strings.Contains(out, stable) {
		t.Fatalf("output (must name the stamp path, never the unusable stable path):\n%s", out)
	}
}

func TestLaunchCheckTeardownIsBoundedAndLeavesNoOrphan(t *testing.T) {
	// 整组杀可能正好撞上被检进程在 fork：刚出生、还没挂进进程组的那个子进程
	// 收不到第一刀 ⇒ 收尾必须再补一刀。为了把那个窗口稳定地撞上：假服务在写出
	// 应答**前后各连续 fork 一批**子进程，而我们读到应答就动手。
	// 每一轮的 sleep 时长独一无二 ⇒ 它就是这一轮子进程的标记。
	pgrep, err := exec.LookPath("pgrep")
	if err != nil {
		t.Skip("no pgrep to look for leftover children")
	}
	// ⚠️ 标记带上本进程号：别的运行留下的同名孤儿（比如变异扫描里故意弄坏收尾的
	// 那一条留下的）不能让这一轮误判 —— 固定标记时真出过一次假红。
	base := 6100 + (os.Getpid()%400)*8
	var markers []string
	for i := 0; i < 4; i++ {
		markers = append(markers, strconv.Itoa(base+i))
	}
	defer func() {
		// 断言失败时也把这一轮标记的子进程收掉：测试自己不该给机器留孤儿。
		_ = exec.Command("pkill", "-f", "^sleep ("+strings.Join(markers, "|")+")$").Run()
	}()
	for i, marker := range markers {
		spawn := "i=0\nwhile [ $i -lt 40 ]; do sleep " + marker + " & i=$((i+1)); done\n"
		svc := scriptBinary(t, filepath.Join(t.TempDir(), "svc"),
			"#!/bin/sh\n"+spawn+"echo '"+rpcAnswer+"'\n"+spawn+"wait\n")
		started := time.Now()
		if r := launchCheck(svc, []string{"PATH=/usr/bin:/bin"}, 5*time.Second); !r.OK || !r.Answered {
			t.Fatalf("#%d: %+v", i, r)
		}
		if elapsed := time.Since(started); elapsed > 4*time.Second {
			t.Fatalf("#%d: teardown took %s; it must be bounded", i, elapsed)
		}
		// SIGKILL 的落地有一点点延迟（孤儿先由 init 收尸）⇒ 短暂轮询，但必须有界。
		deadline := time.Now().Add(3 * time.Second)
		for {
			out, _ := exec.Command(pgrep, "-f", "^sleep "+marker+"$").Output()
			if len(bytes.TrimSpace(out)) == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("#%d: children survived the launch check's teardown: sleep %s (pids %s)",
					i, marker, bytes.TrimSpace(out))
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

func TestPublishLaunchCheckUsesTheConfigEntryEnv(t *testing.T) {
	// 凭据不在仓里：启动自检沿用连接文件里那个 server 的 env —— 服务自己也是从那儿拿的。
	sb := newSandbox(t)
	src := scriptBinary(t, filepath.Join(sb.dir, testBin), `#!/bin/sh
[ -n "$JUMPSERVER_URL" ] || { echo "JUMPSERVER_URL is required" >&2; exit 1; }
`+answeringServer[len("#!/bin/sh\n"):])
	if res, err := Publish(sb.opts(), src); err != nil || res.Launch.Answered || !strings.Contains(res.Launch.Reason, "JUMPSERVER_URL is required") {
		t.Fatalf("%+v, %v; without the entry env the binary refuses by design", res, err)
	}
	opts := sb.opts()
	opts.EntryEnv = map[string]string{"JUMPSERVER_URL": "https://jms.example"}
	if res, err := Publish(opts, src); err != nil || !res.Launch.Answered {
		t.Fatalf("%+v, %v; the entry env must reach the launch check", res, err)
	}
}

func TestLaunchEnvPrecedenceAndTheHTTPFace(t *testing.T) {
	t.Setenv("JMS_HTTP_ADDR", "127.0.0.1:8732")
	t.Setenv("JUMPSERVER_URL", "https://from-process")
	o := newSandbox(t).ready(t)
	o.EntryEnv = map[string]string{"JMS_HTTP_ADDR": "127.0.0.1:9999", "JUMPSERVER_TOKEN": "from-config", "JUMPSERVER_URL": "https://from-config"}
	env, err := o.launchEnv()
	if err != nil {
		t.Fatal(err)
	}
	has := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		has[k] = v
	}
	if has["JUMPSERVER_TOKEN"] != "from-config" || has["JUMPSERVER_URL"] != "https://from-process" {
		t.Fatalf("config fills only what the process lacks: %v", has)
	}
	if _, present := has["JMS_HTTP_ADDR"]; present {
		t.Fatal("the HTTP face must not be started by the launch check")
	}
	o.ExtraEnv = []string{"JMS_HTTP_ADDR=127.0.0.1:9999", "JUMPSERVER_URL=https://explicit"}
	env, err = o.launchEnv()
	if err != nil {
		t.Fatal(err)
	}
	has = map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		has[k] = v
	}
	if has["JUMPSERVER_URL"] != "https://explicit" || has["JMS_HTTP_ADDR"] != "127.0.0.1:9999" {
		t.Fatalf("an explicit --env wins, HTTP face included: %v", has)
	}
	o.ExtraEnv = []string{"NO_EQUALS_SIGN"}
	if _, err := o.launchEnv(); err == nil {
		t.Fatal("a malformed --env must be a usage error")
	}
}

func TestProvenanceToleratesBinariesWithoutBuildInfo(t *testing.T) {
	// 没有 Go 构建信息的文件、不存在的文件：读不出出处，但不是错误。
	script := scriptBinary(t, filepath.Join(t.TempDir(), "svc"), "#!/bin/sh\n")
	for _, p := range []string{script, filepath.Join(t.TempDir(), "missing")} {
		if got := provenance(p); got.Known || got.Modified || got.Revision != "" {
			t.Fatalf("provenance(%s) = %+v; want unknown", p, got)
		}
	}
}

func TestLaunchCheckReasonIsTheFatalLineNotTheNoiseAboveIt(t *testing.T) {
	// 真二进制缺配置时 stderr 是**两行**：先是第三方库（dynamicgo）的 WARNING，
	// 才是入口层的 FATAL。原因取第一行的话，人读到的是一句无关的性能警告，
	// 真原因藏在第二行。固件是真二进制在空环境下的原样输出。
	raw, err := os.ReadFile("testdata/startup_refused.stderr")
	if err != nil {
		t.Fatal(err)
	}
	res := exited(string(raw), 1)
	if !res.OK || !strings.Contains(res.Reason, "JUMPSERVER_URL is required") ||
		strings.Contains(res.Reason, "WARNING") || strings.Contains(res.Reason, "dynamicgo") {
		t.Fatalf("%+v; the reason is the FATAL line, not the noise above it", res)
	}
}

func TestLaunchCheckFatalWithoutANamedVariableIsAFailure(t *testing.T) {
	// 「按设计拒绝服务」只有一种：缺的是配置，它会点名缺哪个变量。启动即退、
	// 没点名任何配置项的（真 bug 也长这样）⇒ 当它起不来，别把 current 换到它身上。
	res := exited("FATAL  open audit dir: permission denied\n", 1)
	if res.OK || !strings.Contains(res.Reason, "退出码 1") || !strings.Contains(res.Reason, "audit dir") {
		t.Fatalf("%+v; an exit that names no config variable is not a by-design refusal", res)
	}
	sb := newSandbox(t)
	src := scriptBinary(t, filepath.Join(sb.dir, testBin),
		"#!/bin/sh\necho 'FATAL  open audit dir: permission denied' >&2\nexit 1\n")
	pub, err := Publish(sb.opts(), src)
	if err != nil || pub.OK || pub.CurrentPointed || pub.ConnectionPath != "" {
		t.Fatalf("%+v, %v; a binary that dies for an unnamed reason must not be wired", pub, err)
	}
	if _, err := os.Lstat(filepath.Join(sb.root, "current")); !os.IsNotExist(err) {
		t.Fatal("current was switched to a binary that dies at startup")
	}
}

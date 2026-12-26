package integrations

import (
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/oekit/concurrency/async"
)

// LaunchResult 是启动自检的结论。
type LaunchResult struct {
	OK       bool   `json:"ok"`       // 这份二进制能不能交给连接文件
	Answered bool   `json:"answered"` // 应答了 initialize；false = 它按设计拒绝服务（缺的是配置）
	Reason   string `json:"reason,omitempty"`
}

// Provenance 说这个二进制是从哪儿来的。
//
// 为什么要在意 Modified：它意味着二进制是从有未提交改动的工作树编出来的。
// 它照样能跑，通常也带着你刚写的代码——但它不是任何一个 commit 的可追溯
// 产物，而这两件事从外面看一模一样（同样的工具数、同样的行为）⇒ 读出
// 出处、说出来。
type Provenance struct {
	Known    bool   `json:"known"` // 二进制里带着 vcs.revision
	Revision string `json:"revision,omitempty"`
	Modified bool   `json:"modified"` // vcs.modified=true
}

// PublishResult 是一次发布的全部事实（`runtime publish --json` 原样输出，
// 发版链据此走下一步）。
type PublishResult struct {
	OK             bool                `json:"ok"`     // 启动自检过了
	Source         string              `json:"source"` // 从哪儿拷的
	Binary         string              `json:"binary"` // <运行时根>/<时间戳>/<二进制名>
	Stamp          string              `json:"stamp"`
	Current        string              `json:"current,omitempty"` // <运行时根>/current/<二进制名>；CurrentPointed 为 true 时才有意义
	CurrentPointed bool                `json:"current_pointed"`
	CurrentWhy     string              `json:"current_why,omitempty"` // 没换靶的原因
	Launch         LaunchResult        `json:"launch"`
	Provenance     Provenance          `json:"provenance"`
	Pruned         []string            `json:"pruned"`                 // **真的删掉了**的旧时间戳目录
	KeptPointed    map[string][]string `json:"kept_pointed,omitempty"` // 因「还有人指着」留下的：时间戳 → 文件
	PruneSkipped   string              `json:"prune_skipped,omitempty"`
	PruneFailed    map[string]string   `json:"prune_failed"` // 删不掉的：时间戳 → 原因（目录还在）；没有就是 {}
	// ConnectionPath 是连接文件该指的路径：换了靶就是稳定指针，没换靶是
	// 时间戳路径；新二进制没起来时是空串（别把连接文件指向它）。
	ConnectionPath string         `json:"connection_path,omitempty"`
	Repoint        *RepointResult `json:"repoint,omitempty"` // 调用方随后做的连接文件迁移
	// RepointError 非空 = 发布成功（OK 为 true、current 已换靶），但随后的连接文件
	// 迁移没做成。⚠️ 这不是「发布失败」：指 current 的条目重启会话就是新版；
	// 没迁的条目要手工改（原因在这里）。调用方据此退出非零，但别按「没起来」处理。
	RepointError string `json:"repoint_error,omitempty"`
}

// Publish 把一份二进制发布到**新的**时间戳目录，确认它起得来，再把稳定指针
// current 换靶过去，最后清理没人指向的旧副本。
//
// 顺序是刻意的：新目录确认起得来，current 才换靶 ⇒ 跟随者永远指着一个
// 「发布时能起」的版本。启动自检不过**不算 error**（Result.OK=false，退出码
// 由调用方定）——那份二进制照样留着给人看原因，只是别把连接文件指向它。
func Publish(opts RuntimeOptions, src string) (*PublishResult, error) {
	o := &opts
	if err := o.setDefaults(); err != nil {
		return nil, err
	}
	res := &PublishResult{Source: src, Pruned: []string{}}
	// 环境先于拷贝准备好：--env 写错了不该在运行时目录里留下半份发布。
	env, err := o.launchEnv()
	if err != nil {
		return res, err
	}
	if _, err := os.Stat(src); err != nil {
		return res, fmt.Errorf("MISSING %s: %s 不存在 —— 先跑 ./script/build.sh", o.BinaryName, src)
	}
	fmt.Fprintf(o.Stdout, "  using build: %s\n", src)

	root := o.runtimeRoot()
	if err := os.MkdirAll(root, 0o755); err != nil {
		return res, fmt.Errorf("create runtime root %s: %w", tilde(o.Home, root), err)
	}
	stamp, dest, err := o.freshDir()
	if err != nil {
		return res, err
	}
	res.Stamp, res.Binary = stamp, filepath.Join(dest, o.BinaryName)
	// 发布到一个**新**路径：原地覆盖正是那个会失去执行权限的动作。
	if err := copyFile(src, res.Binary, 0o755); err != nil {
		return res, err
	}

	res.Launch = launchCheck(res.Binary, env, o.LaunchTimeout)
	res.Provenance = provenance(res.Binary)
	tag := ""
	if res.Provenance.Known {
		rev := res.Provenance.Revision
		if len(rev) > 12 {
			rev = rev[:12]
		}
		tag = "  [" + rev
		if res.Provenance.Modified {
			tag += " +DIRTY"
		}
		tag += "]"
	}
	mark := "FAIL"
	if res.Launch.OK {
		mark = "OK  "
	}
	fmt.Fprintf(o.Stdout, "    %s %s   (from %s)%s\n", mark, res.Binary, src, tag)
	if res.Launch.Reason != "" {
		// ⚠️ 「它按设计拒绝服务」也要说出来：OK 不等于「它应答了 initialize」。
		fmt.Fprintf(o.Stdout, "         %s\n", res.Launch.Reason)
	}
	if res.Provenance.Modified {
		fmt.Fprintln(o.Stdout)
		fmt.Fprintln(o.Stdout, "  ⚠️  这个二进制来自**脏**工作树（vcs.modified=true）：")
		fmt.Fprintln(o.Stdout, "     ⇒ 它不是任何一个 commit 的可追溯产物，")
		fmt.Fprintln(o.Stdout, "       尽管它通常带着你刚写的代码。")
		fmt.Fprintln(o.Stdout, "     ⇒ 先提交，再构建发布一次，得到的二进制才写着自己的 commit。")
	}

	// 新目录确认起得来，current 才换靶。
	if res.Launch.OK {
		res.CurrentWhy = o.pointCurrent(stamp)
		if res.CurrentWhy != "" {
			fmt.Fprintf(o.Stdout, "\n  ⚠️  current 没有换靶：%s\n", res.CurrentWhy)
			fmt.Fprintln(o.Stdout, "     ⇒ 连接文件只能指向上面的时间戳路径。")
		} else {
			res.CurrentPointed = true
			res.Current = o.stableBinary()
		}
	}
	fmt.Fprintln(o.Stdout)
	switch {
	case !res.Launch.OK:
		fmt.Fprintln(o.Stdout, "  ⚠️ 新二进制没起来：别把连接文件指向它，先看上面的失败原因。")
	case res.CurrentPointed:
		res.ConnectionPath = res.Current
		fmt.Fprintln(o.Stdout, "  连接文件指向这个（一次就好，发版后不用再改）：")
		fmt.Fprintf(o.Stdout, "    mcp update name=%s command=%s\n", o.ServerName, res.Current)
		fmt.Fprintln(o.Stdout, "  钉住这一版（对照 / 灰度）才指向时间戳路径：")
		fmt.Fprintf(o.Stdout, "    %s\n", res.Binary)
	default:
		res.ConnectionPath = res.Binary
		fmt.Fprintln(o.Stdout, "  current 没能换靶（上面有原因），连接文件只能指向时间戳路径：")
		fmt.Fprintf(o.Stdout, "    mcp update name=%s command=%s\n", o.ServerName, res.Binary)
	}

	cleanup := o.prune(dest)
	res.Pruned, res.KeptPointed, res.PruneSkipped, res.PruneFailed = cleanup.Pruned, cleanup.Kept, cleanup.Skipped, cleanup.Failed
	if res.Pruned == nil {
		res.Pruned = []string{} // --json 里空集合是 []，不是 null
	}
	if res.PruneFailed == nil {
		res.PruneFailed = map[string]string{}
	}
	if res.PruneSkipped != "" {
		fmt.Fprintf(o.Stdout, "    NOT pruning old runtimes: %s\n", res.PruneSkipped)
	} else {
		if len(res.Pruned) > 0 {
			fmt.Fprintf(o.Stdout, "    pruned %d old runtime dir(s), kept the last %d\n", len(res.Pruned), o.Keep)
		}
		for _, stamp := range sortedKeys(res.PruneFailed) {
			fmt.Fprintf(o.Stdout, "    ⚠️ 没删掉 %s：%s（目录还在，下一次发布会再试）\n", stamp, res.PruneFailed[stamp])
		}
		for _, stamp := range sortedKeys(res.KeptPointed) {
			files := res.KeptPointed[stamp]
			more := ""
			if len(files) > 1 {
				more = fmt.Sprintf(" (+%d more)", len(files)-1)
			}
			fmt.Fprintf(o.Stdout, "    kept %s: still pointed at by %s%s\n", stamp, tilde(o.Home, files[0]), more)
		}
	}
	res.OK = res.Launch.OK
	return res, nil
}

// stampAttempts 是等一个空闲时间戳目录名的最多尝试次数（每次 200ms ⇒ 10 秒）。
const stampAttempts = 50

// osMkdir 是建时间戳目录的那一下；变量只是为了测试能模拟「名字刚被别人抢走」。
var osMkdir = os.Mkdir

// freshDir 建出一个**新的**时间戳目录，返回它的名字与路径。
//
// ⚠️ 目录名只到秒：同一秒内发两次（发布链撞上手工重试）会算出同一个名字 ⇒
// 第二份就成了原地覆盖（正是发布要避开的那件事）⇒ 名字被占就等一个新名字。
// 占没占以 Mkdir 为准 —— 它是原子的：「先看后建」之间被另一个发布者抢到，
// 也当「被占」处理，不报错。
// ⚠️ 等待有界：过了 stampAttempts 次还被占着，是时钟或文件系统出了怪事 ⇒
// 如实报错，别无限等。
func (o *RuntimeOptions) freshDir() (string, string, error) {
	for i := 0; i < stampAttempts; i++ {
		stamp := o.Now().Format("20060102-150405")
		dest := filepath.Join(o.runtimeRoot(), stamp)
		err := osMkdir(dest, 0o755)
		switch {
		case err == nil:
			return stamp, dest, nil
		case errors.Is(err, fs.ErrExist):
			o.Sleep(200 * time.Millisecond)
		default:
			return "", "", fmt.Errorf("create %s: %w", tilde(o.Home, dest), err)
		}
	}
	return "", "", fmt.Errorf("等不到空闲的时间戳目录名（%d 次尝试都已被占用）：%s",
		stampAttempts, tilde(o.Home, o.runtimeRoot()))
}

// launchEnv 是启动自检用的环境：进程环境 + 连接文件里那个 server 的 env 块
// + 显式注入（`--env`，优先）。
//
// ⚠️ 凭据不在仓里：运行环境没有就从连接文件读——服务自己也是从那儿拿的。
// 显式给的凭据是运维在说「用这一个」，所以它优先。
// ⚠️ HTTP 面的两个变量剥掉：自检走 stdio，带着它们进程会常驻监听一个端口。
func (o *RuntimeOptions) launchEnv() ([]string, error) {
	extra := map[string]string{}
	for _, pair := range o.ExtraEnv {
		k, v, ok := strings.Cut(pair, "=")
		if !ok || k == "" {
			return nil, usagef("--env 要 KEY=VALUE，收到 %q", pair)
		}
		extra[k] = v
	}
	env := map[string]string{}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}
	for k, v := range o.EntryEnv {
		if _, have := env[k]; !have {
			env[k] = v
		}
	}
	for _, k := range []string{"JMS_HTTP_ADDR", "JMS_HTTP_TOKEN"} {
		if _, explicit := extra[k]; !explicit {
			delete(env, k)
		}
	}
	for k, v := range extra {
		env[k] = v
	}
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out, nil
}

// sortedKeys 让 map 的遍历有确定的顺序（输出要能逐字比对）。
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// initializeRequest 是启动自检发的唯一一条请求。
const initializeRequest = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"publish","version":"1"}}}`

// exitWait 是「stdout 已经关了」之后再等进程退出的上限。
var exitWait = 3 * time.Second

// writeRequest 是往被检进程的 stdin 发请求的那一下；变量只是为了让测试能
// 确定性地注入「写不进去」（被检进程退得比我们发请求还快时真会撞上 broken
// pipe —— CI 的 amd64 机器上出过）。靠睡眠去撞那个时机是不稳定的。
var writeRequest = io.WriteString

// launchCheck 看二进制能不能起来并应答 initialize。
//
// ⚠️ 「没答话」有**三种**原因：**起不来**（被系统杀掉）、**起来了但拒绝服务**
// （缺配置，它自己会退出并说明原因）、**活着但不吭声** ⇒ 三件事说成同一句
// 「起不来」会把人引到错的地方 ⇒ 失败时把它自己说的话带出来。
// 判据是 stdout 上出现一行 JSON-RPC 应答（id 对得上）：stdout 走的就是
// JSON-RPC，别的流上的输出不算应答。
func launchCheck(path string, env []string, timeout time.Duration) LaunchResult {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path)
	cmd.Env = env
	setProcessGroup(cmd)
	// Wait 的兜底上限：进程退了之后管道还可能被它留下的子进程占着，Wait 最多再等
	// 这么久就关管道返回——自检的收尾必须真的有界。
	cmd.WaitDelay = pipeCloseGrace
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return LaunchResult{Reason: "起不来：" + err.Error()}
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return LaunchResult{Reason: "起不来：" + err.Error()}
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return LaunchResult{Reason: "起不来：" + err.Error()}
	}
	waited := false
	stop := func() {
		if !waited {
			killAndWait(cmd)
			waited = true
		}
	}
	defer stop()

	type line struct {
		text string
		err  error
	}
	lines := make(chan line, 1)
	reader := bufio.NewReader(stdout)
	read := func() {
		// ⚠️ async.GoSafe，不是裸 `go func()`：裸 goroutine 没有 recover，
		// 仓里的 TestTheKitHasNoBareGoroutines 会拦。
		async.GoSafe(func() {
			text, err := reader.ReadString('\n')
			lines <- line{text, err}
		})
	}
	read()
	// ⚠️ 写不进去 ≠ 起不来：多半是它**已经退了**（缺配置、启动即崩 —— 真二进制
	// 十几毫秒就退，在快的机器上它退得比我们发请求还快，写入撞上 broken pipe）。
	// 它的话在 stderr 上 ⇒ 不在这里下结论，照常等它的 stdout 关上再听它怎么说。
	// 也可能它还活着、只是不读 stdin ⇒ 那就照常等应答直到超时，并把这件事附在原因里。
	var stdinErr error
	if _, err := writeRequest(stdin, initializeRequest+"\n"); err != nil {
		stdinErr = err
	}
	alive := func() LaunchResult {
		why := "不应答 initialize（进程还活着）"
		if stdinErr != nil {
			why += "；写 stdin 失败：" + stdinErr.Error()
		}
		return LaunchResult{Reason: why}
	}
	for {
		select {
		case l := <-lines:
			if isRPCAnswer(l.text) {
				stop()
				return LaunchResult{OK: true, Answered: true}
			}
			if l.err == nil {
				read() // 非 JSON 的杂音：继续等下一行
				continue
			}
			// stdout 关了（它结束了输出）：等它自己退，听它怎么说。
			done := make(chan struct{})
			async.GoSafe(func() {
				_ = cmd.Wait()
				close(done)
			})
			select {
			case <-done:
			case <-time.After(exitWait):
				_ = killGroup(cmd)
				<-done
				_ = killGroup(cmd)
				waited = true
				return alive()
			}
			// 它自己退了：它留下的子进程不必再活（整组杀一次收干净）。
			_ = killGroup(cmd)
			waited = true
			return exited(stderr.String(), exitCodeOf(cmd))
		case <-ctx.Done():
			stop()
			return alive()
		}
	}
}

// pipeCloseGrace 是「进程已经退了、管道还被人占着」时 Wait 最多再等多久。
var pipeCloseGrace = 500 * time.Millisecond

// killAndWait 是自检的收尾：整组杀，等 Wait 回来，再整组杀一次。
//
// ⚠️ 为什么杀两次：整组杀可能正好撞上被检进程在 fork——刚出生、还没挂进
// 进程组的那个子进程收不到第一刀，而它占着管道 ⇒ Wait 要走到兜底上限才回来；
// 等 Wait 回来时它必然已经在组里了。（实测约一半概率命中这个窗口：不补这一刀，
// 就留下一个活到它自己超时的孤儿。）
// ⚠️ 别拿 exec.ErrWaitDelay 当「有漏网」的信号：进程是被我们杀掉的时候，Wait
// 报的是退出错误（signal: killed），不是 ErrWaitDelay——而那正是这里唯一的情形。
//
// ⚠️ 登记在案的边界：整组杀只杀得着**同一个进程组**里的。被检进程若用 setsid
// 另起一个会话（守护进程化的那种孙进程），这里够不着它——WaitDelay 保证收尾
// 仍然有界，那个孤儿活到它自己退出。两个服务都不这么做；真遇上了，是那一版的
// 服务改了启动方式，不是这里的错。
func killAndWait(cmd *exec.Cmd) {
	_ = killGroup(cmd)
	_ = cmd.Wait()
	_ = killGroup(cmd)
}

// configVariable 是「它点名了一个配置项」的形状：两个服务的配置报错都会说出
// 缺哪个变量（JUMPSERVER_URL is required / a credential is required:
// JUMPSERVER_TOKEN … / the koko terminal backend needs JMS_KOKO_USER …）。
var configVariable = regexp.MustCompile(`\b(?:JUMPSERVER|JMS)_[A-Z0-9_]+`)

// exitCodeOf 是进程自己退时的退出码（Wait 回来之后 ProcessState 才有）。
func exitCodeOf(cmd *exec.Cmd) int {
	if cmd.ProcessState == nil {
		return -1
	}
	return cmd.ProcessState.ExitCode()
}

// exited 按「它自己退了」时 stderr 上说的话分类。
//
// 判据来自入口层的约定（两个服务都是）：起不来时打一行 `FATAL  <原因>` 退 1；
// 崩溃是 Go 运行时的 `panic:`。而「按设计拒绝服务」只有一种：**缺的是配置** ——
// 它会点名缺哪个变量（configVariable）。别的一律不算：一个因为真 bug 启动即退、
// 顺手往 stderr 打了一行错的二进制，要是被当成「起得来」，current 就换到它
// 身上，所有跟随者跟着一起起不来。
// ⚠️ 原因取 `FATAL` 那一行，不是第一行：真二进制在它前面还有第三方库的
// WARNING（固件在 testdata/startup_refused.stderr）。
func exited(stderrText string, exitCode int) LaunchResult {
	text := strings.TrimSpace(stderrText)
	if text == "" {
		return LaunchResult{Reason: "它退了，但没有输出"}
	}
	if strings.Contains(text, "panic:") || strings.Contains(text, "goroutine ") {
		return LaunchResult{Reason: "它崩了：" + reasonLine(text)}
	}
	// 它自己点名了缺什么 ⇒ 二进制起得来，缺的是配置。
	if configVariable.MatchString(text) {
		return LaunchResult{OK: true, Reason: "它按设计拒绝服务（缺配置）：" + strings.TrimSpace(strings.TrimPrefix(reasonLine(text), "FATAL"))}
	}
	return LaunchResult{Reason: fmt.Sprintf("它退了（退出码 %d），没点名缺哪个配置项 —— 当它起不来：%s", exitCode, reasonLine(text))}
}

// reasonLine 挑出最像原因的那一行：入口层的 `FATAL  <原因>`；没有就是第一行。
func reasonLine(text string) string {
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "FATAL") {
			return l
		}
	}
	return strings.Split(text, "\n")[0]
}

// isRPCAnswer 判断一行是不是 initialize 的应答：JSON 对象、id 对得上、带 result 或 error。
func isRPCAnswer(s string) bool {
	var m struct {
		ID     *json.Number    `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if json.Unmarshal([]byte(s), &m) != nil {
		return false
	}
	if m.ID == nil || m.ID.String() != "1" {
		return false
	}
	return len(m.Result) > 0 || len(m.Error) > 0
}

// provenance 读出二进制里的构建信息（vcs.revision / vcs.modified）。
//
// 直接读二进制（debug/buildinfo.ReadFile），不调 `go version -m`：发布机上
// 未必有 go，而这一步只是「把出处说出来」，不该因此依赖工具链。
func provenance(path string) Provenance {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return Provenance{}
	}
	var p Provenance
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			p.Known, p.Revision = s.Value != "", s.Value
		case "vcs.modified":
			p.Modified = s.Value == "true"
		}
	}
	return p
}

package integrations

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// 连接文件迁移的回归测试：连接文件只在 current **真的**指到新目录时才迁到 current。
//
// 为什么盯这件事：独立审阅（2026-12-25）发现，publish 建不了软链时 current 不换靶、
// 但 publish 不算失败 ⇒ 发版链若照迁，配置就被指到一个不存在的路径（下一次启动
// ENOENT）——正是这套改动要消灭的事故。

type rpSandbox struct {
	dir    string
	config string
	root   string
	old    string
	new    string
	pinned string
}

func newRepointSandbox(t *testing.T) *rpSandbox {
	t.Helper()
	sb := &rpSandbox{
		dir:    t.TempDir(),
		old:    "20260101-000001",
		new:    "20260101-000002",
		pinned: "20251231-000000",
	}
	sb.root = filepath.Join(sb.dir, testBin+"-runtime")
	for _, s := range []string{sb.old, sb.new, sb.pinned} {
		sb.stamp(t, s)
	}
	sb.config = filepath.Join(sb.dir, "mcp.json")
	sb.write(t)
	return sb
}

// stamp 摆一个带二进制的时间戳目录（迁移要核实 current 与新二进制是同一个文件）。
func (sb *rpSandbox) stamp(t *testing.T, stamp string) {
	t.Helper()
	dir := filepath.Join(sb.root, stamp)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, testBin), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (sb *rpSandbox) cmd(stamp string) string {
	return filepath.Join(sb.root, stamp, testBin)
}

// write 摆出一份有代表性的 mcp.json：正主、同目录的跟随者、钉版的对照条目、
// 别的服务、PATH 上的命令，五种各一。
func (sb *rpSandbox) write(t *testing.T) {
	t.Helper()
	mgmt := filepath.Join(sb.dir, "jumpserver-mgmt-runtime", "20261224-133127", "jumpserver-mgmt")
	servers := map[string]any{
		"jms-exec":        map[string]any{"command": sb.cmd(sb.old), "env": map[string]any{"A": "1"}},
		"jms-exec-1060":   map[string]any{"command": sb.cmd(sb.old)},
		"jms-exec-canary": map[string]any{"command": sb.cmd(sb.pinned)},
		"jumpserver":      map[string]any{"command": mgmt},
		"on-path":         map[string]any{"command": "/usr/local/bin/" + testBin},
	}
	raw, err := json.Marshal(map[string]any{"mcpServers": servers})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sb.config, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// writeConfig 整份写进 {"mcpServers": …}。
func (sb *rpSandbox) writeConfig(t *testing.T, servers map[string]any) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"mcpServers": servers})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sb.config, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (sb *rpSandbox) servers(t *testing.T) map[string]map[string]any {
	t.Helper()
	raw, err := os.ReadFile(sb.config)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Servers map[string]map[string]any `json:"mcpServers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Servers
}

func (sb *rpSandbox) command(t *testing.T, name string) string {
	t.Helper()
	cmd, _ := sb.servers(t)[name]["command"].(string)
	return cmd
}

// repoint 迁移一次；stable 为空表示调用方没拿到可用的稳定指针。
func (sb *rpSandbox) repoint(t *testing.T, stable string) (*RepointResult, string, error) {
	t.Helper()
	var out bytes.Buffer
	res, err := Repoint(RepointOptions{
		Config: sb.config, ServerName: "jms-exec", Binary: sb.cmd(sb.new), Stable: stable, Stdout: &out,
	})
	return res, out.String(), err
}

func TestRepointFollowersGoToCurrentWhenCurrentReallyPointsThere(t *testing.T) {
	sb := newRepointSandbox(t)
	if err := os.Symlink(sb.new, filepath.Join(sb.root, "current")); err != nil {
		t.Fatal(err)
	}
	stable := sb.cmd("current")
	res, out, err := sb.repoint(t, stable)
	if err != nil {
		t.Fatal(err)
	}
	s := sb.servers(t)
	if got := sb.command(t, "jms-exec"); got != stable {
		t.Fatalf("jms-exec → %s; want the stable pointer %s", got, stable)
	}
	if env, _ := s["jms-exec"]["env"].(map[string]any); env["A"] != "1" {
		t.Fatalf("the entry's env was not preserved: %v", s["jms-exec"])
	}
	if got := sb.command(t, "jms-exec-1060"); got != stable { // 同目录的跟随者
		t.Fatalf("jms-exec-1060 → %s; it points at the same stamp, so it follows", got)
	}
	if got := sb.command(t, "jms-exec-canary"); got != sb.cmd(sb.pinned) { // 钉版
		t.Fatalf("the pinned entry was moved to %s", got)
	}
	if got := sb.command(t, "jumpserver"); !strings.HasSuffix(got, "/jumpserver-mgmt") { // 别的服务
		t.Fatalf("another service's entry was touched: %s", got)
	}
	if got := sb.command(t, "on-path"); got != "/usr/local/bin/"+testBin {
		t.Fatalf("an entry outside the runtime root was touched: %s", got)
	}
	slices.Sort(res.Changed)
	if strings.Join(res.Changed, ",") != "jms-exec,jms-exec-1060" || !strings.Contains(out, "钉版不动：jms-exec-canary") {
		t.Fatalf("changed %v, output:\n%s", res.Changed, out)
	}
	if res.Target != stable || res.Backup == "" {
		t.Fatalf("%+v; want the stable target and a backup", res)
	}
	backup, err := os.ReadFile(res.Backup)
	if err != nil || !strings.Contains(string(backup), sb.cmd(sb.old)) {
		t.Fatalf("backup %s should hold the pre-migration config: %v", res.Backup, err)
	}
	if fi, err := os.Stat(sb.config); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("a file holding credentials was written with mode %v, %v", fi, err)
	}
	// 幂等：第二次没什么可迁的，也不该再写文件。
	again, out, err := sb.repoint(t, stable)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Changed) != 0 || again.Backup != "" || !strings.Contains(out, "都已经指着") {
		t.Fatalf("%+v, output:\n%s; a second repoint must be a no-op", again, out)
	}
}

func TestRepointNeverPointsAConnectionAtACurrentThatIsNotAPointer(t *testing.T) {
	// current 是个真目录（publish 按设计拒绝换靶，且不算发布失败）⇒ 条目指时间戳路径。
	sb := newRepointSandbox(t)
	if err := os.Mkdir(filepath.Join(sb.root, "current"), 0o755); err != nil {
		t.Fatal(err)
	}
	res, out, err := sb.repoint(t, sb.cmd("current")) // 调用方把稳定指针照传了
	if err != nil {
		t.Fatal(err)
	}
	if got := sb.command(t, "jms-exec"); got != sb.cmd(sb.new) {
		t.Fatalf("jms-exec → %s; want the timestamp path", got)
	}
	if got := sb.command(t, "jms-exec-1060"); got != sb.cmd(sb.new) {
		t.Fatalf("jms-exec-1060 → %s; want the timestamp path", got)
	}
	if got := sb.command(t, "jms-exec-canary"); got != sb.cmd(sb.pinned) {
		t.Fatalf("the pinned entry was moved to %s", got)
	}
	if res.Target != sb.cmd(sb.new) || !strings.Contains(out, "current 没有指到") {
		t.Fatalf("%+v, output:\n%s", res, out)
	}
}

func TestRepointCurrentPointingSomewhereElseFallsBackToTheTimestampPath(t *testing.T) {
	sb := newRepointSandbox(t)
	if err := os.Symlink(sb.old, filepath.Join(sb.root, "current")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sb.repoint(t, sb.cmd("current")); err != nil {
		t.Fatal(err)
	}
	if got := sb.command(t, "jms-exec"); got != sb.cmd(sb.new) {
		t.Fatalf("jms-exec → %s; a current that points elsewhere must not be used", got)
	}
}

func TestRepointWithoutAnyCurrentPointerStillFollowsTheNewRelease(t *testing.T) {
	sb := newRepointSandbox(t)
	if _, _, err := sb.repoint(t, ""); err != nil {
		t.Fatal(err)
	}
	if got := sb.command(t, "jms-exec"); got != sb.cmd(sb.new) {
		t.Fatalf("jms-exec → %s; want the new timestamp path", got)
	}
}

func TestRepointRefusesToRewriteAConfigWithComments(t *testing.T) {
	// 带注释的配置：写回会丢注释 ⇒ 停住，文件一个字不动（手工改）。
	sb := newRepointSandbox(t)
	text := "{\n  // 注释\n  \"mcpServers\": {\"jms-exec\": {\"command\": \"" + sb.cmd(sb.old) + "\"}}\n}\n"
	if err := os.WriteFile(sb.config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sb.repoint(t, ""); err == nil || !strings.Contains(err.Error(), "含注释") {
		t.Fatalf("a commented config must be refused, got %v", err)
	}
	if raw, _ := os.ReadFile(sb.config); string(raw) != text {
		t.Fatalf("the commented config was rewritten:\n%s", raw)
	}
}

func TestRepointStopsWhenTheServerOrTheConfigIsMissing(t *testing.T) {
	sb := newRepointSandbox(t)
	if _, err := Repoint(RepointOptions{Config: sb.config, ServerName: "nope", Binary: sb.cmd(sb.new)}); err == nil ||
		!strings.Contains(err.Error(), `找不到 server "nope"`) {
		t.Fatalf("a missing server entry must stop the migration, got %v", err)
	}
	missing := filepath.Join(sb.dir, "missing.json")
	if _, err := Repoint(RepointOptions{Config: missing, ServerName: "jms-exec", Binary: sb.cmd(sb.new)}); err == nil {
		t.Fatal("a missing config must be an error")
	}
	if _, _, err := EntryEnv(missing, "jms-exec"); err == nil {
		t.Fatal("EntryEnv on a missing config must be an error")
	}
}

func TestRepointLeavesAnEntryAlreadyOnCurrentAlone(t *testing.T) {
	// 已经指着 current 的条目：current 可用 ⇒ 它本来就是目标，不用改；current 不可用
	// ⇒ 它算钉版（指着一条此刻用不了的路径），不动，但要列出来。
	sb := newRepointSandbox(t)
	stable := sb.cmd("current")
	sb.writeExtra(t, "legacy", stable)
	if err := os.Symlink(sb.new, filepath.Join(sb.root, "current")); err != nil {
		t.Fatal(err)
	}
	res, _, err := sb.repoint(t, stable)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(res.Changed, "legacy") || sb.command(t, "legacy") != stable {
		t.Fatalf("%+v; an entry already on current needs no change", res)
	}
}

func TestRepointCountsAnEntryOnAnUnusableCurrentAsPinned(t *testing.T) {
	sb := newRepointSandbox(t)
	stable := sb.cmd("current")
	sb.writeExtra(t, "legacy", stable)
	res, _, err := sb.repoint(t, "") // current 根本不存在
	if err != nil {
		t.Fatal(err)
	}
	if sb.command(t, "legacy") != stable || !slices.Contains(res.Pinned, "legacy: "+stable) {
		t.Fatalf("%+v (legacy → %s); it must stay put and be listed as pinned", res, sb.command(t, "legacy"))
	}
}

func (sb *rpSandbox) writeExtra(t *testing.T, name, command string) {
	t.Helper()
	servers := sb.servers(t)
	servers[name] = map[string]any{"command": command}
	raw, err := json.Marshal(map[string]any{"mcpServers": servers})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sb.config, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRepointResultJSONNeverCarriesTheEntryEnv(t *testing.T) {
	// 正主条目的 env 里是凭据；机读的结论会被人抄进日志、贴进对话 ⇒ 一个字都不许带。
	sb := newRepointSandbox(t)
	if err := os.Symlink(sb.new, filepath.Join(sb.root, "current")); err != nil {
		t.Fatal(err)
	}
	servers := sb.servers(t)
	servers["jms-exec"]["env"] = map[string]any{"JUMPSERVER_TOKEN": "a-secret-worth-keeping"}
	raw, err := json.Marshal(map[string]any{"mcpServers": servers})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sb.config, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	res, _, err := sb.repoint(t, sb.cmd("current"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Env["JUMPSERVER_TOKEN"] != "a-secret-worth-keeping" {
		t.Fatalf("the caller still gets the env block: %v", res.Env)
	}
	out, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "a-secret-worth-keeping") || strings.Contains(string(out), "JUMPSERVER_TOKEN") {
		t.Fatalf("the JSON result leaks the entry's env: %s", out)
	}
}

func TestEntryEnvReadsTheServerBlock(t *testing.T) {
	sb := newRepointSandbox(t)
	env, notStrings, err := EntryEnv(sb.config, "jms-exec")
	if err != nil || len(env) != 1 || env["A"] != "1" || len(notStrings) != 0 {
		t.Fatalf("EntryEnv = %v, %v, %v; want the entry's env block", env, notStrings, err)
	}
	if env, _, err = EntryEnv(sb.config, "jms-exec-1060"); err != nil || env == nil || len(env) != 0 {
		t.Fatalf("EntryEnv = %v, %v; want an empty block, not an error", env, err)
	}
}

func TestEntryEnvNamesTheValuesThatAreNotStrings(t *testing.T) {
	// env 里不是字符串的值带不上（MCP 的 env 值该是字符串）⇒ 把键报回来，
	// 别让启动自检在一个比真实启动少几个变量的环境里悄悄过掉。
	sb := newRepointSandbox(t)
	servers := sb.servers(t)
	servers["jms-exec"]["env"] = map[string]any{"A": "1", "N": 5, "FLAG": true}
	raw, err := json.Marshal(map[string]any{"mcpServers": servers})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sb.config, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	env, notStrings, err := EntryEnv(sb.config, "jms-exec")
	if err != nil || len(env) != 1 || env["A"] != "1" || strings.Join(notStrings, ",") != "FLAG,N" {
		t.Fatalf("env %v, notStrings %v, %v; want the string values and the other keys named", env, notStrings, err)
	}
}

func TestEntryEnvSaysWhenTheFileIsMissing(t *testing.T) {
	// 「文件不存在」说成「不是合法 JSON」会把人引去查格式。
	_, _, err := EntryEnv(filepath.Join(t.TempDir(), "missing.json"), "jms-exec")
	if err == nil || !strings.Contains(err.Error(), "不存在") || strings.Contains(err.Error(), "不是合法 JSON") {
		t.Fatalf("%v; a missing file is missing, not malformed", err)
	}
	sb := newRepointSandbox(t)
	if err := os.WriteFile(sb.config, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := EntryEnv(sb.config, "jms-exec"); err == nil || !strings.Contains(err.Error(), "不是合法 JSON") {
		t.Fatalf("%v; a malformed file is called malformed", err)
	}
	missing := filepath.Join(t.TempDir(), "missing.json")
	if _, err := Repoint(RepointOptions{Config: missing, ServerName: "jms-exec"}); err == nil ||
		!strings.Contains(err.Error(), "不存在") || strings.Contains(err.Error(), "不是合法 JSON") {
		t.Fatalf("%v; Repoint names a missing file too", err)
	}
}

func TestRepointRewritesArgvFormCommands(t *testing.T) {
	// MiMo 等客户端把 command 写成 argv 数组：可执行文件在第 0 个。清理认得这个
	// 形态，迁移也必须认 —— 此前只处理字符串：这种条目既不改写、也不列进钉版，
	// 正主永远钉在旧版，而迁移还报「都已经指着（不用改）」。
	sb := newRepointSandbox(t)
	if err := os.Symlink(sb.new, filepath.Join(sb.root, "current")); err != nil {
		t.Fatal(err)
	}
	sb.writeConfig(t, map[string]any{
		"jms-exec":        map[string]any{"command": []any{sb.cmd(sb.old), "serve", "--verbose"}, "env": map[string]any{"A": "1"}},
		"jms-exec-1060":   map[string]any{"command": []any{sb.cmd(sb.old)}},
		"jms-exec-canary": map[string]any{"command": []any{sb.cmd(sb.pinned), "serve"}},
	})
	res, out, err := sb.repoint(t, sb.cmd("current"))
	if err != nil {
		t.Fatal(err)
	}
	stable := filepath.Join(sb.root, "current", testBin)
	if strings.Join(res.Changed, ",") != "jms-exec,jms-exec-1060" ||
		strings.Join(res.Pinned, "|") != "jms-exec-canary: "+sb.cmd(sb.pinned) {
		t.Fatalf("changed %v, pinned %v", res.Changed, res.Pinned)
	}
	if strings.Contains(out, "都已经指着") {
		t.Fatalf("it claimed nothing needed changing:\n%s", out)
	}
	want := map[string]string{
		"jms-exec":        stable + " serve --verbose", // 只换第 0 个元素：其余参数留着
		"jms-exec-1060":   stable,
		"jms-exec-canary": sb.cmd(sb.pinned) + " serve",
	}
	servers := sb.servers(t)
	for name, want := range want {
		got, _ := servers[name]["command"].([]any)
		if strings.Join(toStrings(got), " ") != want {
			t.Fatalf("%s → %v; want %q", name, got, want)
		}
	}
}

func toStrings(v []any) []string {
	out := make([]string, 0, len(v))
	for _, x := range v {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

func TestRepointTreatsATildeLiteralUnderTheRootAsAFollower(t *testing.T) {
	// command 写成 `~/.local/…-runtime/<时间戳>/<二进制>`：清理那一侧是展开 `~`
	// 之后才认的 ⇒ 迁移这边也展开。不展开，这种条目既不迁、也不列进钉版，
	// 静默留在旧版 —— 两侧判据必须是同一个。
	sb := newRepointSandbox(t)
	if err := os.Symlink(sb.new, filepath.Join(sb.root, "current")); err != nil {
		t.Fatal(err)
	}
	tilde := func(stamp string) string {
		return "~/" + filepath.Base(sb.root) + "/" + stamp + "/" + testBin
	}
	sb.writeConfig(t, map[string]any{
		"jms-exec":        map[string]any{"command": tilde(sb.old)},
		"jms-exec-string": map[string]any{"command": sb.cmd(sb.old)}, // 与正主同一个时间戳 ⇒ 跟随者
		"jms-exec-canary": map[string]any{"command": tilde(sb.pinned)},
	})
	var out bytes.Buffer
	res, err := Repoint(RepointOptions{Config: sb.config, ServerName: "jms-exec", Home: sb.dir,
		Binary: sb.cmd(sb.new), Stable: sb.cmd("current"), Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	stable := filepath.Join(sb.root, "current", testBin)
	if strings.Join(res.Changed, ",") != "jms-exec,jms-exec-string" ||
		strings.Join(res.Pinned, "|") != "jms-exec-canary: "+sb.cmd(sb.pinned) {
		t.Fatalf("changed %v, pinned %v", res.Changed, res.Pinned)
	}
	if got := sb.command(t, "jms-exec"); got != stable {
		t.Fatalf("jms-exec → %s; want %s", got, stable)
	}
	if got := sb.command(t, "jms-exec-canary"); got != tilde(sb.pinned) {
		t.Fatalf("the pinned entry was rewritten: %s", got)
	}
}

func TestPinnedHintNamesTheStablePointerWithoutRewriting(t *testing.T) {
	sb := newSandbox(t)
	sb.stamp(t, "20260101-000001")
	stampPath := sb.at("20260101-000001")
	stable := filepath.Join(sb.root, "current", testBin)
	if hint := PinnedHint(stampPath); !strings.Contains(hint, stable) {
		t.Fatalf("PinnedHint = %q; want it to name %s", hint, stable)
	}
	for _, notPinned := range []string{stable, filepath.Join(sb.dir, testBin), "/usr/local/bin/" + testBin} {
		if hint := PinnedHint(notPinned); hint != "" {
			t.Fatalf("PinnedHint(%s) = %q; only a timestamp path is a pin", notPinned, hint)
		}
	}

	// Install 只提示、不改写：装出来的条目仍然指着传进去的时间戳路径（钉一版是正当需求）。
	cfg := filepath.Join(sb.dir, "zcode.json")
	var out bytes.Buffer
	err := Install(InstallOptions{
		Manifest: testManifest(), Root: sb.dir, Clients: []string{"zcode"}, ConfigPath: cfg,
		URL: "https://jms.example.com", Binary: stampPath, Write: true,
		LookupEnv: envMap("JUMPSERVER_EXEC_TOKEN", "test-token"), Home: sb.home, Stdout: &out,
	})
	if err != nil {
		t.Fatal(err)
	}
	servers := readJSON(t, cfg)["mcp"].(map[string]any)["servers"].(map[string]any)
	if got := servers["jms-exec"].(map[string]any)["command"]; got != stampPath {
		t.Fatalf("the entry's command was rewritten to %v; the explicit path must stand", got)
	}
	if !strings.Contains(out.String(), "⚠️ --binary 指向时间戳目录") {
		t.Fatalf("Install said nothing about the pin:\n%s", out.String())
	}

	// Build 同理：插件清单里烘的仍是传进去的路径，提示把它叫出来。
	fixture := t.TempDir()
	root := setupRepoFixture(t, fixture, false)
	out.Reset()
	if err := Build(BuildOptions{
		Manifest: testManifest(), Root: root, Binary: stampPath, Out: filepath.Join(fixture, "dist"), Stdout: &out,
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "⚠️ --binary 指向时间戳目录") {
		t.Fatalf("Build said nothing about the pin:\n%s", out.String())
	}
	if got := readJSON(t, filepath.Join(fixture, "dist", "manifest.json"))["binary"]; got != stampPath {
		t.Fatalf("the bundle's binary path was rewritten to %v", got)
	}
}

func TestEveryClientConfigIsAmongTheReaders(t *testing.T) {
	// 「装到哪」（clientTable）与「去哪找」（readerGlobs）是同一件事的两面：哪个
	// 客户端的落点不在这张表里，刚装好的连接文件清理时就保护不到 ⇒ 挨个落一份，
	// 扫描必须都认得。
	sb := newSandbox(t)
	sb.stamp(t, "20260101-000001")
	o := RuntimeOptions{
		BinaryName: testBin, Root: sb.root, Home: sb.home, Cwd: sb.dir,
		LookupEnv: func(string) string { return "" }, Stdout: io.Discard,
	}
	if err := o.setDefaults(); err != nil {
		t.Fatal(err)
	}
	if o.mcpConfig() != filepath.Join(sb.home, ".minimax", "mcp.json") {
		t.Fatalf("the canonical config defaults to %s; MiniMax's install path must be it", o.mcpConfig())
	}
	locations := map[string]string{"codebuddy (user scope)": filepath.Join(sb.home, ".codebuddy.json")}
	install := &InstallOptions{Manifest: testManifest(), Home: sb.home, Cwd: sb.dir, Root: sb.dir}
	for name, spec := range clientTable(install) {
		locations[name] = spec.path(install)
	}
	for label, path := range locations {
		body := `{"x":{"command":"` + sb.at("20260101-000001") + `"}}`
		if label == "mimo" {
			body = "{\n  // jsonc\n  \"mcp\": {\"x\": {\"command\": \"" + sb.at("20260101-000001") + "\"}}\n}\n"
		}
		writeFile(t, path, body)
		o.Stdout = io.Discard
		rows := o.scanReaders().Rows
		if !slices.ContainsFunc(rows, func(r ReaderRow) bool { return r.File == path }) {
			t.Errorf("%s: a connection file installed at %s is not among the readers "+
				"(pruning would not protect what it points at)", label, path)
		}
	}
}

func TestJSONResultsCarryEmptyListsNotNulls(t *testing.T) {
	// 发版链按字段读 --json：空集合写成 null 会让「迁移了 0 条」变成「没有这个字段」。
	sb := newRepointSandbox(t)
	if err := os.Symlink(sb.new, filepath.Join(sb.root, "current")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sb.repoint(t, sb.cmd("current")); err != nil {
		t.Fatal(err)
	}
	again, _, err := sb.repoint(t, sb.cmd("current"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(again)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"changed":[]`) || strings.Contains(string(raw), "null") {
		t.Fatalf("%s; an empty change list must be [], and null must appear nowhere", raw)
	}
}

func TestTheJSONContractNamesEveryKeyExactly(t *testing.T) {
	// 发版链（script/release.py）按键名读这份 JSON —— 跨语言的契约，编译器不管。
	// 这里把键集钉死：改了 tag，这条先红；不然 release.py 那边是静默读空。
	keys := func(t *testing.T, v any) string {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		return strings.Join(sortedKeys(doc), ",")
	}
	nested := func(t *testing.T, v any, field, want string) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		var inner any
		if err := json.Unmarshal(doc[field], &inner); err != nil {
			t.Fatal(err)
		}
		if got := keys(t, inner); got != want {
			t.Fatalf("%s keys = %s; want %s", field, got, want)
		}
	}
	pub := &PublishResult{OK: true, Source: "s", Binary: "b", Stamp: "x", Current: "c", CurrentPointed: true, CurrentWhy: "w",
		Launch:     LaunchResult{OK: true, Answered: true, Reason: "r"},
		Provenance: Provenance{Known: true, Revision: "rev", Modified: true},
		Pruned:     []string{}, KeptPointed: map[string][]string{"s": {"f"}}, PruneSkipped: "s", PruneFailed: map[string]string{},
		ConnectionPath: "cp",
		Repoint:        &RepointResult{Target: "t", Changed: []string{}, Pinned: []string{}, Backup: "bk", Env: map[string]string{"THE_TOKEN": "x"}},
		RepointError:   "e"}
	if got := keys(t, pub); got != "binary,connection_path,current,current_pointed,current_why,kept_pointed,launch,ok,"+
		"provenance,prune_failed,prune_skipped,pruned,repoint,repoint_error,source,stamp" {
		t.Fatalf("PublishResult keys = %s", got)
	}
	nested(t, pub, "launch", "answered,ok,reason")
	nested(t, pub, "provenance", "known,modified,revision")
	nested(t, pub, "repoint", "backup,changed,pinned,target") // 没有 env：里面是凭据
	st := &StatusResult{Current: "c", CurrentLink: "l", Stamps: []string{}, Rows: []ReaderRow{}, Unreadable: []string{"u"}, Missing: 1}
	if got := keys(t, st); got != "current,current_link,missing,rows,stamps,unreadable" {
		t.Fatalf("StatusResult keys = %s", got)
	}
}

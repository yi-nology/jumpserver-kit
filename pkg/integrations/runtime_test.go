package integrations

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// 运行时目录的回归测试：清理不删「还有人指着」的目录、current 的换靶。
//
// 为什么盯这两件事：清理会**删目录**。它曾经只保护 ~/.minimax/mcp.json 指着的
// 那一份，于是插件缓存里钉着旧目录的连接被连根清掉，下一次启动就是 ENOENT。
// 这里不看真机上的任何连接文件：家目录与运行时根都在临时目录里。

const testBin = "jumpserver-exec"

type rtSandbox struct {
	dir    string
	home   string
	root   string
	config string
	env    map[string]string
	out    *bytes.Buffer
}

func newSandbox(t *testing.T) *rtSandbox {
	t.Helper()
	dir := t.TempDir()
	sb := &rtSandbox{
		dir:    dir,
		home:   filepath.Join(dir, "home"),
		root:   filepath.Join(dir, testBin+"-runtime"),
		config: filepath.Join(dir, "mcp.json"),
		env:    map[string]string{},
	}
	if err := os.MkdirAll(sb.home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sb.root, 0o755); err != nil {
		t.Fatal(err)
	}
	sb.writeConfig(t, map[string]any{})
	return sb
}

// opts 给出一份指向沙箱的配置；输出落到 sb.out。
func (sb *rtSandbox) opts() RuntimeOptions {
	sb.out = &bytes.Buffer{}
	return RuntimeOptions{
		BinaryName: testBin, Root: sb.root, MCPConfig: sb.config,
		Home: sb.home, Cwd: sb.dir,
		LookupEnv: func(k string) string { return sb.env[k] },
		Stdout:    sb.out,
	}
}

// ready 是 setDefaults 之后的配置（直接调内部方法的那几条测试用）。
func (sb *rtSandbox) ready(t *testing.T) *RuntimeOptions {
	t.Helper()
	o := sb.opts()
	if err := o.setDefaults(); err != nil {
		t.Fatal(err)
	}
	return &o
}

func (sb *rtSandbox) writeConfig(t *testing.T, servers map[string]any) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"mcpServers": servers})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sb.config, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (sb *rtSandbox) writeRawConfig(t *testing.T, text string) {
	t.Helper()
	if err := os.WriteFile(sb.config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (sb *rtSandbox) stamp(t *testing.T, name string) string {
	t.Helper()
	d := filepath.Join(sb.root, name)
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, testBin), []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return d
}

func (sb *rtSandbox) at(stamp string) string {
	return filepath.Join(sb.root, stamp, testBin)
}

func (sb *rtSandbox) extraReader(t *testing.T, name, text string) string {
	t.Helper()
	path := filepath.Join(sb.dir, name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	sb.env["JMS_RUNTIME_READERS"] = path
	return path
}

// scriptBinary 写一个假的「服务二进制」（shell 脚本），可执行。
func scriptBinary(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func fiveStamps(t *testing.T, sb *rtSandbox) []string {
	t.Helper()
	var stamps []string
	for i := 1; i <= 5; i++ {
		s := "20260101-00000" + string(rune('0'+i))
		sb.stamp(t, s)
		stamps = append(stamps, s)
	}
	return stamps
}

// ---- 清理：删的都是**没人指向**的旧副本 -------------------------------------

func TestPruneKeepsLastThreeAndTheOneJustPublished(t *testing.T) {
	sb := newSandbox(t)
	stamps := fiveStamps(t, sb)
	po := sb.ready(t).prune(sb.at(stamps[4]))
	pruned, _, skipped := po.Pruned, po.Kept, po.Skipped
	if skipped != "" || !reflect.DeepEqual(pruned, stamps[:2]) {
		t.Fatalf("pruned %v, skipped %q; want %v pruned", pruned, skipped, stamps[:2])
	}
	if got := sb.ready(t).stampDirs(); !reflect.DeepEqual(got, stamps[2:]) {
		t.Fatalf("left %v, want %v", got, stamps[2:])
	}
}

func TestPruneKeepsAStampAConnectionFileStillPointsAt(t *testing.T) {
	sb := newSandbox(t)
	stamps := fiveStamps(t, sb)
	sb.writeConfig(t, map[string]any{"jms-exec": map[string]any{"command": sb.at(stamps[0])}})
	po := sb.ready(t).prune(sb.at(stamps[4]))
	pruned, kept, _ := po.Pruned, po.Kept, po.Skipped
	if slices.Contains(pruned, stamps[0]) {
		t.Fatalf("pruned a stamp a connection file still points at: %v", pruned)
	}
	if !reflect.DeepEqual(kept[stamps[0]], []string{sb.config}) {
		t.Fatalf("kept map = %v; want %s → [%s]", kept, stamps[0], sb.config)
	}
	if got := sb.ready(t).stampDirs(); !reflect.DeepEqual(got, append([]string{stamps[0]}, stamps[2:]...)) {
		t.Fatalf("left %v", got)
	}
}

func TestPruneKeepsAStampPointedAtByAnExtraReader(t *testing.T) {
	sb := newSandbox(t)
	stamps := fiveStamps(t, sb)
	sb.extraReader(t, "plugin.mcp.json", `{"mcpServers":{"x":{"command":"`+sb.at(stamps[1])+`"}}}`)
	po := sb.ready(t).prune(sb.at(stamps[4]))
	pruned, _, skipped := po.Pruned, po.Kept, po.Skipped
	if skipped != "" || slices.Contains(pruned, stamps[1]) {
		t.Fatalf("pruned %v (skipped %q); %s is pointed at by JMS_RUNTIME_READERS", pruned, skipped, stamps[1])
	}
}

func TestPruneKeepsAStampReachedThroughAnAlias(t *testing.T) {
	// command 写的是个别名软链（字面上不在运行时根下），解析后落在旧目录里 ⇒ 同样有人用。
	sb := newSandbox(t)
	stamps := fiveStamps(t, sb)
	alias := filepath.Join(sb.dir, "jms-alias")
	if err := os.Symlink(sb.at(stamps[0]), alias); err != nil {
		t.Fatal(err)
	}
	sb.writeConfig(t, map[string]any{"jms-exec": map[string]any{"command": alias}})
	po := sb.ready(t).prune(sb.at(stamps[4]))
	pruned, _, _ := po.Pruned, po.Kept, po.Skipped
	if slices.Contains(pruned, stamps[0]) {
		t.Fatalf("pruned a stamp reached through an alias: %v", pruned)
	}
}

func TestPruneIgnoresOtherServicesAndThePath(t *testing.T) {
	// 别的服务的运行时目录、PATH 上的命令：不是本服务的版本，不参与保护。
	sb := newSandbox(t)
	stamps := fiveStamps(t, sb)
	sb.writeConfig(t, map[string]any{
		"jumpserver": map[string]any{"command": "/x/jumpserver-mgmt-runtime/" + stamps[0] + "/jumpserver-mgmt"},
		"on-path":    map[string]any{"command": "/usr/local/bin/" + testBin},
	})
	pointed, why := sb.ready(t).referencedStamps()
	if why != "" || len(pointed) != 0 {
		t.Fatalf("pointed %v (why %q); want nothing", pointed, why)
	}
	po := sb.ready(t).prune(sb.at(stamps[4]))
	pruned, _, _ := po.Pruned, po.Kept, po.Skipped
	if !reflect.DeepEqual(pruned, stamps[:2]) {
		t.Fatalf("pruned %v", pruned)
	}
}

func TestCurrentIsNotAVersionAndItsTargetIsKept(t *testing.T) {
	sb := newSandbox(t)
	stamps := fiveStamps(t, sb)
	oldest := "20251231-235959"
	sb.stamp(t, oldest)
	o := sb.ready(t)
	if why := o.pointCurrent(oldest); why != "" {
		t.Fatalf("pointCurrent: %s", why)
	}
	po := o.prune(sb.at(stamps[4]))
	pruned, _, _ := po.Pruned, po.Kept, po.Skipped
	// 六个时间戳目录：最近的 3 个 + current 指着的最老那个；current 自己不占名额。
	if !reflect.DeepEqual(pruned, stamps[:2]) {
		t.Fatalf("pruned %v; current's target must stay", pruned)
	}
	if got := o.stampDirs(); !reflect.DeepEqual(got, append([]string{oldest}, stamps[2:]...)) {
		t.Fatalf("left %v", got)
	}
}

func TestPruneSkipsTheWholeRoundWhenTheConfigIsUnreadable(t *testing.T) {
	sb := newSandbox(t)
	stamps := fiveStamps(t, sb)
	if err := os.Remove(sb.config); err != nil {
		t.Fatal(err)
	}
	po := sb.ready(t).prune(sb.at(stamps[4]))
	pruned, _, skipped := po.Pruned, po.Kept, po.Skipped
	if skipped == "" || len(pruned) != 0 {
		t.Fatalf("pruned %v, skipped %q; want nothing pruned and a reason", pruned, skipped)
	}
	if !strings.Contains(skipped, "not JSON (or missing)") {
		t.Fatalf("reason %q should name the unreadable config", skipped)
	}
	if got := sb.ready(t).stampDirs(); !reflect.DeepEqual(got, stamps) {
		t.Fatalf("left %v", got)
	}
}

func TestPruneSkipsTheWholeRoundWhenTheConfigIsNotJSON(t *testing.T) {
	sb := newSandbox(t)
	stamps := fiveStamps(t, sb)
	sb.writeRawConfig(t, "{ not json")
	po := sb.ready(t).prune(sb.at(stamps[4]))
	pruned, _, skipped := po.Pruned, po.Kept, po.Skipped
	if skipped == "" || len(pruned) != 0 {
		t.Fatalf("pruned %v, skipped %q; want nothing pruned", pruned, skipped)
	}
	if got := sb.ready(t).stampDirs(); !reflect.DeepEqual(got, stamps) {
		t.Fatalf("left %v", got)
	}
}

func TestPruneSkipsTheWholeRoundWhenAReaderIsUnreadable(t *testing.T) {
	// 读不了的连接文件不知道指着谁 ⇒ 往安全的一边：这一轮什么都不删。
	if os.Geteuid() == 0 {
		t.Skip("root 读得了任何文件，这条测不出来")
	}
	sb := newSandbox(t)
	stamps := fiveStamps(t, sb)
	locked := sb.extraReader(t, "locked.mcp.json", `{"mcpServers":{"x":{"command":"`+sb.at(stamps[0])+`"}}}`)
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o600) })
	po := sb.ready(t).prune(sb.at(stamps[4]))
	pruned, _, skipped := po.Pruned, po.Kept, po.Skipped
	if skipped == "" || len(pruned) != 0 || !strings.Contains(skipped, "cannot read") {
		t.Fatalf("pruned %v, skipped %q; want the whole round skipped", pruned, skipped)
	}
	res, err := Status(sb.opts())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Unreadable) != 1 || !strings.Contains(sb.out.String(), "读不了") {
		t.Fatalf("unreadable %v, output:\n%s", res.Unreadable, sb.out.String())
	}
}

// ---- 稳定指针：换靶要原子、要相对、不许盖住真目录 ----------------------------

func TestRepointIsRelativeAndLeavesNoTempFile(t *testing.T) {
	sb := newSandbox(t)
	sb.stamp(t, "20260101-000001")
	sb.stamp(t, "20260101-000002")
	o := sb.ready(t)
	if why := o.pointCurrent("20260101-000001"); why != "" {
		t.Fatal(why)
	}
	if target, err := os.Readlink(o.currentLink()); err != nil || target != "20260101-000001" {
		t.Fatalf("readlink = %q, %v; want a relative target", target, err)
	}
	if why := o.pointCurrent("20260101-000002"); why != "" {
		t.Fatal(why)
	}
	if got := o.currentTarget(); got != "20260101-000002" {
		t.Fatalf("currentTarget = %q", got)
	}
	want := []string{"20260101-000001", "20260101-000002", "current"}
	if got := listDir(t, sb.root); !reflect.DeepEqual(got, want) {
		t.Fatalf("root has %v, want %v (no temp link left)", got, want)
	}
}

func TestNeverClobbersSomethingRealNamedCurrent(t *testing.T) {
	// current 这个名字已经被真东西占着（目录 / 普通文件）⇒ 不动它，说出原因。
	// ⚠️ 普通文件那一条才是这道防线真正挡的：目录是操作系统替我们挡的
	// （rename 不能拿软链盖目录），而拿软链盖一个**文件**，Unix 是允许的。
	t.Run("directory", func(t *testing.T) {
		sb := newSandbox(t)
		real := filepath.Join(sb.root, "current")
		if err := os.Mkdir(real, 0o755); err != nil {
			t.Fatal(err)
		}
		if why := sb.ready(t).pointCurrent("20260101-000001"); why == "" {
			t.Fatal("pointCurrent reported success over a real directory named current")
		}
		if fi, err := os.Lstat(real); err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("the real directory was replaced: %v, %v", fi, err)
		}
	})
	t.Run("file", func(t *testing.T) {
		sb := newSandbox(t)
		real := filepath.Join(sb.root, "current")
		if err := os.WriteFile(real, []byte("keep me\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if why := sb.ready(t).pointCurrent("20260101-000001"); why == "" {
			t.Fatal("pointCurrent reported success over a real file named current")
		}
		if raw, err := os.ReadFile(real); err != nil || string(raw) != "keep me\n" {
			t.Fatalf("the real file named current was replaced: %q, %v", raw, err)
		}
		if fi, err := os.Lstat(real); err != nil || fi.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("current became a symlink: %v, %v", fi, err)
		}
	})
}

func TestPointRejectsBadInputWithoutCreatingTheLink(t *testing.T) {
	sb := newSandbox(t)
	sb.stamp(t, "20260101-000001")
	for _, bad := range []string{"not-a-stamp", "", "20260101-00001x"} {
		_, err := Point(sb.opts(), bad)
		var ue *UsageError
		if !errors.As(err, &ue) {
			t.Fatalf("Point(%q) = %v; want a usage error", bad, err)
		}
	}
	_, err := Point(sb.opts(), "20260101-000000")
	if err == nil {
		t.Fatal("Point at a missing stamp succeeded; want a plain error")
	}
	var ue *UsageError
	if errors.As(err, &ue) {
		t.Fatal("a missing stamp is a runtime failure, not a usage error")
	}
	if _, err := os.Lstat(sb.ready(t).currentLink()); !os.IsNotExist(err) {
		t.Fatalf("a rejected Point created the link (%v)", err)
	}
	res, err := Point(sb.opts(), "20260101-000001")
	if err != nil {
		t.Fatalf("Point at an existing stamp: %v", err)
	}
	// 结论是机读的（`runtime point --json`）：换到了哪、current 实际指着哪。
	if res == nil || res.Stamp != "20260101-000001" || res.Current != "20260101-000001" || res.Link != sb.ready(t).currentLink() {
		t.Fatalf("%+v; the result must say where current points now", res)
	}
	if got := sb.ready(t).currentTarget(); got != "20260101-000001" {
		t.Fatalf("current → %q", got)
	}
}

func TestPointResultJSONCarriesEveryField(t *testing.T) {
	raw, err := json.Marshal(&PointResult{Stamp: "a", Current: "b", Link: "c"})
	if err != nil || string(raw) != `{"stamp":"a","current":"b","current_link":"c"}` {
		t.Fatalf("%s, %v", raw, err)
	}
}

func TestStatusNamesTheConnectionFileWhoseBinaryIsGone(t *testing.T) {
	sb := newSandbox(t)
	sb.stamp(t, "20260101-000001")
	if why := sb.ready(t).pointCurrent("20260101-000001"); why != "" {
		t.Fatal(why)
	}
	live := filepath.Join(sb.root, "current", testBin)
	dead := sb.at("20260101-000000")
	sb.writeConfig(t, map[string]any{
		"jms-exec":     map[string]any{"command": live},
		"jms-exec-old": map[string]any{"command": dead},
	})
	res, err := Status(sb.opts())
	if err != nil {
		t.Fatal(err)
	}
	if res.Missing != 1 || res.Current != "20260101-000001" {
		t.Fatalf("result %+v", res)
	}
	for _, want := range []string{"jms-exec-old", "MISSING", "20260101-000001 ←current"} {
		if !strings.Contains(sb.out.String(), want) {
			t.Fatalf("status output lacks %q:\n%s", want, sb.out.String())
		}
	}

	sb.writeConfig(t, map[string]any{"jms-exec": map[string]any{"command": live}})
	res, err = Status(sb.opts())
	if err != nil {
		t.Fatal(err)
	}
	if res.Missing != 0 || strings.Contains(sb.out.String(), "MISSING") {
		t.Fatalf("result %+v, output:\n%s", res, sb.out.String())
	}
}

func TestTextOnlyReaderIsScannedForPaths(t *testing.T) {
	sb := newSandbox(t)
	sb.stamp(t, "20260101-000001")
	cmd := sb.at("20260101-000001")
	sb.extraReader(t, "mimocode.jsonc", "{\n  // comment\n  \"args\": [\""+cmd+"\"]\n}\n")
	rows := sb.ready(t).scanReaders().Rows
	if len(rows) != 1 || rows[0].Name != "" || rows[0].Ref != "20260101-000001" || rows[0].Exists == nil || !*rows[0].Exists {
		t.Fatalf("rows = %+v; want one unnamed text row", rows)
	}
}

// ---- 独立审阅（2026-12-25）逐条打出来的边角 ---------------------------------
// 每条对应一个曾经真能踩到的调用序列。

func TestFailedRepointLeavesTheOldPointerInPlace(t *testing.T) {
	// 换靶必须「先建新链再 rename」：中途失败时旧靶还在，current 不出现空窗。
	sb := newSandbox(t)
	sb.stamp(t, "20260101-000001")
	sb.stamp(t, "20260101-000002")
	o := sb.ready(t)
	if why := o.pointCurrent("20260101-000001"); why != "" {
		t.Fatal(why)
	}
	realSymlink := osSymlink
	osSymlink = func(_, _ string) error { return errors.New("simulated: symlink failed") }
	t.Cleanup(func() { osSymlink = realSymlink })
	if why := o.pointCurrent("20260101-000002"); why == "" {
		t.Fatal("a failed symlink was reported as success")
	}
	if got := o.currentTarget(); got != "20260101-000001" {
		t.Fatalf("current → %q; the old pointer must stay", got)
	}
	want := []string{"20260101-000001", "20260101-000002", "current"}
	if got := listDir(t, sb.root); !reflect.DeepEqual(got, want) {
		t.Fatalf("root has %v, want %v", got, want)
	}
}

func TestStaleTempLinkIsCleanedUp(t *testing.T) {
	// 上次崩在 symlink 与 rename 之间留下的临时软链，下次换靶顺手清掉。
	sb := newSandbox(t)
	sb.stamp(t, "20260101-000001")
	if err := os.Symlink("20260101-000001", filepath.Join(sb.root, ".current.tmp-999999")); err != nil {
		t.Fatal(err)
	}
	staleTempAge = 0 // 这一条链是「上一个发布者留下的」：够旧了
	t.Cleanup(func() { staleTempAge = time.Minute })
	if why := sb.ready(t).pointCurrent("20260101-000001"); why != "" {
		t.Fatal(why)
	}
	want := []string{"20260101-000001", "current"}
	if got := listDir(t, sb.root); !reflect.DeepEqual(got, want) {
		t.Fatalf("root has %v, want %v", got, want)
	}
}

func TestPointCurrentLeavesAFreshTempLinkOfAnotherPublisherAlone(t *testing.T) {
	// 一次换靶从建临时软链到 rename 只有几十微秒 ⇒ 刚建的临时软链只可能是
	// **另一个发布者正在用的**。删了它，对方 rename 时就找不到自己的软链。
	sb := newSandbox(t)
	sb.stamp(t, "20260101-000001")
	fresh := filepath.Join(sb.root, ".current.tmp-888888-fresh")
	if err := os.Symlink("20260101-000001", fresh); err != nil {
		t.Fatal(err)
	}
	if why := sb.ready(t).pointCurrent("20260101-000001"); why != "" {
		t.Fatal(why)
	}
	if _, err := os.Lstat(fresh); err != nil {
		t.Fatalf("a fresh temp link of another publisher was deleted: %v", err)
	}
	if target, err := os.Readlink(filepath.Join(sb.root, "current")); err != nil || target != "20260101-000001" {
		t.Fatalf("current → %q, %v", target, err)
	}
}

func TestPointCurrentReportsWhenTheLinkDoesNotEndUpOnThisStamp(t *testing.T) {
	// 报了成功而 current 指着别处，是这套机制里最坏的一种谎（跟随者会拿到别人
	// 的那一版）⇒ rename 之后读回核对。这里让「建临时软链」建出别的靶来模拟。
	sb := newSandbox(t)
	sb.stamp(t, "20260101-000001")
	sb.stamp(t, "20260101-000009")
	realSymlink := osSymlink
	osSymlink = func(_, link string) error { return realSymlink("20260101-000009", link) }
	t.Cleanup(func() { osSymlink = realSymlink })
	why := sb.ready(t).pointCurrent("20260101-000001")
	if why == "" || !strings.Contains(why, "20260101-000009") || !strings.Contains(why, "20260101-000001") {
		t.Fatalf("pointCurrent said %q; it must name where current really points", why)
	}
}

func TestSymlinkShapedStampIsNotAVersion(t *testing.T) {
	sb := newSandbox(t)
	stamps := fiveStamps(t, sb)
	elsewhere := filepath.Join(sb.dir, "elsewhere")
	if err := os.MkdirAll(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(sb.root, "20260101-000000")); err != nil {
		t.Fatal(err)
	}
	o := sb.ready(t)
	po := o.prune(sb.at(stamps[4]))
	pruned, _, _ := po.Pruned, po.Kept, po.Skipped
	if _, err := os.Stat(elsewhere); err != nil {
		t.Fatalf("the symlink's target was touched: %v", err)
	}
	if !reflect.DeepEqual(pruned, stamps[:2]) {
		t.Fatalf("pruned %v; want exactly the two old real dirs (the symlink is not a third)", pruned)
	}
	if got := o.stampDirs(); !reflect.DeepEqual(got, stamps[2:]) {
		t.Fatalf("left %v", got)
	}
}

func TestPruneOnlyTouchesStampShapedDirectories(t *testing.T) {
	// 运行时根下不是时间戳形状的目录（哪怕排序在最前）不是版本，清理永不碰它。
	sb := newSandbox(t)
	stamps := fiveStamps(t, sb)
	keep := filepath.Join(sb.root, "000-notes")
	if err := os.MkdirAll(keep, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keep, "keep.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	o := sb.ready(t)
	if po := o.prune(sb.at(stamps[4])); !reflect.DeepEqual(po.Pruned, stamps[:2]) {
		t.Fatalf("pruned %v", po.Pruned)
	}
	if _, err := os.Stat(filepath.Join(keep, "keep.txt")); err != nil {
		t.Fatalf("a non-stamp directory was touched: %v", err)
	}
	if got := o.stampDirs(); !reflect.DeepEqual(got, stamps[2:]) {
		t.Fatalf("left %v", got)
	}
}

func TestTrailingSlashInRuntimeRootDoesNotMatchOtherServices(t *testing.T) {
	sb := newSandbox(t)
	stamps := fiveStamps(t, sb)
	sb.writeConfig(t, map[string]any{
		"other": map[string]any{"command": "/x/jumpserver-mgmt-runtime/" + stamps[0] + "/jumpserver-mgmt"},
		"mine":  map[string]any{"command": sb.at(stamps[0])},
	})
	opts := sb.opts()
	opts.Root = sb.root + string(filepath.Separator)
	var refs []string
	for _, r := range scanRowsWith(t, opts) {
		refs = append(refs, r.Ref)
	}
	if !reflect.DeepEqual(refs, []string{stamps[0]}) {
		t.Fatalf("refs = %v; a trailing slash must not make the root's basename empty", refs)
	}
}

// scanRowsWith 是 setDefaults 之后再扫（配置被测试改过的走这里）。
func scanRowsWith(t *testing.T, opts RuntimeOptions) []ReaderRow {
	t.Helper()
	o := opts
	if err := o.setDefaults(); err != nil {
		t.Fatal(err)
	}
	return o.scanReaders().Rows
}

func TestRelativeCommandIsUnknownNotMissing(t *testing.T) {
	// 相对路径以客户端自己的 cwd 为基准，这里判不了 ⇒ "?"，不报假 MISSING。
	sb := newSandbox(t)
	rel := "../../" + filepath.Base(sb.root) + "/20260101-000001/" + testBin
	sb.writeConfig(t, map[string]any{"rel": map[string]any{"command": rel}})
	res, err := Status(sb.opts())
	if err != nil {
		t.Fatal(err)
	}
	if res.Missing != 0 || strings.Contains(sb.out.String(), "MISSING") || !strings.Contains(sb.out.String(), "?") {
		t.Fatalf("result %+v, output:\n%s", res, sb.out.String())
	}
}

func TestArgvArrayCommandIsRecognized(t *testing.T) {
	// MiMo 等客户端把 command 写成 argv 数组：可执行文件在第 0 个。
	sb := newSandbox(t)
	stamps := fiveStamps(t, sb)
	sb.writeConfig(t, map[string]any{"mimo": map[string]any{"command": []any{sb.at(stamps[0]), "--flag"}}})
	rows := sb.ready(t).scanReaders().Rows
	if len(rows) != 1 || rows[0].Name != "mimo" || rows[0].Ref != stamps[0] || rows[0].Exists == nil || !*rows[0].Exists {
		t.Fatalf("rows = %+v", rows)
	}
	po := sb.ready(t).prune(sb.at(stamps[4]))
	pruned, _, _ := po.Pruned, po.Kept, po.Skipped
	if slices.Contains(pruned, stamps[0]) {
		t.Fatalf("pruned %v; an argv-array command must protect its stamp", pruned)
	}
}

func TestAliasEntryIsListedByStatus(t *testing.T) {
	// 经别名软链指进来的条目受保护，Status 也要看得见（标 via alias）。
	sb := newSandbox(t)
	sb.stamp(t, "20260101-000001")
	alias := filepath.Join(sb.dir, "jms-alias")
	if err := os.Symlink(sb.at("20260101-000001"), alias); err != nil {
		t.Fatal(err)
	}
	sb.writeConfig(t, map[string]any{"jms-exec": map[string]any{"command": alias}})
	res, err := Status(sb.opts())
	if err != nil {
		t.Fatal(err)
	}
	if res.Missing != 0 || !strings.Contains(sb.out.String(), "jms-exec (via alias) 20260101-000001") {
		t.Fatalf("result %+v, output:\n%s", res, sb.out.String())
	}
}

func TestEscapedSlashesInTextReaderStillProtect(t *testing.T) {
	// 手写 jsonc 里把斜杠转义成 \/：还原后要能认出路径。
	sb := newSandbox(t)
	stamps := fiveStamps(t, sb)
	cmd := strings.ReplaceAll(sb.at(stamps[1]), "/", `\/`)
	sb.extraReader(t, "hand.jsonc", "{\n  // 注释\n  \"command\": \""+cmd+"\"\n}\n")
	po := sb.ready(t).prune(sb.at(stamps[4]))
	pruned, _, _ := po.Pruned, po.Kept, po.Skipped
	if !reflect.DeepEqual(pruned, stamps[:1]) {
		t.Fatalf("pruned %v; %s is still pointed at", pruned, stamps[1])
	}
}

func TestPruneReportsADirectoryItCouldNotRemove(t *testing.T) {
	// 删不掉的（权限、只读文件系统）要如实说：pruned 里只有**真删掉了**的，
	// 目录还在的那一份带着原因另报 —— 报成「已删」是在骗人。
	if os.Geteuid() == 0 {
		t.Skip("root 删得了任何目录，这条测不出来")
	}
	sb := newSandbox(t)
	stamps := fiveStamps(t, sb)
	locked := sb.stamp(t, stamps[0])
	if err := os.Chmod(locked, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	po := sb.ready(t).prune(sb.at(stamps[4]))
	if len(po.Failed) != 1 || po.Failed[stamps[0]] == "" {
		t.Fatalf("failed %v; want %s named with a reason", po.Failed, stamps[0])
	}
	if slices.Contains(po.Pruned, stamps[0]) || !reflect.DeepEqual(po.Pruned, stamps[1:2]) {
		t.Fatalf("pruned %v; a directory that is still there must not be called pruned", po.Pruned)
	}
	if _, err := os.Stat(filepath.Join(locked, testBin)); err != nil {
		t.Fatalf("the locked copy is gone after all: %v", err)
	}
}

func TestPublishTakesANewNameWhenAnotherPublisherWonThisSecond(t *testing.T) {
	// 「先看后建」之间名字被另一个发布者抢走：占没占以 Mkdir 为准（它是原子的）
	// ⇒ 被抢了就等下一个名字，不报错，更不往对方的目录里写。
	sb := newSandbox(t)
	names := []string{"20260101-000001", "20260101-000002"}
	opts := sb.opts()
	opts.Now = func() time.Time {
		parsed, err := time.Parse("20060102-150405", names[0])
		if err != nil {
			t.Fatal(err)
		}
		names = names[1:]
		return parsed
	}
	slept := 0
	opts.Sleep = func(time.Duration) { slept++ }
	realMkdir := osMkdir
	lost := true
	osMkdir = func(name string, mode fs.FileMode) error {
		if lost { // 这一下被别人抢了
			lost = false
			return fs.ErrExist
		}
		return realMkdir(name, mode)
	}
	t.Cleanup(func() { osMkdir = realMkdir })
	src := scriptBinary(t, filepath.Join(sb.dir, testBin), "#!/bin/sh\nexit 7\n")
	res, err := Publish(opts, src)
	if err != nil || res.Stamp != "20260101-000002" || slept != 1 {
		t.Fatalf("%+v, %v, waited %d times; want the next name after losing one race", res, err, slept)
	}
}

func TestPublishStopsWaitingWhenEveryNameIsTaken(t *testing.T) {
	// 等一个空闲名字要**有界**：时钟或文件系统出了怪事时如实报错，别无限等。
	sb := newSandbox(t)
	sb.stamp(t, "20260101-000001")
	opts := sb.opts()
	opts.Now = func() time.Time {
		parsed, err := time.Parse("20060102-150405", "20260101-000001")
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	slept := 0
	opts.Sleep = func(time.Duration) { slept++ }
	src := scriptBinary(t, filepath.Join(sb.dir, testBin), "#!/bin/sh\nexit 7\n")
	res, err := Publish(opts, src)
	if err == nil || !strings.Contains(err.Error(), "等不到空闲的时间戳目录名") {
		t.Fatalf("%+v, %v; want a bounded failure", res, err)
	}
	if slept != stampAttempts || res.Binary != "" {
		t.Fatalf("waited %d times, binary %q; want exactly stampAttempts and nothing published", slept, res.Binary)
	}
}

func TestStatusJSONCarriesEmptyListsNotNulls(t *testing.T) {
	// 运行时根还不存在（第一次发布之前）：stamps 是空列表 []，不是 null ——
	// 读 JSON 的调用方不必为「没有」再分一种形态。
	sb := newSandbox(t)
	if err := os.RemoveAll(sb.root); err != nil {
		t.Fatal(err)
	}
	res, err := Status(sb.opts())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"stamps", "rows"} {
		if string(doc[key]) != "[]" {
			t.Fatalf("%s = %s in %s; want []", key, doc[key], raw)
		}
	}
}

func TestTextReaderWithBackslashPathsStillProtects(t *testing.T) {
	// 文本 reader（jsonc）里 Windows 形态的路径：JSON 文本里反斜杠写成 `\\`。
	// 只认 `/` 的话这种条目指着的那一份会被清理当成「没人指向」删掉。
	sb := newSandbox(t)
	stamps := fiveStamps(t, sb)
	win := func(s string) string {
		return strings.ReplaceAll(sb.at(s), "/", `\`) // 单个反斜杠
	}
	// ⚠️ 必须是**文本** reader（带注释 ⇒ 不是合法 JSON）：合法 JSON 走的是解析路径，
	// 那条路根本不经过「还原转义的反斜杠」这一行 —— 第一版测试就写成了合法 JSON，
	// 空转了，是变异扫描逮到的。
	text := "{\n  // servers\n  \"mcpServers\": {\"x\": {\"command\": \"" +
		strings.ReplaceAll(win(stamps[0]), `\`, `\\`) + "\"}}\n}\n" // 文本里是 `\\`
	sb.extraReader(t, "reader.jsonc", text)
	po := sb.ready(t).prune(sb.at(stamps[4]))
	if slices.Contains(po.Pruned, stamps[0]) || len(po.Failed) != 0 {
		t.Fatalf("pruned %v, failed %v; the stamp the text reader points at must survive", po.Pruned, po.Failed)
	}
	scan := sb.ready(t).scanReaders()
	var refs []string
	for _, r := range scan.Rows {
		if strings.HasSuffix(r.File, "reader.jsonc") {
			if r.Name != "" {
				t.Fatalf("row %+v carries a name: the file parsed as JSON, so this is not the text path", r)
			}
			refs = append(refs, r.Ref)
		}
	}
	if strings.Join(refs, ",") != stamps[0] {
		t.Fatalf("text rows %v; want the stamp named through backslashes", refs)
	}
}

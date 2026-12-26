package integrations

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// 连接文件的扫描：谁指着哪个版本。
//
// 清理要靠它（指着的目录不删），Status 要靠它（哪份指着已经不存在的二进制）。
// 两个用途同一个判据：**解析后**落进本服务运行时根的才算。

// ReaderRow 是一条「谁指着哪个版本」的记录。
type ReaderRow struct {
	File string `json:"file"`
	Name string `json:"name,omitempty"` // 条目名；按文本扫出来的给不出
	Ref  string `json:"ref"`            // 时间戳目录名，或 "current"
	// Exists 是指向的二进制在不在：true / false；判不了是 nil（按文本扫出来的
	// 只认得出路径片段，相对路径以客户端自己的 cwd 为基准）。
	Exists *bool `json:"exists"`
}

// readerScan 是一次扫描的原料与结论。
type readerScan struct {
	Docs   map[string]any    // 解析成功的连接文件
	Texts  map[string]string // 读得到的原文（含解析失败的）
	Failed []string          // 读不了的：**不猜**，调用方要么整轮不删，要么明说
	Rows   []ReaderRow
}

// readerGlobs 是连接文件还可能在哪（glob；正牌连接文件另算）。
//
// ⚠️ 这张表与 clientTable 是同一件事的两个侧面：那边写「装到哪」，这边写
// 「去哪找」。表外（不认识的客户端、别的目录里的项目级配置）保护不到：用
// JMS_RUNTIME_READERS 追加（os.PathListSeparator 隔开的 glob）。
func (o *RuntimeOptions) readerGlobs() []string {
	home := o.Home
	globs := []string{
		filepath.Join(home, ".zcode", "cli", "config.json"),
		filepath.Join(home, ".zcode", "cli", "plugins", "cache", "*", "*", "*", ".mcp.json"),
		filepath.Join(home, ".qoder", "settings.json"),
		filepath.Join(home, ".qoder-cn", "settings.json"),
		filepath.Join(home, ".codebuddy.json"),
		filepath.Join(o.Cwd, ".mcp.json"), // codebuddy 项目级（装的时候写的就是当前目录）
		filepath.Join(home, ".config", "mimocode", "mimocode.jsonc"),
	}
	if extra := o.LookupEnv("JMS_RUNTIME_READERS"); extra != "" {
		for _, pattern := range filepath.SplitList(extra) {
			if pattern != "" {
				globs = append(globs, pattern)
			}
		}
	}
	return globs
}

// readerFiles 是要看的连接文件：正牌连接文件 + 已知客户端的配置/插件缓存 +
// JMS_RUNTIME_READERS。去重、按路径排序 ⇒ 输出逐字可比对。
func (o *RuntimeOptions) readerFiles() []string {
	seen := map[string]bool{}
	var files []string
	add := func(pattern string) {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return
		}
		for _, p := range matches {
			if st, err := os.Stat(p); err == nil && !st.IsDir() && !seen[p] {
				seen[p] = true
				files = append(files, p)
			}
		}
	}
	add(o.mcpConfig())
	for _, pattern := range o.readerGlobs() {
		add(o.expand(pattern))
	}
	sort.Strings(files)
	return files
}

// scanReaders 扫所有连接文件里指向**本服务**运行时目录的 command。
//
// 只认「<运行时根目录名>/<引用>/」这个形状，或**解析后**落进运行时根的别名
// 路径（软链、`..`）⇒ 别的服务的运行时目录、PATH 上的命令都不在列。
func (o *RuntimeOptions) scanReaders() readerScan {
	scan := readerScan{Docs: map[string]any{}, Texts: map[string]string{}}
	files := o.readerFiles()
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			scan.Failed = append(scan.Failed, path) // 读不了的**不猜**
			continue
		}
		scan.Texts[path] = string(raw)
		var doc any
		if decodeJSON(raw, &doc) == nil {
			scan.Docs[path] = doc
		}
	}
	shape := o.refShape()
	for _, path := range files {
		doc, isJSON := scan.Docs[path]
		if !isJSON {
			raw, readable := scan.Texts[path]
			if !readable {
				continue // 读不了的：上面已经记进 Failed
			}
			// 不是 JSON（jsonc 等）：只认得出路径，给不出条目名；转义的斜杠先还原，
			// 转义的反斜杠（Windows 路径在 JSON 文本里写成 `\\`）也先还原。
			for _, m := range shape.FindAllStringSubmatch(unescapePathText(raw), -1) {
				scan.Rows = append(scan.Rows, ReaderRow{File: path, Ref: m[1], Exists: existsOf(o, m[0])})
			}
			continue
		}
		for _, c := range commands(doc, "") {
			if m := shape.FindStringSubmatch(c.command); m != nil {
				scan.Rows = append(scan.Rows, ReaderRow{File: path, Name: c.name, Ref: m[1], Exists: existsOf(o, c.command)})
				continue
			}
			if ref, ok := o.resolvedRef(c.command); ok {
				scan.Rows = append(scan.Rows, ReaderRow{
					File: path, Name: strings.TrimSpace(c.name + " (via alias)"), Ref: ref, Exists: existsOf(o, c.command),
				})
			}
		}
	}
	return scan
}

// referencedStamps 列出还有哪些连接文件指着哪个时间戳目录。第二个返回值是
// 「判不出来」的原因：非空 ⇒ 这一轮什么都不删。
//
// ⚠️ 正牌连接文件**读不到 / 不是 JSON** 时跳过：发布与改配置之间的那段时间里，
// 配置指的正是**旧**的那份 ⇒ 删了它，MCP 服务就没东西可启动了。判不出来就
// 往安全的一边。
func (o *RuntimeOptions) referencedStamps() (map[string][]string, string) {
	scan := o.scanReaders()
	if len(scan.Failed) > 0 {
		files := make([]string, 0, len(scan.Failed))
		for _, p := range scan.Failed {
			files = append(files, tilde(o.Home, p))
		}
		return nil, "cannot read " + strings.Join(files, ", ")
	}
	if _, ok := scan.Docs[o.mcpConfig()]; !ok {
		return nil, "cannot read " + tilde(o.Home, o.mcpConfig()) + ": not JSON (or missing)"
	}
	sets := map[string]map[string]bool{}
	for _, r := range scan.Rows {
		if stampRE.MatchString(r.Ref) {
			if sets[r.Ref] == nil {
				sets[r.Ref] = map[string]bool{}
			}
			sets[r.Ref][r.File] = true
		}
	}
	pointed := make(map[string][]string, len(sets))
	for stamp, set := range sets {
		files := make([]string, 0, len(set))
		for f := range set {
			files = append(files, f)
		}
		sort.Strings(files)
		pointed[stamp] = files
	}
	return pointed, ""
}

// refShape 认「<运行时根目录名>/<引用>/」这个形状的路径片段。
//
// 分隔符 `/` 与 `\` 都认：文本 reader 里可能出现 Windows 路径。
// ⚠️ 登记在案的边界：文本 reader 只认得出**字面**的路径片段。相对路径、经软链
// 别名进来的，它看不见（JSON 的 reader 走 resolvedRef，能认别名）⇒ 写 jsonc 的
// 客户端要写绝对的 `<运行时根>/<时间戳>/<二进制名>`，别用别名。
func (o *RuntimeOptions) refShape() *regexp.Regexp {
	return regexp.MustCompile(`[^"'\s]*` + regexp.QuoteMeta(filepath.Base(o.runtimeRoot())) + `[/\\](\d{8}-\d{6}|current)[/\\][^"'\s]*`)
}

// unescapePathText 还原 JSON 文本里的转义分隔符（只用来扫，不写回）。
func unescapePathText(raw string) string {
	return strings.ReplaceAll(strings.ReplaceAll(raw, `\/`, "/"), `\\`, `\`)
}

// resolvedRef 是 command **解析后**（经别名软链 / `..` 也算）落在运行时根的哪个
// 版本目录；不在则是 (空, false)。
func (o *RuntimeOptions) resolvedRef(cmd string) (string, bool) {
	real := resolveLoose(o.expand(cmd))
	root := resolveLoose(o.runtimeRoot())
	rel, err := filepath.Rel(root, real)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	name := filepath.Base(filepath.Dir(real))
	if stampRE.MatchString(name) || name == CurrentName {
		return name, true
	}
	return "", false
}

// resolveLoose 是「尽力的 realpath」：尾段不存在也要把前面能解的软链解掉。
// 别名软链指着已经删掉的目录时，filepath.EvalSymlinks 会整体失败，而这里
// 要的是「它本来指着哪」。
func resolveLoose(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	dir, base := filepath.Split(p)
	if dir == "" || dir == p {
		return filepath.Clean(p)
	}
	return filepath.Join(resolveLoose(filepath.Clean(dir)), base)
}

// existsOf 判断 command 指的二进制在不在；相对路径判不了（以客户端自己的 cwd
// 为基准）⇒ nil。
func existsOf(o *RuntimeOptions, cmd string) *bool {
	if cmd == "" || (cmd[0] != '/' && cmd[0] != '~' && cmd[0] != os.PathSeparator) {
		return nil
	}
	ok := func() bool { _, err := os.Stat(o.expand(cmd)); return err == nil }()
	return &ok
}

// commandEntry 是「条目名 → command」的一对。
type commandEntry struct{ name, command string }

// commands 递归找出所有带字符串 command 的条目；列表元素沿用外面的条目名。
func commands(node any, key string) []commandEntry {
	var out []commandEntry
	switch n := node.(type) {
	case map[string]any:
		if cmd := commandString(n["command"]); cmd != "" {
			out = append(out, commandEntry{key, cmd})
		}
		for _, k := range sortedKeys(n) {
			out = append(out, commands(n[k], k)...)
		}
	case []any:
		for _, v := range n {
			out = append(out, commands(v, key)...)
		}
	}
	return out
}

// commandString 取出 command 字段：字符串，或 argv 数组的首元素（MiMo 等的形态）。
func commandString(v any) string {
	switch c := v.(type) {
	case string:
		return c
	case []any:
		if len(c) > 0 {
			if s, ok := c[0].(string); ok {
				return s
			}
		}
	}
	return ""
}

// StatusResult 是「谁指着哪个版本、指向的还在不在」的全部事实。
type StatusResult struct {
	Current     string      `json:"current"` // current 指向的时间戳目录；空 = 没有
	CurrentLink string      `json:"current_link"`
	Stamps      []string    `json:"stamps"`
	Rows        []ReaderRow `json:"rows"`
	Unreadable  []string    `json:"unreadable,omitempty"` // 读不了的连接文件：它指着谁不知道 ⇒ 这份清单不完整
	Missing     int         `json:"missing"`              // 指着不存在的二进制的条目数
}

// Status 列出谁指着哪个版本、指向的二进制还在不在。
//
// 退出码由调用方按 Result 定：有连接文件指着**不存在**的二进制（下一次启动
// 就是 ENOENT），或有已知的连接文件读不了（这份清单不完整）⇒ 1。
func Status(opts RuntimeOptions) (*StatusResult, error) {
	o := &opts
	if err := o.setDefaults(); err != nil {
		return nil, err
	}
	stamps := o.stampDirs()
	// 运行时根还不存在时（第一次发布之前）：--json 里空集合是 []，不是 null。
	if stamps == nil {
		stamps = []string{}
	}
	res := &StatusResult{CurrentLink: o.currentLink(), Stamps: stamps, Rows: []ReaderRow{}}
	res.Current = o.currentTarget()
	fmt.Fprintf(o.Stdout, "  current → %s   %s\n", orNone(res.Current), tilde(o.Home, res.CurrentLink))
	marks := make([]string, 0, len(res.Stamps))
	for _, s := range res.Stamps {
		if s == res.Current {
			s += " ←current"
		}
		marks = append(marks, s)
	}
	fmt.Fprintf(o.Stdout, "  stamps  : %s\n", orNone(strings.Join(marks, "  ")))

	scan := o.scanReaders()
	res.Rows, res.Unreadable = scan.Rows, scan.Failed
	if res.Rows == nil {
		res.Rows = []ReaderRow{} // --json 里空集合是 []，不是 null
	}
	for _, path := range scan.Failed {
		fmt.Fprintf(o.Stdout, "  ⚠️ 读不了 %s：它指着哪一版不知道（清理遇到这种情况会整轮不删）\n",
			tilde(o.Home, path))
	}
	last := ""
	for _, r := range scan.Rows {
		if r.File != last {
			fmt.Fprintf(o.Stdout, "  %s\n", tilde(o.Home, r.File))
			last = r.File
		}
		mark := "?"
		if r.Exists != nil {
			mark = "ok"
			if !*r.Exists {
				mark = "MISSING"
				res.Missing++
			}
		}
		name := r.Name
		if name == "" {
			name = "(text)"
		}
		fmt.Fprintf(o.Stdout, "      %-18s %-16s %s\n", name, r.Ref, mark)
	}
	if len(scan.Rows) == 0 {
		fmt.Fprintln(o.Stdout, "  没有已知的连接文件指向这个运行时目录（JMS_RUNTIME_READERS 可追加）。")
	}
	fmt.Fprintln(o.Stdout, "\n  指向 current：发版后不用改。指向时间戳目录：钉死的那一版，清理不会删它。")
	return res, nil
}

// PointResult 是换靶的结论（`runtime point --json` 原样输出）。
type PointResult struct {
	Stamp   string `json:"stamp"`        // 要换到的时间戳目录
	Current string `json:"current"`      // 换靶之后 current 实际指着的；与 Stamp 不同 = 有别人同时在换
	Link    string `json:"current_link"` // 稳定指针的路径
}

// Point 把 current 指到一个**已有**的时间戳目录（回滚 / 首次采用）。不发布、不清理。
func Point(opts RuntimeOptions, stamp string) (*PointResult, error) {
	o := &opts
	if err := o.setDefaults(); err != nil {
		return nil, err
	}
	if !stampRE.MatchString(stamp) {
		return nil, usagef("runtime point <YYYYMMDD-HHMMSS>（时间戳目录的形状）")
	}
	target := filepath.Join(o.runtimeRoot(), stamp, o.BinaryName)
	if _, err := os.Stat(target); err != nil {
		return nil, fmt.Errorf("MISSING %s", tilde(o.Home, target))
	}
	if why := o.pointCurrent(stamp); why != "" {
		return nil, fmt.Errorf("FAIL current 没有换靶：%s", why)
	}
	fmt.Fprintf(o.Stdout, "    OK   current → %s   %s\n", stamp, tilde(o.Home, o.currentLink()))
	return &PointResult{Stamp: stamp, Current: o.currentTarget(), Link: o.currentLink()}, nil
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

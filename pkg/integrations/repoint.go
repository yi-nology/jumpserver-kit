package integrations

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// 连接文件的迁移：把**跟随本服务**的条目指到这次的版本。
//
// 跟随者与钉版者的区别是这一节的全部：跟随者（正主条目、已经指着 current 的、
// 与正主指着同一个时间戳目录的 —— 如第二台堡垒机的 jms-exec-1060）跟着发版
// 走；指着**别的**时间戳目录的条目是人家**钉版**（对照 / 灰度），不动；
// 运行时根目录之外（PATH 上、自己复制出去的某一版）的也不碰。

// RepointOptions 配置一次连接文件迁移。
type RepointOptions struct {
	Config     string // 连接文件（JSON）
	ServerName string // 正主条目的名字
	Binary     string // 这次发布的二进制：<运行时根>/<时间戳>/<二进制名>
	// Stable 是稳定指针的路径 <运行时根>/current/<二进制名>。current 没换靶时
	// 留空 ⇒ 条目指时间戳路径（回到从前的做法）。
	Stable string
	Home   string
	Stdout io.Writer
}

// RepointResult 是迁移的结论。
type RepointResult struct {
	Target  string   `json:"target"`           // 跟随者现在指的路径
	Changed []string `json:"changed"`          // 被改写的条目名
	Pinned  []string `json:"pinned"`           // 钉版不动的：「条目名: 路径」
	Backup  string   `json:"backup,omitempty"` // 改写前的备份
	// Env 是正主条目的 env 块（供调用方沿用）。⚠️ 不进 JSON：里面是凭据，
	// 而 `runtime publish --json` 的 stdout 是给人抄进日志、贴进对话的。
	Env map[string]string `json:"-"`
}

// Repoint 把连接文件里跟随本服务的条目指到这次的版本，能迁就迁到稳定指针。
//
// ⚠️ 只在 current **真的**指到这次发布的目录时才迁到稳定指针——这一条在这里
// 核实，不信调用方：建不了软链时 publish 不换靶（且不算发布失败），那时把
// 条目指到时间戳路径，绝不让连接文件去指一个不存在的 current。
// ⚠️ 迁移之后每次发版不再改这个文件：publish 换靶，重启会话即新版。
func Repoint(opts RepointOptions) (*RepointResult, error) {
	if opts.Stdout == nil {
		opts.Stdout = io.Discard
	}
	abs, err := filepath.Abs(opts.Config)
	if err != nil {
		return nil, fmt.Errorf("resolve config path: %w", err)
	}
	// 符号链接：写目标，保留链接本身（与 Install 写配置是同一个规矩）。
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	doc, hadComments, err := loadJSONDoc(abs)
	if err != nil {
		return nil, configProblem(opts.Config, err)
	}
	entry := findEntry(doc, opts.ServerName)
	if entry == nil {
		return nil, fmt.Errorf("%s 里找不到 server %q，停住（手工接线，别猜）", opts.Config, opts.ServerName)
	}
	target := opts.Binary
	pointed := opts.Stable != "" && sameFile(opts.Stable, opts.Binary)
	if pointed {
		target = opts.Stable
	} else if opts.Stable != "" {
		fmt.Fprintln(opts.Stdout, "  ⚠️ current 没有指到这次的目录 ⇒ 条目指向时间戳路径")
	}
	root := filepath.Dir(filepath.Dir(opts.Binary))
	if !strings.HasSuffix(root, string(filepath.Separator)) {
		root += string(filepath.Separator)
	}
	// 判据统一走 cmdOf：字符串，或 argv 数组的首元素（MiMo 等的形态）；开头的
	// `~` 先展开。⚠️ 与清理那一侧（readers.go 的 commandString / expand）必须是
	// 同一个判据：清理认得、迁移不认得的条目，就是「以为迁了、其实永远钉在旧版」。
	was := expandTilde(opts.home(), cmdOf(entry["command"])) // 正主迁移前指着的路径：与它相同的都是跟随者
	env, _ := entryEnv(entry)
	res := &RepointResult{Target: target, Env: env, Changed: []string{}, Pinned: []string{}}

	var migrate func(node any, key string)
	migrate = func(node any, key string) {
		switch n := node.(type) {
		case map[string]any:
			raw, has := n["command"]
			cmd := expandTilde(opts.home(), cmdOf(raw))
			usable := has && cmd != ""
			underRoot := usable && strings.HasPrefix(cmd, root)
			follower := usable && (key == opts.ServerName ||
				(opts.Stable != "" && cmd == opts.Stable) ||
				(underRoot && cmd == was))
			switch {
			case usable && cmd != target && follower:
				fmt.Fprintf(opts.Stdout, "  %s: %s\n  → %s\n", key, cmd, target)
				res.Changed = append(res.Changed, key)
				setCommand(n, target)
			case underRoot && cmd != target:
				res.Pinned = append(res.Pinned, key+": "+cmd) // 指着别的目录 ⇒ 钉版，不动
			}
			for _, k := range sortedKeys(n) {
				migrate(n[k], k)
			}
		case []any:
			for _, v := range n {
				migrate(v, key)
			}
		}
	}
	migrate(doc, "")

	if len(res.Changed) == 0 {
		fmt.Fprintf(opts.Stdout, "  都已经指着 %s（不用改）\n", target)
	} else {
		if hadComments {
			return nil, fmt.Errorf("%s 含注释；写回会丢注释 —— 请手工把以上条目的 command 改成 %s", abs, target)
		}
		backup, err := writeAtomicWithBackup(abs, doc, opts.Stdout)
		if err != nil {
			return nil, err
		}
		res.Backup = backup
	}
	for _, line := range res.Pinned {
		fmt.Fprintf(opts.Stdout, "  钉版不动：%s\n", line)
	}
	return res, nil
}

// EntryEnv 读出连接文件里某个 server 条目的 env 块（启动自检沿用它的凭据：
// 服务自己也是从那儿拿的）。
//
// 第二个返回值是 env 里**不是字符串**的键（排序过的）：它们没被带上。调用方要
// 把它们说出来 —— 不说，启动自检就是在比服务真实启动时少几个变量的环境里跑的，
// 自检过了也不说明服务真的起得来。
func EntryEnv(configPath, serverName string) (map[string]string, []string, error) {
	doc, _, err := loadJSONDoc(configPath)
	if err != nil {
		return nil, nil, configProblem(configPath, err)
	}
	entry := findEntry(doc, serverName)
	if entry == nil {
		return nil, nil, fmt.Errorf("%s 里找不到 server %q", configPath, serverName)
	}
	env, notStrings := entryEnv(entry)
	return env, notStrings, nil
}

// configProblem 把「读不了连接文件」说成读不了 —— 文件不存在、没权限，都不是
// 「不是合法 JSON」，说错了会把人引去查格式。
func configProblem(path string, err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("连接文件 %s 不存在（先 `integrations install`，或用 --mcp-config 指对文件）", path)
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf("连接文件 %s 没有读权限（%w）", path, err)
	}
	return fmt.Errorf("%s 不是合法 JSON（%w）；停住（手工接线，别猜）", path, err)
}

// findEntry 在连接文件里找出某个 server 的配置块（command / env 都在里面）。
func findEntry(node any, serverName string) map[string]any {
	switch n := node.(type) {
	case map[string]any:
		if entry, ok := n[serverName].(map[string]any); ok {
			if _, has := entry["command"]; has {
				return entry
			}
		}
		for _, k := range sortedKeys(n) {
			if e := findEntry(n[k], serverName); e != nil {
				return e
			}
		}
	case []any:
		for _, v := range n {
			if e := findEntry(v, serverName); e != nil {
				return e
			}
		}
	}
	return nil
}

// entryEnv 取条目的 env 块；不是字符串的值跳过，并把它们的键报回来（排序过的）。
func entryEnv(entry map[string]any) (map[string]string, []string) {
	env := map[string]string{}
	var notStrings []string
	if m, ok := entry["env"].(map[string]any); ok {
		for k, v := range m {
			if s, ok := v.(string); ok {
				env[k] = s
			} else {
				notStrings = append(notStrings, k)
			}
		}
	}
	sort.Strings(notStrings)
	return env, notStrings
}

// cmdOf 取出条目的 command：字符串，或 argv 数组的首元素（与扫描同一判据）。
func cmdOf(v any) string { return commandString(v) }

// setCommand 改写条目的 command：argv 形态只换第 0 个元素，其余参数（serve 之类）留着。
func setCommand(entry map[string]any, target string) {
	if argv, ok := entry["command"].([]any); ok {
		if len(argv) > 0 {
			argv[0] = target
		}
		return
	}
	entry["command"] = target
}

// home 是展开 `~` 用的家目录；调用方没给就问系统（问不到就不展开）。
func (opts RepointOptions) home() string {
	if opts.Home != "" {
		return opts.Home
	}
	home, _ := os.UserHomeDir()
	return home
}

// expandTilde 把路径开头的 `~` 展开成家目录（与扫描那一侧同一个判据）。
func expandTilde(home, p string) string {
	switch {
	case p == "~" && home != "":
		return home
	case home != "" && strings.HasPrefix(p, "~") && len(p) > 1 && (p[1] == '/' || p[1] == os.PathSeparator):
		return filepath.Join(home, p[2:])
	default:
		return p
	}
}

// sameFile 判断两个路径是不是同一个文件（经软链解析之后）。
func sameFile(a, b string) bool {
	fa, err := os.Stat(a)
	if err != nil {
		return false
	}
	fb, err := os.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(fa, fb)
}

// PinnedHint 在 --binary 指向**时间戳目录**时返回一句提示，否则空串。
//
// 时间戳目录是钉死的那一版（清理不会删它，发版也不会换）——钉一版是正当
// 需求（对照 / 灰度），所以这里**不改写**调用方给的路径，只把稳定指针的写法
// 说出来：要跟随发版，传 <运行时根>/current/<二进制名>。
func PinnedHint(binary string) string {
	dir := filepath.Dir(binary)
	if !stampRE.MatchString(filepath.Base(dir)) {
		return ""
	}
	stable := filepath.Join(filepath.Dir(dir), CurrentName, filepath.Base(binary))
	return fmt.Sprintf("⚠️ --binary 指向时间戳目录（钉死这一版，发版不换）；要跟随发版请传稳定指针 %s", stable)
}

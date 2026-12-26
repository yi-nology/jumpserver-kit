package integrations

import (
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// CurrentName 是稳定指针的名字：<运行时根>/current → <时间戳目录>。
//
// MCP 运行时按**路径**启动二进制，而原地覆盖一个已经在那条路径上的二进制，
// 会让它下一次启动就起不来（被系统杀掉，没有 stderr）⇒ 每次发布落在一个
// **全新的时间戳目录**里，旧的还留着，回滚只要把指针改回去。连接文件
// （MCP 配置、插件缓存……）指向 current/<二进制名> ⇒ 发版后不用逐份改。
const CurrentName = "current"

// KeepRuntimes 是清理保留的最近份数。另有连接文件指着的、current 指着的，
// 永远不删——回滚与别人的启动都靠它们。
const KeepRuntimes = 3

// stampRE 是时间戳目录的形状。清理与 Status 只认这个形状（current 是指针，不是版本）。
var stampRE = regexp.MustCompile(`^\d{8}-\d{6}$`)

// osSymlink 是建软链的那一下；变量只是为了测试能模拟「建不了软链」。
var osSymlink = os.Symlink

// RuntimeOptions 配置一次运行时操作（发布 / 查询 / 换靶）。环境字段留零值时
// 回落到进程环境，测试可以离线跑。
type RuntimeOptions struct {
	BinaryName string // 二进制名：jumpserver-exec / jumpserver-mgmt
	Root       string // 运行时根；默认 $JMS_RUNTIME_ROOT，再退到 ~/.local/<二进制名>-runtime
	MCPConfig  string // 正牌连接文件；默认 $JMS_MCP_CONFIG，再退到 ~/.minimax/mcp.json
	ServerName string // 连接文件里那个 server 的名字（只用于提示与取启动自检的凭据）
	Keep       int    // 保留最近几份；默认 KeepRuntimes
	// EntryEnv 是连接文件里那个 server 的 env 块：启动自检沿用（进程环境里
	// 已有的键优先）。nil 表示不读连接文件。
	EntryEnv map[string]string
	// ExtraEnv 是显式注入启动自检的 KEY=VALUE，优先于进程环境。
	ExtraEnv      []string
	LaunchTimeout time.Duration // 启动自检等应答的上限；默认 15s
	Cwd           string        // 项目级连接文件（<cwd>/.mcp.json）的基准

	Now       func() time.Time    // 时间戳目录名的来源；测试注入
	Sleep     func(time.Duration) // 同一秒内发布两次时的等待；测试注入
	Home      string
	LookupEnv func(string) string
	Stdout    io.Writer // 人读的输出
}

func (o *RuntimeOptions) setDefaults() error {
	if o.BinaryName == "" {
		return errors.New("integrations: runtime: BinaryName is required")
	}
	if o.Stdout == nil {
		o.Stdout = io.Discard
	}
	if o.LookupEnv == nil {
		o.LookupEnv = os.Getenv
	}
	if o.Home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("resolve home directory: %w", err)
		}
		o.Home = h
	}
	if o.Cwd == "" {
		wd, err := os.Getwd()
		if err != nil {
			return fmt.Errorf("resolve working directory: %w", err)
		}
		o.Cwd = wd
	}
	if o.Root == "" {
		o.Root = o.LookupEnv("JMS_RUNTIME_ROOT")
		if o.Root == "" {
			o.Root = "~/.local/" + o.BinaryName + "-runtime"
		}
	}
	if o.MCPConfig == "" {
		o.MCPConfig = o.LookupEnv("JMS_MCP_CONFIG")
		if o.MCPConfig == "" {
			o.MCPConfig = "~/.minimax/mcp.json"
		}
	}
	if o.ServerName == "" {
		o.ServerName = o.LookupEnv("JMS_MCP_SERVER")
	}
	if o.ServerName == "" {
		o.ServerName = o.BinaryName
	}
	if o.Keep <= 0 {
		o.Keep = KeepRuntimes
	}
	if o.LaunchTimeout <= 0 {
		o.LaunchTimeout = 15 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Sleep == nil {
		o.Sleep = time.Sleep
	}
	return nil
}

// expand 把路径开头的 `~` 展开成（可注入的）家目录。
func (o *RuntimeOptions) expand(p string) string { return expandTilde(o.Home, p) }

// runtimeRoot 是运行时根，原样展开。
//
// ⚠️ 这里不需要规整路径：Go 的 filepath.Base / filepath.Join 自己会处理尾斜杠
// 与 `..`。（Python 版必须 normpath——os.path.basename("/x/rt/") 是空串，扫描会
// 认下所有服务的条目；Go 里没有这个坑，TestTrailingSlashInRuntimeRoot… 钉着它。）
func (o *RuntimeOptions) runtimeRoot() string {
	return o.expand(o.Root)
}

// currentLink 是稳定指针的路径：<运行时根>/current。
func (o *RuntimeOptions) currentLink() string {
	return filepath.Join(o.runtimeRoot(), CurrentName)
}

// stableBinary 是连接文件该指的那个路径：<运行时根>/current/<二进制名>。
func (o *RuntimeOptions) stableBinary() string {
	return filepath.Join(o.currentLink(), o.BinaryName)
}

// mcpConfig 是正牌连接文件的路径（展开 `~`；Clean 让同一个文件只有一种写法）。
func (o *RuntimeOptions) mcpConfig() string {
	return filepath.Clean(o.expand(o.MCPConfig))
}

// currentTarget 返回 current 现在指向的时间戳目录名；没有指针（或它不是软链）
// 时是空串。
func (o *RuntimeOptions) currentTarget() string {
	target, err := os.Readlink(o.currentLink())
	if err != nil {
		return ""
	}
	return filepath.Base(filepath.Clean(target))
}

// stampDirs 返回运行时根下时间戳形状的**目录**，按名字排序（名字就是时间）。
//
// ⚠️ 软链不算版本：它删不掉（RemoveAll 不跟软链），计进去只会让「pruned N」虚高。
func (o *RuntimeOptions) stampDirs() []string {
	entries, err := os.ReadDir(o.runtimeRoot())
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		// DirEntry.IsDir 对软链是 false（类型位是 ModeSymlink）⇒ 这一条同时排除了软链。
		if !stampRE.MatchString(e.Name()) || !e.IsDir() {
			continue
		}
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

// pointCurrent 把 <运行时根>/current 原子地指向 <stamp>。成功返回空串，失败返回原因。
//
// 先写临时软链再 rename：读的一方要么看到旧靶、要么看到新靶，不会撞上
// 「current 不存在」的瞬间。靶是**相对**的 ⇒ 运行时根整体搬走软链仍然有效。
// ⚠️ 建不了软链（Windows 无特权、文件系统不支持）不算发布失败 —— 时间戳
// 路径照样能用 —— 但要把原因说出来，别让连接文件去指一个不存在的 current。
//
// ⚠️ 两个发布者同时换靶时（发布链撞上手工重试）谁都不能碰对方的那一步：
// 临时软链的名字独一无二（pid + 随机尾巴），别人留下的只清**够旧**的（见
// staleTempAge）；rename 之后还要读回 current 核对 —— 报了成功而 current 指着
// 别处，是这套机制里最坏的一种谎（跟随者会拿到别人的那一版）。
func (o *RuntimeOptions) pointCurrent(stamp string) string {
	root := o.runtimeRoot()
	link := o.currentLink()
	if fi, err := os.Lstat(link); err == nil && fi.Mode()&os.ModeSymlink == 0 {
		return tilde(o.Home, link) + " 已存在且不是软链，没动它"
	}
	o.removeStaleTempLinks(root)
	tmp := filepath.Join(root, fmt.Sprintf(".%s.tmp-%d-%s", CurrentName, os.Getpid(), randSuffix()))
	if err := osSymlink(stamp, tmp); err != nil {
		return err.Error()
	}
	if err := os.Rename(tmp, link); err != nil {
		_ = os.Remove(tmp)
		return err.Error()
	}
	if got := o.currentTarget(); got != stamp {
		return fmt.Sprintf("换靶之后 current 指着 %s，不是 %s（有别的发布者在同时换靶）", orNone(got), stamp)
	}
	return ""
}

// staleTempAge 是「临时软链多大才算上一个发布者留下的孤儿」。一次换靶从建临时
// 软链到 rename 只有几十微秒 ⇒ 比这还新的只可能是**另一个发布者正在用的**，
// 删了它，对方 rename 时就找不到自己的软链（报成「current 没换靶」）。
// （变量只是为了测试能拨动它：符号链接自己的 mtime 拨不动 —— os.Chtimes 跟的是靶。）
var staleTempAge = time.Minute

// removeStaleTempLinks 清掉上一个发布者崩在 symlink 与 rename 之间留下的临时
// 软链 —— 只清够旧的。
func (o *RuntimeOptions) removeStaleTempLinks(root string) {
	stale, err := filepath.Glob(filepath.Join(root, "."+CurrentName+".tmp-*"))
	if err != nil {
		return
	}
	// ⚠️ 这里用真实的时钟，不用可注入的 o.Now：比的是文件系统上的 mtime。
	cutoff := time.Now().Add(-staleTempAge)
	for _, s := range stale {
		if fi, err := os.Lstat(s); err == nil && !fi.ModTime().After(cutoff) {
			_ = os.Remove(s)
		}
	}
}

// randSuffix 给临时文件名一个独一无二的尾巴（crypto 随机；拿不到随机数时退到
// 纳秒时间戳，仍然独一无二）。
func randSuffix() string {
	var b [4]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(b[:])
}

// tilde 把家目录前缀换成 `~`（只为人读）。
func tilde(home, p string) string {
	if home != "" && strings.HasPrefix(p, home+string(filepath.Separator)) {
		return "~" + p[len(home):]
	}
	return p
}

// pruneOutcome 是一轮清理的结论。
type pruneOutcome struct {
	Pruned  []string          // **真的删掉了**的旧时间戳目录
	Failed  map[string]string // 删不掉的：时间戳 → 原因（目录还在，下一轮会再试）
	Kept    map[string][]string
	Skipped string // 判不出来的原因；非空 ⇒ 这一轮什么都没删
}

// prune 删掉**没人指向**的旧副本。
//
// ⚠️ 每次发布都留下一份几十 MB 的运行时副本 ⇒ 没有这一步，目录每轮长一份。
//
// ⚠️ 保留四样东西：最近的几份、**任何已知连接文件仍指向的那几份**（不只是
// MCP 配置——插件缓存、别的客户端的配置也算；否则它们指着的目录会被连根
// 清掉，下一次启动就是 ENOENT）、**current 指着的那一份**（跟随者都靠它
// 启动）、以及刚刚发布的这一份 ⇒ 删的都是**没人指向**的旧副本。
//
// ⚠️ 删的是**可再生的构建产物**（不是留痕、不是配置、不是源码）⇒ 永久删除。
// ⚠️ 删不掉的（权限、文件系统只读）要如实说：`pruned` 里只有真删掉了的。
func (o *RuntimeOptions) prune(keep string) pruneOutcome {
	pointed, why := o.referencedStamps()
	if why != "" {
		return pruneOutcome{Skipped: why}
	}
	stamps := o.stampDirs()
	recent := o.Keep
	if recent > len(stamps) {
		recent = len(stamps)
	}
	old := map[string]bool{}
	for _, s := range stamps[:len(stamps)-recent] {
		old[s] = true
	}
	delete(old, filepath.Base(keep))
	// current 指着的那份留着：所有跟随者都靠它启动。
	cur := o.currentTarget()
	out := pruneOutcome{}
	var doomed []string
	for s := range old {
		if len(pointed[s]) == 0 && s != cur {
			doomed = append(doomed, s)
		}
	}
	sort.Strings(doomed)
	for _, s := range doomed {
		if err := os.RemoveAll(filepath.Join(o.runtimeRoot(), s)); err != nil {
			if out.Failed == nil {
				out.Failed = map[string]string{}
			}
			out.Failed[s] = err.Error()
			continue
		}
		out.Pruned = append(out.Pruned, s)
	}
	// 因「还有人指着」而留下的要说出来：那是连接文件在钉版本，不是清理漏了。
	out.Kept = map[string][]string{}
	for s, files := range pointed {
		if old[s] {
			out.Kept[s] = files
		}
	}
	return out
}

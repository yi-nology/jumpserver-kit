package risk

import (
	_ "embed"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/oagentkit/tools/bashguard"
	"gopkg.in/yaml.v3"
	"mvdan.cc/sh/v3/syntax"

	"github.com/yi-nology/jumpserver-kit/model/jms"
)

// readonlyTable is the fleet's read-only vocabulary.
//
//go:embed readonly.yaml
var readonlyTable []byte

// table is the read-only policy table: the analyzer's base table plus the
// commands this fleet's daily sweeps actually run.
//
// It is built once. DefaultTable() hands out a copy, and a classification
// happens on every command an agent runs.
var table = sync.OnceValue(buildTable)

// tableFile is the shape of readonly.yaml.
type tableFile struct {
	Version  int                    `yaml:"version"`
	Commands map[string]commandSpec `yaml:"commands"`
	// Excluded names commands REMOVED from the merged table (see the yaml
	// for why a name belongs here).
	Excluded []string `yaml:"excluded"`
}

// commandSpec is one command's entry.
//
// A subcommand list is deliberately a list of what is SAFE: the writing
// verbs are not mentioned, so they cannot be reached by a typo in a deny
// list.
type commandSpec struct {
	SafeFlags   map[string]string `yaml:"safe_flags"`
	UnsafeFlags []string          `yaml:"unsafe_flags"`
	// NoBareOperands 把带裸操作数的调用从只读表里推开（crontab file 是
	// 安装形态）。注意它与 bashguard 里 git stash 形态的「裸跑即写」不同：
	// 叶子条目的裸跑（零参数）仍判 READ —— 那个语义由 classify 的
	// bareStdinInstall 补丁兜住。
	NoBareOperands bool                   `yaml:"no_bare_operands"`
	Subcommands    map[string]commandSpec `yaml:"subcommands"`
}

// buildTable merges the analyzer's base table with the file's additions.
func buildTable() *bashguard.Table {
	t := bashguard.DefaultTable()

	var f tableFile
	if err := yaml.Unmarshal(readonlyTable, &f); err != nil {
		// The table is embedded, so a parse failure is a build-time
		// mistake, not a runtime condition. Refusing to classify anything
		// as read-only is the safe answer: the confirmation gate then
		// applies to every command.
		return t
	}
	for name, spec := range f.Commands {
		t.Commands[name] = spec.policy()
	}
	// 除名在合并之后：含 I/O 或执行原语的 mini-language（sed 的 w/W/e，
	// awk 的 system()/管道执行）不可能被证明只读，「listed = proven
	// read-only」的契约被破坏 ⇒ 从最终表里拽出去，让它们落进与其它
	// 未证明命令相同的 MODIFY 待遇（tools#81 + 下游同族排查）。
	for _, name := range f.Excluded {
		delete(t.Commands, name)
	}
	return t
}

// policy turns one entry into the analyzer's policy shape.
func (s commandSpec) policy() bashguard.Policy {
	p := bashguard.Policy{
		ReadOnly:       true,
		SafeFlags:      map[string]bashguard.FlagKind{},
		UnsafeFlags:    s.UnsafeFlags,
		NoBareOperands: s.NoBareOperands,
	}
	for flag, kind := range s.SafeFlags {
		k, ok := flagKind(kind)
		if !ok {
			continue
		}
		p.SafeFlags[flag] = k
	}
	if len(s.Subcommands) > 0 {
		p.Subcommands = map[string]bashguard.Policy{}
		for name, sub := range s.Subcommands {
			p.Subcommands[name] = sub.policy()
		}
	}
	return p
}

// flagKind maps the file's spelling onto the analyzer's kinds.
func flagKind(s string) (bashguard.FlagKind, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "bool":
		return bashguard.FlagBool, true
	case "string":
		return bashguard.FlagString, true
	case "number":
		return bashguard.FlagNumber, true
	case "optional":
		return bashguard.FlagOptional, true
	}
	return "", false
}

// Classify buckets a shell command so the caller (and the agent) can decide
// whether to run it, run it dry, or stop and ask.
func Classify(cmd string) jms.CommandClass {
	return classify(cmd, 0)
}

// classify is Classify with a recursion budget: shell -c strings and eval
// arguments are classified again, and peel chains (sudo nohup timeout …) walk
// inward, so the budget stops a pathological nest from looping forever.
func classify(cmd string, depth int) jms.CommandClass {
	if strings.TrimSpace(cmd) == "" {
		return jms.CommandClass_UNKNOWN
	}
	if depth > 6 {
		// ⚠️ 预算用尽 ⇒ 这条命令被剥壳链 / shell -c / eval 包得太深，我们已经
		// 看不穿它了。「判定缺席本身就是风险信号」——与下面「超长」那条同一个
		// 理由：看不见的东西不能免确认放过去（旧行为归 UNKNOWN，而 UNKNOWN
		// 不要求确认）。
		return jms.CommandClass_DANGEROUS
	}
	// ⚠️ 超长 ⇒ DANGEROUS（2026-11-09 实测的填充绕过，dry_run 验证）：
	// bashguard 对 >MaxCommandLen 的命令拒绝判定（AllCalls/Invocations 全空）
	// ⇒ 归 UNKNOWN ⇒ 不要求确认——而 `<10KB 注释填充>\n rm -rf /x` 恰好
	// 撑过长度闸，确认门被无声绕过。一个 >10KB 的 agent 脚本正是「该让人
	// 看一眼的东西」：拒绝判定的命令按 DANGEROUS 走（比例恰当，且判定
	// 缺席本身就是风险信号）。上游 tools#80 会给 Decision 加 OverLength
	// 标记，届时改为按标记判定。
	if len(cmd) > bashguard.MaxCommandLen {
		return jms.CommandClass_DANGEROUS
	}
	d := bashguard.Analyze(cmd, table())
	// 「裸跑即写」的补丁（kit#34）：crontab 裸调用（零参数）读 stdin 安装
	// 整张表，是写形态——只读表机制表达不了这个语义（NoBareOperands 在
	// bashguard 里只对「有子命令的条目」表达「裸跑即写」，见
	// evalSubcommandPolicy 的 git stash；叶子条目裸跑照旧判 READ）。
	// 安装形态不能顶着「已证明无害」的 READ 标签走 ⇒ 在只读短路之前掀掉。
	if d.ReadOnly && bareStdinInstall(d.AllCalls) {
		d.ReadOnly = false
	}
	// 只读短路口**先于** destructive 走：所以「git 自己的执行钩子」这类
	// 「表里是只读、实际会 spawn 一条命令」的形态必须在这一步掀掉，否则
	// `git -c core.pager='sh -c "rm -rf /x"' log` 会一路判 READ（免确认）。
	if d.ReadOnly && gitConfigExecAny(d.AllCalls, depth) {
		d.ReadOnly = false
	}
	if d.ReadOnly {
		// The parser says this cannot write. That is the strongest
		// statement we can make without running it.
		return jms.CommandClass_READ
	}
	// The destructive judgement walks the WHOLE shell AST via upstream's
	// AllCalls (bashguard v0.12.0+, oagentkit/tools#35 — the field exists
	// precisely because this fleet used to hand-roll the same syntax.Walk):
	// Invocations only carries the outermost call, so a destructive command
	// wrapped in sudo/nohup/timeout/env/xargs, hidden in $(...) or a
	// backtick, or sitting in the second half of a pipeline used to sail
	// past the gate (measured: `sudo -n rm -rf /x` classified MODIFY — no
	// confirmation asked). Measured 2026-11-05.
	judged := false
	for _, c := range d.AllCalls {
		if c.Name == "" && len(c.Args) == 0 {
			// 裸赋值（FOO=bar / FOO=$(date)）：没有命令可判，什么都没跑。
			continue
		}
		if isUnknownCommandName(c) {
			// 命令名是动态的（$CMD -rf /、$(echo rm) -rf /）或压根没有名字：
			// 看不见跑的是哪个程序 ⇒ 与「解析器拒绝」同一条纪律，fail closed。
			// ⚠️ 旧行为：跳过这一条 ⇒ 载荷挂在 <dynamic> 上，整条落 MODIFY 免确认。
			return jms.CommandClass_DANGEROUS
		}
		judged = true
		if judgeInvocation(c.Name, c.Args, depth) {
			return jms.CommandClass_DANGEROUS
		}
	}
	if !judged && len(d.Invocations) == 0 {
		// Nothing was parsed — and WHY matters:
		//
		//   - The parser REFUSES the text (a syntax error). We then know
		//     nothing about what it would do, and "not proven safe" must not
		//     buy a free pass — the same reasoning as the over-length gate
		//     above. Measured: `rm -rf /x; (`, `if then fi` and
		//     `'unterminated` all classified UNKNOWN and ran with no
		//     confirmation asked.
		//   - It parses, but there is no invocation to judge (a bare
		//     assignment): nothing runs, so UNKNOWN stays right.
		//   - It parses and the only thing in it is a redirect: `> /dev/sda`
		//     writes the boot disk exactly like `cat img > /dev/sda`, which
		//     the table catches — it used to sail past because the redirect
		//     check sat BELOW this early return (measured).
		f := parsed(cmd)
		if f == nil {
			return jms.CommandClass_DANGEROUS
		}
		if dangerousRedirect(f) {
			return jms.CommandClass_DANGEROUS
		}
		return jms.CommandClass_UNKNOWN
	}
	for _, inv := range d.Invocations {
		if destructive(inv, depth) {
			return jms.CommandClass_DANGEROUS
		}
	}
	// A redirect into a device file is the same write as `dd of=/dev/sda`,
	// which the table catches — `cat img > /dev/sda` sailed past it until
	// the walk looked at Stmt.Redirects (measured 2026-11-06).
	if dangerousRedirect(parsed(cmd)) {
		return jms.CommandClass_DANGEROUS
	}
	// It writes something, but nothing we know how to call irreversible.
	return jms.CommandClass_MODIFY
}

// parsed is the command's AST, or nil when it does not parse. classify's
// two consumers (dangerousRedirect here, upstream's Analyze inside
// bashguard) used to parse the same text twice — one parse, two readers.
func parsed(cmd string) *syntax.File {
	f, err := syntax.NewParser().Parse(strings.NewReader(cmd), "")
	if err != nil {
		return nil
	}
	return f
}

// dangerousRedirect reports whether the command aims an output redirect at
// a device file.
//
// `cat disk.img > /dev/sda` writes the boot disk exactly like `dd
// of=/dev/sda` — the table catches the dd spelling; the redirect spelling
// only shows up on the statement's Redirects, which Invocations never
// carried. Device-node judgement is shared with the tee branch (kit#32):
// three syntax channels for the same write, one gate each.
func dangerousRedirect(f *syntax.File) bool {
	if f == nil {
		return false
	}
	found := false
	syntax.Walk(f, func(n syntax.Node) bool {
		st, ok := n.(*syntax.Stmt)
		if !ok {
			return true
		}
		for _, r := range st.Redirs {
			if !strings.Contains(r.Op.String(), ">") {
				continue // an input redirect reads; only writes count
			}
			target, lit := wordLiteral(r.Word)
			if !lit {
				// 动态目标（> $DEV / > $(…)）：看不见写到哪里，而写设备正是
				// 不可逆的那一类 ⇒ fail closed。
				// ⚠️ 旧行为：跳过 ⇒ `> $DEV` 落 UNKNOWN，不要求确认。
				found = true
				return false
			}
			if isDeviceNode(target) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// isDeviceNode 报告写目标是不是设备节点。重定向拼写与 tee 操作数拼写
// 共用这一份判定（kit#32）。
//
// /dev/null 与 /dev/zero 排除在外：丢弃输出是日常用法，/dev/zero 同样只是
// 丢弃写入。另外排除的是**伪设备**（终端与 fd 别名）：/dev/stdout、
// /dev/stderr、/dev/stdin、/dev/tty、/dev/console、/dev/fd/*、/dev/pts/*
// —— 往它们写是「把输出送到终端 / 另一个 fd」，不是抹盘。
// ⚠️ 旧行为把它们判成 DANGEROUS（`> /dev/stderr`、`tee /dev/stderr`、
// `dd of=/dev/null` 这类日常写法要一次多余的确认）。
// 其余 /dev/* 一律仍按设备走（fail closed：认不出的设备节点不当无害）。
func isDeviceNode(target string) bool {
	if !strings.HasPrefix(target, "/dev/") {
		return false
	}
	switch target {
	case "/dev/null", "/dev/zero", "/dev/stdout", "/dev/stderr",
		"/dev/stdin", "/dev/tty", "/dev/console":
		return false
	}
	if strings.HasPrefix(target, "/dev/fd/") || strings.HasPrefix(target, "/dev/pts/") {
		return false
	}
	// 这几个是**挂载点**（tmpfs / mqueue / hugepages），写在里面是写普通文件：
	// /dev/shm 是 MySQL tmpdir 与构建缓存的常用落点，判成设备会让日常命令要确认。
	for _, m := range []string{"/dev/shm", "/dev/mqueue", "/dev/hugepages"} {
		if target == m || strings.HasPrefix(target, m+"/") {
			return false
		}
	}
	return true
}

// dynamicWord 是上游 bashguard 给「动态词」的占位（$VAR / $(…) / 反引号）。
const dynamicWord = "<dynamic>"

// isLiteralArg 报告上游交下来的这个词是不是字面量（动态词会被替换成占位符）。
func isLiteralArg(s string) bool { return !strings.Contains(s, dynamicWord) }

// isUnknownCommandName 报告这次调用「跑的是哪个程序」不可知。
func isUnknownCommandName(c bashguard.Invocation) bool {
	// ⚠️ Contains 不用相等：上游对 `/usr/local/bin/$TOOL` 交下来的是
	// `/usr/local/bin/<dynamic>`（已拼好的字面前缀跟着留下）。
	if strings.Contains(c.Name, dynamicWord) {
		return true
	}
	// 有参数却没有名字：上游没能给出名字，同样看不见命令。
	return c.Name == "" && len(c.Args) > 0
}

// shellPayload 找 shell 的「-c 载荷」：-c 可能与别的短旗捆在一起
// （bash -lc '…'、sh -ec '…'）—— 只认字面 "-c" 会让 `bash -lc 'rm -rf /x'`
// 的载荷整个逃逸（旧行为落 MODIFY 免确认）。
func shellPayload(args []string) (string, bool) {
	for i, a := range args {
		if len(a) < 2 || a[0] != '-' || a[1] == '-' {
			continue
		}
		if strings.ContainsRune(a[1:], 'c') && i+1 < len(args) {
			return args[i+1], true
		}
	}
	return "", false
}

// unescapeQuotes 还原 bashguard 交下来的载荷里的 \" 与 \'。
//
// ⚠️ 上游 literalWord 对**双引号词**保留反斜杠转义：`bash -c "bash -c \"rm -rf /x\""`
// 的载荷交下来是 `bash -c \"rm -rf /x\"`，再解析一次时 `\"rm` 变成一个词、
// 命令名就不再是 rm ⇒ 内层载荷整个逃逸（旧行为落 MODIFY 免确认）。
func unescapeQuotes(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, `\"`, `"`), `\'`, `'`)
}

// onlyVersionOrHelpFlags 报告这次调用只是问版本/帮助（bash --version）。
// ⚠️ 只认长旗标：短旗标在各个 shell / 解释器上语义不一（bash 的 -v 是
// 「打印读入的行」而不是版本），认错会把一次真执行放过去。
func onlyVersionOrHelpFlags(args []string) bool {
	if len(args) == 0 {
		return false
	}
	for _, a := range args {
		switch a {
		case "--version", "--help":
		default:
			return false
		}
	}
	return true
}

// ── 解释器（perl / python / ruby / node / php / lua）──────────────────────

// gitExecKeys 是那些「值是一条命令、git 会去执行」的配置键（前缀匹配的用 / 标）。
//
// ⚠️ 白名单不是黑名单：认不出的键维持原判定（通常 MODIFY），否则每加一个 git 选项
// 都要改这里。这几个键的共同点是**git 自己 spawned 它们**（pager / ssh / editor /
// fsmonitor / diff / gpg / hooks / alias 的 `!` 形态 / filter 的 smudge-clean）。
var gitExecKeys = []string{
	"core.pager", "core.sshcommand", "core.editor", "core.fsmonitor", "core.hookspath",
	// core.gitproxy（ssh 前置代理）与 core.alternaterefscommand（列 ref 时执行）
	// 同样是「值是一条命令」。
	"core.gitproxy", "core.alternaterefscommand",
	"diff.external", "gpg.program", "alias.", "filter.", "pager.", "sequence.editor",
	"credential.helper",
}

// gitConfigExecAny 报告这组调用里有没有「git 的执行钩子配置」。
func gitConfigExecAny(calls []bashguard.Invocation, depth int) bool {
	for _, c := range calls {
		if gitConfigExec(c.Name, c.Args, depth) {
			return true
		}
	}
	return false
}

// gitConfigExec 判 `git -c <key>=<value>`：键是执行钩子 ⇒ 把值**当命令再判一遍**
// （`core.pager=less` 仍 MODIFY，`core.pager='sh -c "rm -rf /x"'` 危险）。
// ⚠️ 旧版整族落在只读表里 ⇒ `git -c core.pager='…' log` 判 READ（免确认、连写都不算）。
func gitConfigExec(name string, args []string, depth int) bool {
	if name != "git" {
		return false
	}
	for i := 0; i < len(args); i++ {
		kv := ""
		switch {
		case args[i] == "-c" || args[i] == "--config":
			if i+1 < len(args) {
				kv = args[i+1]
				i++
			}
		case strings.HasPrefix(args[i], "--config="):
			kv = strings.TrimPrefix(args[i], "--config=")
		}
		if kv == "" {
			continue
		}
		key, value, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(key)
		exec := false
		for _, want := range gitExecKeys {
			if strings.HasPrefix(key, want) {
				exec = true
				break
			}
		}
		if !exec {
			continue
		}
		value = strings.TrimPrefix(value, "!") // alias.x=!cmd 的 shell 形态
		if RequiresConfirmation(classify(value, depth+1)) {
			return true
		}
	}
	return false
}

// interpreterCodeFlags 给出该解释器「内联代码」的旗标（不是解释器 ⇒ ok=false）。
//
// ⚠️ 按**名字族**判，不是按精确名字：`python3.11 -c …` 与 `python3 -c …` 是同一件事，
// 精确表会让带版本号的那条悄悄免确认。⚠️ 但族匹配必须收紧到「python + 数字/点」——
// 放宽成前缀会把 `node_exporter`（只带旗标的守护进程）误判成「裸解释器读 stdin」。
//
// ⚠️ 代码字母**可以是捆绑短旗里的一员**：`perl -ne`、`perl -lane`、`python3 -uc` 都是
// 内联代码（实测执行语义：`python3 -uc 'print(1)'` 输出 1）。只认精确 `-e`/`-c` 等于
// 放过最常用的那种写法。
func interpreterCodeFlags(name string) (short string, long []string, ok bool) {
	if isPythonName(name) {
		return "c", nil, true
	}
	switch name {
	case "perl", "perl5":
		return "eE", nil, true
	case "ruby":
		return "e", nil, true
	case "node", "nodejs":
		// node 的 `--eval` / `--print` 与 `-e` / `-p` 是同一件事。
		return "ep", []string{"--eval", "--print"}, true
	case "lua", "luajit":
		return "e", nil, true
	case "php":
		return "r", nil, true
	}
	return "", nil, false
}

// isPythonName 报告 name 是不是 CPython 的可执行名（python / python2 / python3.11）。
func isPythonName(name string) bool {
	rest, ok := strings.CutPrefix(name, "python")
	if !ok {
		return false
	}
	for _, r := range rest {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}
	return true
}

// interpreterDanger 判解释器调用：
//   - 内联代码（perl -e '…'、python3 -c '…'、php -r '…'）⇒ 危险。判不了这门
//     语言要干什么（perl 的 unlink、python 的 shutil.rmtree 都不是 shell 原语，
//     靠关键字表只会漏），看不见 ⇒ 按危险走。与 eval 的区别是 eval 的载荷是
//     shell 文本、能再判一遍；这里判不了。
//   - 脚本在文件里（python3 manage.py migrate）、模块（python3 -m x）⇒ 与
//     `./deploy.sh` 同一次执行、同一个破坏面 ⇒ 同档（MODIFY 免确认）。
//   - 裸解释器读 stdin（python3 <<EOF、python3 - <<EOF）⇒ 载荷不在命令里 ⇒ 危险。
//   - 只问版本/帮助（python3 --version）⇒ 放行。
//
// ⚠️ 旧行为：整族不在表里 ⇒ 一律 MODIFY 免确认（`perl -e 'system("rm -rf /")'`
// 一行都不用确认就下发）。
func interpreterDanger(name string, args []string) bool {
	short, long, ok := interpreterCodeFlags(baseName(name))
	if !ok {
		return false
	}
	operand, module := "", false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-m" && i+1 < len(args) {
			module = true // -m <模块>：跑的是模块代码
			i++
			continue
		}
		if isCodeFlag(a, short, long) {
			return true // 内联代码：判不了 ⇒ 危险（连缺载荷的畸形写法也按危险收）
		}
		if a != "-" && strings.HasPrefix(a, "-") {
			continue
		}
		if operand == "" && a != "-" {
			operand = a
		}
	}
	if module || operand != "" {
		return false
	}
	if onlyVersionOrHelpFlags(args) || interpreterQueryFlag(args) {
		return false
	}
	return true // 裸解释器读 stdin
}

// isCodeFlag 报告这个旗标是不是「内联代码」：长旗精确匹配，短旗**可以是捆绑的一员**
// （`perl -ne` = -n + -e、`python3 -uc` = -u + -c）。
// interpreterQueryFlag 报告这些旗标只是「问版本 / 问帮助」：--version / --help 与
// 解释器自己的短旗标（-V / -v / -h）是**同一个动作**。
// ⚠️ 只对解释器放宽：shell 的 bash -v 是「打印读入的行」，与版本不是一件事。
func interpreterQueryFlag(args []string) bool {
	if len(args) == 0 {
		return false
	}
	for _, a := range args {
		switch a {
		case "--version", "--help":
			continue
		}
		if len(a) == 2 && a[0] == '-' && strings.ContainsRune("Vvh", rune(a[1])) {
			continue
		}
		return false
	}
	return true
}

func isCodeFlag(a, short string, long []string) bool {
	for _, f := range long {
		if a == f {
			return true
		}
	}
	if len(a) < 2 || a[0] != '-' || a[1] == '-' {
		return false
	}
	return strings.ContainsAny(a[1:], short)
}

// shellScriptOperand 报告 shell 这次跑的是不是一个**显式脚本文件**
// （bash deploy.sh / sh /opt/app/run.sh）。没有 ⇒ 载荷来自 stdin / 管道。
// ⚠️ `-s`（强制读 stdin）不是脚本文件：它正好相反。
func shellScriptOperand(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-s" {
			return "", false // 强制读 stdin：与「跑文件」正好相反
		}
		if a == "--" {
			continue
		}
		// 动态操作数（bash $SCRIPT / bash <(curl …)）看不见脚本内容 —— 与
		// cp x $DEST 同一条纪律：按「没有脚本文件」处理，落危险一侧。
		if !isLiteralArg(a) {
			return "", false
		}
		// stdin 的伪文件不是脚本文件：bash /dev/stdin < x.sh 读的还是 stdin。
		if a == "/dev/stdin" || a == "/dev/fd/0" {
			return "", false
		}
		if strings.HasPrefix(a, "-") {
			if a == "-" {
				return "", false // bash - 也是从 stdin 读脚本
			}
			if a == "-o" || a == "+o" || a == "-O" || a == "+O" {
				i++ // 这几个吃一个值（set -o errexit 的形态）
			}
			continue
		}
		return a, true
	}
	return "", false
}

// wordLiteral is a word's spelling when every part of it is literal text.
func wordLiteral(w *syntax.Word) (string, bool) {
	var b strings.Builder
	for _, p := range w.Parts {
		if !writePart(&b, p) {
			// ParamExp, CmdSubst, ArithmExp, ExtGlob … — dynamic.
			return "", false
		}
	}
	return b.String(), true
}

// writePart appends one word part when it is literal text; double quotes
// recurse because their contents are literal unless a $ or ` appears.
func writePart(b *strings.Builder, p syntax.WordPart) bool {
	switch t := p.(type) {
	case *syntax.Lit:
		b.WriteString(t.Value)
		return true
	case *syntax.SglQuoted:
		b.WriteString(t.Value)
		return true
	case *syntax.DblQuoted:
		for _, q := range t.Parts {
			if !writePart(b, q) {
				return false
			}
		}
		return true
	}
	return false
}

// judgeInvocation judges the command that will actually run: known wrappers
// are peeled (sudo, nohup, timeout, env, xargs, nice, stdbuf, setsid, exec,
// command), shells recurse into their -c string, and eval/exec execute their
// arguments as shell, so those arguments are classified again.
func judgeInvocation(name string, args []string, depth int) bool {
	name = baseName(name)
	// 剥壳之后的名字也可能是动态的：`sudo $CMD -rf /x` 的 AllCalls 是
	// {sudo [<dynamic> -rf /x]}，顶层只看到 sudo，剥到内层才是那个看不见的名字。
	// 这里是剥壳、find -exec、peelElsewhere 的**共同入口** ⇒ 一处覆盖全部路径。
	// ⚠️ 用 Contains 不用相等：上游会把「已拼好的字面前缀」一起留下
	// （`/usr/local/bin/$TOOL` 交下来是 `/usr/local/bin/<dynamic>`）。
	if strings.Contains(name, dynamicWord) {
		return true
	}
	// Shells: classify the script, not the shell.
	if isShell(name) {
		if payload, ok := shellPayload(args); ok {
			return RequiresConfirmation(classify(unescapeQuotes(payload), depth+1))
		}
		// 没有 -c，分两种：
		//   - 显式脚本文件（`bash deploy.sh`）：文件在那台机器上，与
		//     `./deploy.sh` 是同一次执行、同一个破坏面 ⇒ 同档（MODIFY 免确认）。
		//     把它判危险只会让「脚本执行」这一整族凭空要确认，而 `./deploy.sh`
		//     仍是免确认 —— 同一个动作两种待遇，等于教人绕开 shell。
		//   - 否则（裸 shell、`-s`、stdin / 管道 / 重定向喂脚本）：载荷根本不在
		//     这条命令里，看不见 ⇒ 与 sed -f / awk -f 同一条纪律，按危险走。
		//     ⚠️ 旧行为：return false ⇒ `printf 'rm -rf /' | sh`、
		//     `curl … | bash`、`sh -s < x.sh` 全部免确认。
		if _, ok := shellScriptOperand(args); ok {
			return false
		}
		return !onlyVersionOrHelpFlags(args)
	}
	if name == "eval" && len(args) > 0 {
		// eval executes its arguments as shell text.
		return RequiresConfirmation(classify(unescapeQuotes(strings.Join(args, " ")), depth+1))
	}
	if name == "env" {
		// `env -S 'rm -rf /'`：-S/--split-string 的值本身就是一条 shell
		// 命令行，env 把它拆词后执行。旧版把它当普通 flag 值跳过 ⇒ 载荷
		// 根本没进判定，整句落 MODIFY 免确认。按 shell 文本递归 classify。
		if s := envSplitString(args); s != "" {
			return RequiresConfirmation(classify(unescapeQuotes(s), depth+1))
		}
	}
	if real, rest, wrapped := peelWrapper(name, args); wrapped {
		return judgeInvocation(real, rest, depth+1)
	}
	// 「别处执行」的包装器（kit#26）：载荷不在本进程跑，而是进容器、进
	// 别的命名空间、切成别的用户——位置语义各不相同，所以按表取内层。
	if w, ok := peelElsewhere[name]; ok {
		if w.text != nil {
			if s := w.text(args); s != "" {
				return RequiresConfirmation(classify(s, depth+1))
			}
		} else if argv := w.argv(args); len(argv) > 0 {
			if argv[0] == "--" {
				argv = argv[1:] // 分隔符不是命令
			}
			if len(argv) > 0 {
				// 载荷是一整条命令**字符串**（watch 'rm -rf /x'）：它不是一个程序名，
				// 按 shell 文本判。旧版把它当名字交给 destructive ⇒ 判不动（免确认）。
				if len(argv) == 1 && strings.ContainsAny(argv[0], " \t") {
					return RequiresConfirmation(classify(argv[0], depth+1))
				}
				// 容器 / pod 里起一个**裸 shell 且不带 -i**（docker exec web sh、
				// kubectl exec pod -- bash）：不接 stdin 就跑不出载荷 ⇒ 维持 MODIFY，
				// 不凭空给排障日常加一次确认。带 -c 或脚本操作数的仍照判。
				//
				// ⚠️ 前提是「不带 -i」（复审 2026-12-10 抓的洞）：`-i` / `-it` 把本进程的
				// stdin 接了进去 ⇒ `echo 'rm -rf /' | docker exec -i web sh` 是**真能执行**
				// 的（当时判 MODIFY 免确认）。「stdin 不接」这个理由只在不带 -i 时成立。
				// 代价：`kubectl exec -it pod -- bash` 这类交互排障要一次确认（误报=一次
				// 确认；漏报=一次免确认的任意执行）。
				if len(argv) == 1 && isShell(baseName(argv[0])) && !stdinAttached(args) {
					return false
				}
				return judgeInvocation(argv[0], argv[1:], depth+1)
			}
		}
		// 内层定位不到（docker ps / su root 不带 -c）：按原样走下面的判定，
		// docker system prune / kubectl delete 仍在这里被抓住。
	}
	return destructive(bashguard.Invocation{Name: name, Args: args}, depth)
}

// stdinAttached 报告这次 docker/kubectl/podman 调用有没有把本进程的 stdin
// 接进去（`-i` / `--interactive` / `--stdin`，以及 `-it` 这类捆绑短旗）。
//
// ⚠️ 误报方向是安全的：把没接的认成「接了」只会让判定回到危险一侧（多一次
// 确认）；把接了的认成「没接」就是让管道载荷免确认跑过去 —— 所以短旗按
// 「捆绑里出现 i 就算」宽松认（`-ti`、`-it` 都算）。
func stdinAttached(args []string) bool {
	for _, a := range args {
		switch a {
		case "-i", "--interactive", "--stdin":
			return true
		}
		if len(a) >= 3 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a[1:], 'i') {
			return true
		}
	}
	return false
}

func isShell(name string) bool {
	switch name {
	case "sh", "bash", "dash", "zsh", "ksh", "ash":
		return true
	}
	return false
}

// peelValueFlags names the flags of each wrapper that consume the NEXT
// argument, so the peel lands on the command and not on a flag's value
// (`sudo -u root rm …` must not judge "root").
var peelValueFlags = map[string]map[string]bool{
	"sudo": {
		"-u": true, "-g": true, "-h": true, "-p": true, "-C": true, "-D": true, "-T": true, "-r": true, "-t": true, "-U": true,
		"--user": true, "--group": true, "--host": true, "--prompt": true, "--close-from": true,
		"--chdir": true, "--command-timeout": true, "--other-user": true, "--role": true, "--type": true,
	},
	"timeout": {"-k": true, "-s": true, "--kill-after": true, "--signal": true},
	"env": {
		"-u": true, "-C": true, "-S": true,
		"--unset": true, "--chdir": true, "--split-string": true,
		"--block-signal": true, "--default-signal": true, "--ignore-signal": true,
	},
	"xargs":  {"-I": true, "-L": true, "-n": true, "-P": true, "-s": true, "-d": true, "-E": true, "-e": true, "-i": true, "-l": true, "--replace": true, "--max-lines": true, "--max-args": true, "--max-procs": true, "--max-chars": true, "--delimiter": true, "--eof": true, "--arg-file": true},
	"nice":   {"-n": true, "--adjustment": true},
	"stdbuf": {"-i": true, "-o": true, "-e": true},
	"ionice": {"-c": true, "-n": true, "-p": true, "-u": true},
}

// peelBare names the wrappers whose arguments start at the first word that
// is not a flag.
var peelBare = map[string]bool{
	"nohup": true, "setsid": true, "exec": true, "command": true, "builtin": true,
}

// multicallWrappers 是多调用二进制（Kit#75）：首个非旗标操作数是 applet，
// 其余参数交给该 applet 执行（busybox sh -c … / busybox rm -rf …）。不剥壳
// 时只看外层命令名 busybox ⇒ 任意 applet 落 MODIFY 免确认。
var multicallWrappers = map[string]bool{
	"busybox": true,
	"toybox":  true,
}

// peelWrapper strips one wrapper layer. ok is false when name is not a
// wrapper (or carries no inner command), and the caller judges it as-is.
func peelWrapper(name string, args []string) (inner string, rest []string, ok bool) {
	if multicallWrappers[name] {
		i := 0
		for i < len(args) && strings.HasPrefix(args[i], "-") && args[i] != "-" {
			i++ // 跳过 busybox/toybox 自身的全局旗标，落在 applet 上
		}
		if i >= len(args) {
			return "", nil, false
		}
		return args[i], args[i+1:], true
	}
	vf, isWrapper := peelValueFlags[name]
	if !isWrapper && !peelBare[name] {
		return "", nil, false
	}
	if name == "command" && len(args) > 0 && (args[0] == "-v" || args[0] == "-V") {
		// `command -v bash` 查的是路径，不是跑 bash。剥下去会把 bash 当成
		// 要执行的命令，而它后面跟着一串名字 —— 正好命中「无 -c 的 shell」
		// 那条 fail closed，把一次纯查询判成要确认（实测：connectivity 配方
		// 的 `command -v bash nc curl ping getent ip ss` 被误判 DANGEROUS）。
		return "", nil, false
	}
	i := skipFlags(args, vf)
	if name == "env" {
		// env VAR=val … cmd: the assignments are not the command either.
		for i < len(args) && isAssignment(args[i]) {
			i++
		}
	}
	if name == "timeout" && i < len(args) && isDuration(args[i]) {
		i++ // the duration is not the command
	}
	if i >= len(args) {
		return "", nil, false
	}
	return args[i], args[i+1:], true
}

// skipFlags walks an argument list past the wrapper's flags and returns the
// index of the first operand（值 flag 连值一起跳过，`--` 之后的都算操作数）。
// 剥壳机制共用的这一步原先内联在 peelWrapper 里；「别处执行」的包装器
// 各有自己的位置语义，但「跳过 flag、落在操作数上」是同一个动作。
func skipFlags(args []string, valueFlags map[string]bool) int {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			return i + 1
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			return i
		}
		if valueFlags[a] {
			if i+1 >= len(args) {
				// 取值 flag 位于末尾（截断命令）：已经没有下一个词可吃，
				// 返回 len(args) 而不是 i+2（后者会让调用方切片越界 panic）。
				return len(args)
			}
			i += 2 // 取值 flag 的值不是命令
			continue
		}
		i++
	}
	return len(args)
}

// envSplitString 取 env 的 -S/--split-string 载荷（可多个，拼成一行）。
func envSplitString(args []string) string {
	var parts []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-S" || a == "--split-string":
			if i+1 < len(args) {
				parts = append(parts, args[i+1])
				i++
			}
		case strings.HasPrefix(a, "--split-string="):
			parts = append(parts, strings.TrimPrefix(a, "--split-string="))
		}
	}
	return strings.Join(parts, " ")
}

// elsewhereRule 是「别处执行」包装器的内层定位规则：载荷跑在容器里、别的
// 命名空间里、别的用户下——包装器只是运输工具，破坏面在载荷上。argv 与
// text 二选一：argv 把载荷当命令+参数取出来；text 把载荷当 shell 文本
// （su -c 的串要递归 parse，不是 argv）。
type elsewhereRule struct {
	argv func(args []string) []string // nil = 该包装器的载荷不是 argv 形态
	text func(args []string) string   // 载荷的 shell 文本；空串 = 没有
}

// peelElsewhere 列出「载荷在别处执行」的包装器（kit#26）。这批包装器
// 违反了剥壳机制原来的假设「命令最终在本机进程里跑」：docker exec 把
// rm -rf 送进容器、nsenter -t 1 -m -- 直落宿主机根文件系统、chroot 换根、
// su -c 换用户——内层命令从来没进过判定，落点全在 MODIFY 免确认档。
// 定位不到内层时调用方按原样走 destructive()，所以 docker/kubectl 在
// 这里的既有判定（system prune / delete）不受影响。
var peelElsewhere = map[string]elsewhereRule{
	"docker":  {argv: containerInner},
	"podman":  {argv: containerInner},
	"nerdctl": {argv: containerInner},
	"kubectl": {argv: kubectlExecInner},
	"chroot":  {argv: chrootInner},
	"nsenter": {argv: func(args []string) []string { return args[skipFlags(args, nsenterValueFlags):] }},
	"su":      {text: suShellText},
	"systemd-run": {
		argv: func(args []string) []string { return args[skipFlags(args, systemdRunValueFlags):] },
	},
	"watch": {argv: func(args []string) []string { return args[skipFlags(args, watchValueFlags):] }},
	// tar 的 --to-command / --use-compress-program / -I 收的是一条**命令行**，
	// tar 会去执行它（解包时每个文件一次）。旧版整族不在表里 ⇒
	// tar --to-command='sh -c "rm -rf /x"' -xf a.tar 落 MODIFY 免确认。
	"tar": {text: tarProgramText},
	// ssh 把主机之后的操作数**拼成一行 shell 文本**交给远端 shell。旧版不在表里
	// ⇒ ssh host 'rm -rf /data' 免确认（命令根本不在本机跑）。
	"ssh": {text: sshRemoteText},
	// rsync 的 -e / --rsh / --rsync-path 也是**一条命令**（前者本机起，后者远端起）。
	"rsync": {text: rsyncProgramText},
	// vim/vi/nvim 的 -c/--cmd/+cmd 与 socat 的 EXEC:/SYSTEM: 地址会把
	// 载荷交给子进程执行（kit#76）：取出来按 shell 文本递归判。
	"vim":   {text: vimShellText},
	"vi":    {text: vimShellText},
	"nvim":  {text: vimShellText},
	"socat": {text: socatProgramText},
}

// tarProgramText 取出 tar 会去执行的那条命令行（没有就返回空）。
// ⚠️ 同一纪律的多个拼写：--to-command / --use-compress-program /
// --rsh-command / -I / --info-script / -F，以及 GNU tar 的
// --checkpoint-action=exec=<cmd>（配合 --checkpoint=1 必触发，kit#76）。
func tarProgramText(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		for _, long := range []string{"--to-command=", "--use-compress-program=", "--rsh-command=", "--info-script=", "--new-volume-script="} {
			if v, ok := strings.CutPrefix(a, long); ok {
				return v
			}
		}
		if v, ok := strings.CutPrefix(a, "--checkpoint-action="); ok {
			if s := tarCheckpointExec(v); s != "" {
				return s
			}
			continue
		}
		if a == "--checkpoint-action" {
			if i+1 < len(args) {
				i++
				if s := tarCheckpointExec(args[i]); s != "" {
					return s
				}
			}
			continue
		}
		if a == "--to-command" || a == "--use-compress-program" || a == "--rsh-command" || a == "--info-script" || a == "--new-volume-script" || a == "-I" || a == "-F" {
			if i+1 < len(args) {
				return args[i+1]
			}
		}
	}
	return ""
}

// tarCheckpointExec 取 --checkpoint-action 的 exec=<cmd> 载荷（其它动作
// 如 dot/echo 不执行命令）；非 exec 动作返回空。
func tarCheckpointExec(action string) string {
	if v, ok := strings.CutPrefix(action, "exec="); ok {
		return v
	}
	return ""
}

// vimShellText 取 vim/vi/nvim 会交给子进程执行的 ex 命令载荷：-c/--cmd
// 的独立值与内联形、+cmd 形态。只认 shell 逃逸 :!cmd 与 system(...)；
// 其它 ex 命令（:set、:wq）返回空。
func vimShellText(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		var cmd string
		switch {
		case a == "-c" || a == "--cmd":
			if i+1 < len(args) {
				cmd = args[i+1]
				i++
			}
		case strings.HasPrefix(a, "--cmd="):
			cmd = strings.TrimPrefix(a, "--cmd=")
		case strings.HasPrefix(a, "-c") && len(a) > 2:
			cmd = a[2:]
		case strings.HasPrefix(a, "+") && len(a) > 1:
			cmd = a[1:]
		}
		if s := vimExShell(cmd); s != "" {
			return s
		}
	}
	return ""
}

// vimExShell 从一条 ex 命令里取出要执行的 shell 文本：:!cmd 的 cmd 与
// call system('cmd') 的引号内容。不认识的 ex 命令返回空（不是 shell）。
func vimExShell(cmd string) string {
	c := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(cmd), ":"))
	if strings.HasPrefix(c, "!") {
		return strings.TrimSpace(c[1:])
	}
	i := strings.Index(c, "system(")
	if i < 0 {
		return ""
	}
	rest := strings.TrimLeft(c[i+len("system("):], " 	")
	if rest == "" || (rest[0] != '\'' && rest[0] != '"') {
		return ""
	}
	q := rest[0]
	if end := strings.IndexByte(rest[1:], q); end >= 0 {
		return rest[1 : 1+end]
	}
	return ""
}

// socatProgramText 取 socat 地址里的 EXEC:/SYSTEM: 命令载荷（socat 会
// 把它交给子进程执行）；普通地址（TCP、OPEN、-）返回空。
func socatProgramText(args []string) string {
	for _, a := range args {
		up := strings.ToUpper(a)
		for _, p := range []string{"EXEC:", "SYSTEM:"} {
			if strings.HasPrefix(up, p) && len(a) > len(p) {
				return a[len(p):]
			}
		}
	}
	return ""
}

// rsyncProgramText 取出 rsync 会去执行的命令行（-e / --rsh / --rsync-path）。
func rsyncProgramText(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		for _, long := range []string{"--rsh=", "--rsync-path="} {
			if v, ok := strings.CutPrefix(a, long); ok {
				return v
			}
		}
		if a == "-e" || a == "--rsh" || a == "--rsync-path" {
			if i+1 < len(args) {
				return args[i+1]
			}
		}
	}
	return ""
}

// sshValueFlags 是 ssh 那些吃一个值的旗标：跳过去才落在主机上。
var sshValueFlags = map[string]bool{
	"-B": true, "-b": true, "-c": true, "-D": true, "-E": true, "-e": true,
	"-F": true, "-I": true, "-i": true, "-J": true, "-L": true, "-l": true,
	"-m": true, "-O": true, "-o": true, "-p": true, "-Q": true, "-R": true,
	"-S": true, "-W": true, "-w": true,
}

// sshRemoteText 取出 ssh 在远端跑的那行 shell 文本（交互登录返回空）。
// ⚠️ 只认位置参数：主机之后的全是远端命令，ssh 把它们用空格拼起来交给远端
// shell —— 所以它们是一条 shell 文本，按 shell 判。
// ⚠️ -o ProxyCommand=… 是本机执行，不在这条规则里（见 CHANGELOG 的已知缺口）。
func sshRemoteText(args []string) string {
	i := skipFlags(args, sshValueFlags)
	if i >= len(args) {
		return ""
	}
	return strings.Join(args[i+1:], " ")
}

// 各「别处执行」包装器里消耗下一个参数的 flag：定位内层时跳过值，否则
// 值会被误当容器名 / 镜像 / 命令（`docker run -v /:/host alpine rm …` 把
// /:/host 当了镜像，真命令就整体判错位）。等号形态（--user=root）是单
// token，通用路径自会跳过。
var (
	// containerGlobalValueFlags 是 docker/podman/nerdctl 在子命令**之前**的
	// 全局取值选项：不先跳过它们，`docker --context prod exec web rm -rf`
	// 的第一个操作数会被当成 "--context" 的值 "prod" 而不是 exec。
	containerGlobalValueFlags = map[string]bool{
		"-H": true, "--host": true,
		"-c": true, "--context": true,
		"--config": true,
		"-l":       true, "--log-level": true,
		"--tlscacert": true, "--tlscert": true, "--tlskey": true,
		"--root": true, "--runroot": true,
		"--storage-driver": true, "--storage-opt": true,
		"--namespace": true, "--cgroup-manager": true,
		"--events-backend": true, "--userns-remap": true,
		"--tmpdir": true, "--data-root": true, "--exec-root": true,
		"--pidfile": true, "--api": true, "--log-file": true, "--log-tag": true,
		"--identity": true, "--url": true, "--connection": true, "--kubeconfig": true,
		"--runtimes": true, "--conmon": true, "--cni-config-dir": true,
		"--network-config-dir": true, "--hooks-dir": true, "--default-network": true,
		"--cgroupns": true, "--cdi-spec-dir": true, "--secret": true,
	}
	containerValueFlags = map[string]bool{
		// docker/podman exec 与 run 的并集——run 的取值 flag 远多于 exec
		//（卷、端口、资源、网络、健康检查……）。
		"-u": true, "--user": true, "-w": true, "--workdir": true,
		"-e": true, "--env": true, "--env-file": true,
		"-v": true, "--volume": true, "--mount": true, "--name": true,
		"-p": true, "--publish": true, "--expose": true, "--link": true,
		"--network": true, "--net": true, "--mac-address": true, "--ip": true,
		"--dns": true, "--dns-search": true, "--dns-option": true, "--add-host": true,
		"-h": true, "--hostname": true, "--domainname": true,
		"-m": true, "--memory": true, "--memory-swap": true, "--memory-reservation": true,
		"--cpus": true, "--cpu-shares": true, "-c": true, "--cpu-period": true, "--cpu-quota": true,
		"--restart": true, "--runtime": true, "--platform": true, "--pull": true,
		"--entrypoint": true, "-l": true, "--label": true, "--label-file": true,
		"--cap-add": true, "--cap-drop": true, "--device": true, "--device-cgroup-rule": true,
		"--gpus": true, "--group-add": true, "--health-cmd": true, "--health-interval": true,
		"--health-retries": true, "--health-timeout": true, "--health-start-period": true,
		"--log-driver": true, "--log-opt": true, "--shm-size": true, "--stop-signal": true,
		"--stop-timeout": true, "--ulimit": true, "--sysctl": true, "--tmpfs": true,
		"--volumes-from": true, "--security-opt": true, "--storage-opt": true,
		"--cgroup-parent": true, "--pid": true, "--ipc": true, "--uts": true, "--userns": true,
		"-a": true, "--attach": true, "--cidfile": true,
	}
	kubectlExecValueFlags = map[string]bool{
		"-c": true, "--container": true, "-n": true, "--namespace": true,
		"--context": true, "--kubeconfig": true, "--cluster": true, "--user": true,
		"--pod": true, "--pod-name": true,
		// 全局选项：不登记值会把它后面的那个词当成子命令/操作数
		// （`kubectl --as system:admin exec pod -- rm -rf /` 被错位）。
		"--as": true, "--as-group": true, "--as-uid": true,
		"--server": true, "-s": true, "--token": true,
		"--username": true, "--password": true,
		"--client-certificate": true, "--client-key": true, "--certificate-authority": true,
		"--request-timeout": true, "--cache-dir": true, "-v": true, "--v": true,
		"--tls-server-name": true,
	}
	chrootValueFlags = map[string]bool{
		"--userspec": true, "--user": true, "-u": true, "--groups": true, "-g": true,
	}
	nsenterValueFlags = map[string]bool{
		"-t": true, "--target": true, "-S": true, "--setuid": true, "-G": true, "--setgid": true,
	}
	systemdRunValueFlags = map[string]bool{
		"--unit": true, "--property": true, "-p": true, "--description": true,
		"--slice": true, "--setenv": true, "-E": true, "--uid": true, "--gid": true,
		"--nice": true, "--working-directory": true, "--tty": true,
	}
	watchValueFlags = map[string]bool{
		"-n": true, "--interval": true,
	}
)

// containerInner 定位 docker/podman/nerdctl 的内层命令：
//
//	exec  [-flags] CONTAINER CMD…（container exec 同形）
//	run   [-flags] IMAGE    CMD…
//
// 第一个非 flag 操作数是容器/镜像，命令在它之后；之后没有词 = 没带命令
// （docker run -it alpine），按原样走调用方的判定。
func containerInner(args []string) []string {
	// 先跳过全局选项（--context / -H / --host …）再认子命令。
	rest := args[skipFlags(args, containerGlobalValueFlags):]
	if len(rest) > 1 && rest[0] == "container" && (rest[1] == "exec" || rest[1] == "run") {
		rest = rest[1:]
	}
	if len(rest) < 2 || (rest[0] != "exec" && rest[0] != "run") {
		return nil
	}
	tail := rest[1:]
	// --entrypoint 决定容器里跑的是哪个程序：镜像后面的操作数是**它的参数**，
	// 不是内层命令本身。旧版把 -c 'rm -rf /' 当成内层命令名（judgeInvocation
	// 拿到 "-c"）⇒ docker run --entrypoint sh img -c 'rm -rf /' 落 MODIFY 免确认。
	entrypoint := ""
	kept := make([]string, 0, len(tail))
	for i := 0; i < len(tail); i++ {
		if v, ok := strings.CutPrefix(tail[i], "--entrypoint="); ok {
			entrypoint = v
			continue
		}
		if tail[i] == "--entrypoint" && i+1 < len(tail) {
			entrypoint = tail[i+1]
			i++
			continue
		}
		kept = append(kept, tail[i])
	}
	j := skipFlags(kept, containerValueFlags)
	if j >= len(kept) {
		if entrypoint == "" {
			return nil
		}
		return []string{entrypoint}
	}
	if entrypoint == "" {
		if j+1 >= len(kept) {
			return nil
		}
		return kept[j+1:]
	}
	return append([]string{entrypoint}, kept[j+1:]...)
}

// kubectlExecInner 定位 kubectl「创建并进去执行」子命令的内层命令
// （kit#28：run 与 #26 已收编的 exec、同族的 debug 一样——载荷跑在 pod、
// 临时容器或 node 宿主里，不在本机进程）：
//
//	exec  [-flags] POD CMD…（`--` 之后是规范形态；无 `--` 时 flags → pod 名 → 命令）
//	run   [-flags] NAME CMD…（内层只在 `--` 之后；run 无 `--` = 不带命令）
//	debug [-flags] TARGET CMD…（内层只在 `--` 之后，同 run）
//
// kubectl 的全局 flag（-n/--context…）允许写在子命令前面，先跳过再认子命令。
func kubectlExecInner(args []string) []string {
	rest := args
	for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
		if kubectlExecValueFlags[rest[0]] && len(rest) > 1 {
			rest = rest[2:]
			continue
		}
		rest = rest[1:]
	}
	if len(rest) == 0 {
		return nil
	}
	switch rest[0] {
	case "exec":
		return kubectlExecArgs(rest[1:])
	case "run", "debug":
		// run 的 NAME 是要创建的 pod 名、debug 的 TARGET 是被调试对象
		// ——都不是命令；`--` 之后才是载荷，没有 `--` = 没有可判的内层。
		if i := slices.Index(rest[1:], "--"); i >= 0 {
			return rest[i+2:]
		}
		return nil
	}
	return nil
}

// kubectlExecArgs 是 exec 的内层定位：`--` 之后是规范形态；无 `--` 时
// flags → pod 名 → 命令。
func kubectlExecArgs(args []string) []string {
	for i, a := range args {
		if a == "--" {
			return args[i+1:]
		}
	}
	j := skipFlags(args, kubectlExecValueFlags)
	if j+1 >= len(args) {
		return nil
	}
	return args[j+1:]
}

// chrootInner：NEWROOT 是第一个操作数，命令是第二个；只有 NEWROOT 没有
// 命令 = 进去起交互 shell，没有可判的内层。
func chrootInner(args []string) []string {
	j := skipFlags(args, chrootValueFlags)
	if j+1 >= len(args) {
		return nil
	}
	return args[j+1:]
}

// suShellText 取 su -c/--command 的值：那是一段 shell 文本，交给 classify
// 递归分类（`su - root -c 'rm -rf /data'` 的载荷在引号里，不是 argv）。
func suShellText(args []string) string {
	for i, a := range args {
		if a == "-c" || a == "--command" {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		if s, ok := strings.CutPrefix(a, "--command="); ok {
			return s
		}
	}
	return ""
}

func isAssignment(s string) bool {
	eq := strings.IndexByte(s, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := s[i]
		if c != '_' && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func isDuration(s string) bool {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return false
	}
	if i < len(s) {
		switch s[i] {
		case 's', 'm', 'h', 'd':
			i++
		}
	}
	return i == len(s)
}

// RequiresConfirmation reports whether a command of this class has to be
// confirmed before it runs.
//
// Only DANGEROUS does. UNKNOWN is not escalated, and that is a deliberate
// trade-off: the classifier cannot place every command, so asking for a
// confirmation on everything it does not recognise would make the flag
// meaningless (the agent would set it without reading it).
//
// The flag is a speed bump, not a security boundary — the agent can always
// confirm. What it buys is that the destructive commands are the ones the
// agent has to think about.
func RequiresConfirmation(c jms.CommandClass) bool {
	return c == jms.CommandClass_DANGEROUS
}

// Rehearsal answers the question every dry run and every refusal answers
// the same way: would this command run, and if not, what is missing?
//
// A command runs when it needs no confirmation, or when the confirmation
// is already there. When it would not run, the answer carries the one
// sentence that tells the caller what to do about it.
//
// ⚠️ The WORDING is a cross-server contract: the management plane and the
// execution plane answer the same question ("would this run?"), and an
// agent that reads one of them has to read the other the same way. The
// sentence is built HERE, once — the planes each used to spell it for
// themselves, and one of them hard-coded "DANGEROUS" into a sentence that
// was supposed to name the class it actually found.
func Rehearsal(c jms.CommandClass, confirmed bool) (would bool, blocked string) {
	would = !RequiresConfirmation(c) || confirmed
	if !would {
		blocked = "classified " + c.String() + "; re-call with confirm=true to execute"
	}
	return would, blocked
}

// destructive reports whether one invocation is irreversible.
//
// The rules are on the command NAME and its arguments, because that is what
// the parser gives: the name of the program and its arguments. A dangerous
// word inside a string is not a command, and a dangerous command behind a
// wrapper (sudo, nohup, timeout) is still the same command.
//
// ⚠️ 双源约定（kit#24 顺带核实的那条）：上游 bashguard 已经算出
// Decision.Destructive，本函数**不消费**它——kit 自维护一张刻意更宽的
// 表（剥壳、mini-language 深检、find 的内层重判都宽过上游），上游表补
// 齐之前复用它只会窄化判定。漂移的门禁是本包的钉测试：每条「宽过上游」
// 的行为都有对应用例，上游追平与否在这里可见、可决策。
//
// depth 是递归预算：find -exec 的内层命令会再走一次判定（与 sudo/xargs
// 剥壳同一条纪律），预算由 classify 收口。
func destructive(inv bashguard.Invocation, depth int) bool {
	name := baseName(inv.Name)
	args := inv.Args
	// mini-language 深检（excluded 的后半段）：除名只把 sed/awk 拽出 READ
	// 档，落进 MODIFY——而 MODIFY 照旧免确认。带着写/执行原语的脚本必须
	// 在这里被判 DANGEROUS，否则 sed 's/x/y/e'（任意命令执行）会与
	// sed 's/a/b/'（纯文本过滤）走同一条免确认车道。
	if miniLanguageDanger(name, args) {
		return true
	}
	if interpreterDanger(name, args) {
		return true
	}
	if gitConfigExec(name, args, depth) {
		return true
	}
	switch {
	case name == "rm":
		// A recursive delete is the classic one. `rm -f file` is not.
		return hasFlag(args, "-r", "-R", "--recursive")
	case strings.HasPrefix(name, "mkfs"):
		return true
	case name == "wipefs", name == "shred":
		return true
	case name == "dd":
		// 写设备才是不可逆的那一类：dd if=... of=/dev/sda。写普通文件
		// （of=/tmp/img）与 `> file` / `tee file` 同档（MODIFY）。
		// ⚠️ 旧行为：任何 of= 都判危险 ⇒ `dd of=/dev/null` 这类日常丢弃被误判。
		for _, a := range args {
			if t, ok := strings.CutPrefix(a, "of="); ok {
				if !isLiteralArg(t) {
					return true // of=$DEV：目标不可见 ⇒ fail closed
				}
				return isDeviceNode(t)
			}
		}
		return false
	case name == "reboot", name == "shutdown", name == "poweroff", name == "halt", name == "kexec":
		return true
	case name == "init":
		// init 0 / init 6
		return slices.Contains(args, "0") || slices.Contains(args, "6")
	case name == "userdel", name == "useradd", name == "usermod",
		name == "groupdel", name == "groupadd", name == "passwd", name == "chpasswd",
		name == "gpasswd", name == "visudo":
		// Account and privilege changes: they are how someone gets in, and
		// undoing one is not in the tool's hands.
		return true
	case name == "systemctl":
		for _, a := range args {
			switch a {
			case "disable", "mask", "poweroff", "reboot", "halt", "kexec":
				return true
			}
		}
		return false
	case name == "iptables", name == "ip6tables":
		// -F/--flush 清链上的规则；-X/--delete-chain 删链——链上规则一并
		// 消失且不可撤销（kit#25：-X 不在判定表里，免确认就下发了）。
		return hasFlag(args, "-F", "--flush", "-X", "--delete-chain")
	case name == "nft":
		// nft 的语法是子命令式的：delete/flush 直接抹掉 table/chain/rule
		//（`nft flush ruleset` 一句清空整张防火墙）。list 系照旧不在此列。
		return slices.Contains(args, "delete") || slices.Contains(args, "flush")
	case name == "chmod", name == "chown":
		// `chmod -R 777 /` reaches everything; `chmod 644 file` does not.
		return hasFlag(args, "-R", "--recursive")
	case name == "kill", name == "killall", name == "pkill":
		// 单 token 带齐信号的形态：-9 / -KILL / -SIGKILL / --signal=KILL。
		if hasFlag(args, "-9", "-KILL", "-SIGKILL", "--signal") {
			return true
		}
		// 分离形态（kit#23）：`kill -s KILL <pid>`——信号名在下一个
		// token 上，POSIX 写法，原先不在表里。pkill 的 -s 是 session，
		// 它只有 --signal，不在这里判。
		if name == "pkill" {
			return false
		}
		for i := 0; i+1 < len(args); i++ {
			if (args[i] == "-s" || args[i] == "--signal") && isKillSignal(args[i+1]) {
				return true
			}
		}
		return false
	case name == "journalctl":
		// Vacuuming the journal deletes the audit trail.
		return hasFlag(args, "--vacuum-size", "--vacuum-time", "--vacuum-files", "--rotate", "--flush")
	case name == "find":
		// find 的批量删除形态（kit#24）：-delete 对每个命中直接 unlink，
		// 与 rm -rf 同破坏面；-exec/-execdir 对每个命中执行一条任意命令
		// ——与 sudo/xargs 兜底同一条纪律：跳过 {} 占位与 ; / + 终结符，
		// 把内层命令再走一次判定。
		for i := 0; i < len(args); i++ {
			switch args[i] {
			case "-delete":
				return true
			case "-exec", "-execdir":
				inner, consumed, ok := findExecBody(args[i+1:])
				if !ok {
					// 没有终结符：这条 find 自己跑不起来，内层不可定位
					// ——按危险走（宁枉勿纵）。
					return true
				}
				if len(inner) > 0 && judgeInvocation(inner[0], inner[1:], depth+1) {
					return true
				}
				i += consumed // 内层体消费掉，别把载荷的词再当 find 参数扫
			}
		}
		return false
	case name == "kubectl":
		// A dry run deletes nothing — asking for a confirmation on it
		// teaches the agent that the flag is meaningless (measured
		// 2026-11-06: `--dry-run=client` classified DANGEROUS).
		for _, a := range args {
			if a == "--dry-run" || strings.HasPrefix(a, "--dry-run=") {
				return false
			}
		}
		if slices.Contains(args, "delete") {
			return true
		}
		// --prune 把 apply 变成 delete（kit#31）：清单之外的现存资源会被
		// 删除——删除路径不可逆，与 kubectl delete 同破坏面。hasFlag 认
		// 等号拼写（--prune=true 载有 --prune）。
		if hasFlag(args, "--prune") {
			return true
		}
		// drain 的删数据形态（kit#31）：--delete-emptydir-data 把 emptyDir
		// 随驱逐清空（不可逆），--force 删掉不受控制器管理的 pod。裸 drain
		// 只是驱逐（可恢复），维持原判定。
		if slices.Contains(args, "drain") && hasFlag(args, "--delete-emptydir-data", "--force") {
			return true
		}
		return false
	case name == "helm":
		// 删整个 release（含其拥有的全部对象）与 kubectl delete 同破坏面
		//（kit#30）。uninstall 的别名族（del / delete / un，helm 的 cobra
		// Aliases）同档——换拼写换档就是 kit#23 那条免确认旁路。rollback
		// 可逆、install/upgrade 落原判定，不在此列。
		return slices.Contains(args, "uninstall") ||
			slices.Contains(args, "delete") ||
			slices.Contains(args, "del") ||
			slices.Contains(args, "un")
	case name == "truncate":
		// 对任意文件的 truncate 本就是数据销毁原语（不可逆截断，kit#33）
		// ——journalctl --vacuum（上面已判）的同意图旁路。全量入档（方案
		// A，宁枉勿纵）：按路径收窄的清单换个路径照样销毁任意数据；与
		// shred（恒不可逆）同族对齐。
		return true
	case name == "tee":
		// 设备写入的第三条语法通道（kit#32）：dd 的 of= 在表里、重定向有
		// dangerousRedirect，tee 此前免确认。目标操作数落在设备节点 ⇒
		// 与 dd 同破坏面；普通文件目标维持原判定（tee /etc/hosts 与
		// > /etc/hosts 同档）。
		for _, a := range args {
			if a != "-" && strings.HasPrefix(a, "-") {
				continue // tee 的旗标不吃独立值（--output-error 只收内联值）
			}
			if !isLiteralArg(a) {
				return true // tee $DST：目标不可见 ⇒ fail closed
			}
			if isDeviceNode(a) {
				return true
			}
		}
		return false
	case name == "crontab":
		// 「怎么进来的机制」家族的调度入口（kit#34）：-r 删整张 crontab
		//（不可逆，原调度内容丢失）；文件 / stdin 安装是持久化原语——改
		// 调度 = 改「什么在什么时候以谁的身份跑」，与 useradd/passwd 同族。
		// -e 交互态在 exec 通道里跑不通、-l 只读，都维持原判定。
		if hasFlag(args, "-r") {
			return true
		}
		if crontabOperand(args) {
			return true // 文件 / `-`（stdin）安装
		}
		// 裸调用读 stdin = 安装形态；带 -l / -e 的无操作数形态照旧。
		return !hasFlag(args, "-l", "-e")
	case name == "ip":
		// 与 iptables -F 同破坏面（kit#35）：flush 家族清空路由/地址/邻居
		// 表（远程机器直接失联），link set down 断接口、link del 删接口。
		// 对经堡垒机远程操作的执行面，断网类操作还把操作者自己锁在外面。
		// 其余（单条 add/del、拉起接口）可逆，维持原判定。
		return slices.Contains(args, "flush") || ipLinkCut(args)
	case name == "cp", name == "mv", name == "install":
		// 写设备的另外两条通道：目标操作数落在设备节点上，与 dd of= / 重定向 /
		// tee 同破坏面。⚠️ 旧行为：整族落 MODIFY 免确认（`cp img /dev/sda` 直写盘）。
		dest := ""
		for _, a := range args {
			if a != "-" && strings.HasPrefix(a, "-") {
				continue
			}
			dest = a // 最后一个操作数是目标（源是设备不算破坏）
		}
		if dest == "" {
			return false
		}
		if !isLiteralArg(dest) {
			return true // cp x $DEV：目标不可见 ⇒ fail closed
		}
		return isDeviceNode(dest)
	case name == "docker", name == "podman":
		for i, a := range args {
			if a == "system" && i+1 < len(args) && args[i+1] == "prune" {
				return true
			}
		}
		return false
	case name == "git":
		return destructiveGit(args)
	}
	// The uninstall scripts are destructive by name.
	return strings.HasSuffix(name, "-uninstall.sh")
}

// ── mini-language 深检（sed / awk）──────────────────────────────

// miniLanguageDanger inspects the SCRIPT CONTENT of the two demoted
// mini-languages (see readonly.yaml's excluded for why they left the
// read-only table). sed 和 awk 是带 I/O 与执行原语的图灵完备小语言：
// 「命令名是过滤器」证明不了「这次调用是过滤器」——判定要看脚本。
func miniLanguageDanger(name string, args []string) bool {
	switch baseName(name) {
	case "sed":
		return sedScriptDanger(args)
	case "awk", "gawk", "mawk":
		return awkProgramDanger(args)
	}
	return false
}

// 措辞级探测，宁枉勿纵：误报的代价是一次确认，漏报的代价是一次免确认
// 的执行。上游给 bashguard 补上脚本解析（tools#81）后可收紧精度。
var (
	// sedWriteRe 抓 w/W 写文件（空白分隔形态）：行地址形态（1w f、/re/w f、
	// 2,5w f）与 s///w 尾旗都落在这里——w 前允许数字、$/、分隔符，只排除
	// 字母与反斜杠（排除字母会把 '1w' 漏掉，排除数字会把地址形态漏掉）。
	sedWriteRe = regexp.MustCompile(`(?:^|[^\\a-zA-Z])[wW]\s+\S`)
	// sedExecRe 抓裸 e 命令与 s///e 尾旗（把替换结果当 shell 跑）：
	// e 后必须是空白或串尾——'s/eval/e/' 里被替换文本中的 e 后面跟着
	// 分隔符，不命中。
	sedExecRe = regexp.MustCompile(`(?:^|[^\\a-zA-Z])e(?:\s|$)`)
	// awkSystemRe 抓 system( / system ( 形态（函数名与括号间允许空白）。
	awkSystemRe = regexp.MustCompile(`\bsystem\s*\(`)
)

// sedWCommandDanger 判 sed 脚本里有没有 w/W 写命令：空白分隔形态由
// sedWriteRe 覆盖，再补合法但无空白的紧凑写法（1w/tmp/file、/re/w/tmp）。
// 排除 /w/d 这种「正则地址匹配字母 w」的误报：w 紧邻的两个斜杠里，
// 前一个斜杠前没有别的斜杠 ⇒ 它是开引号而不是闭合的地址分隔符。
func sedWCommandDanger(script string) bool {
	if sedWriteRe.MatchString(script) {
		return true
	}
	for i := 0; i < len(script); i++ {
		if script[i] != 'w' && script[i] != 'W' {
			continue
		}
		if i > 0 {
			prev := script[i-1]
			if prev == '\\' || (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') {
				continue
			}
		}
		if i+1 >= len(script) {
			continue
		}
		next := script[i+1]
		if next == ' ' || next == '\t' || next == '\n' || next == '\r' {
			continue // 空白形态归 sedWriteRe
		}
		if i > 0 && script[i-1] == '/' && next == '/' && strings.LastIndexAny(script[:i-1], "/") < 0 {
			continue // /w/d：正则匹配，不是 w 命令
		}
		return true
	}
	return false
}

// sedScriptDanger collects sed's script operands（-e/--expression 的值与
// 裸操作数）逐段探测；脚本在文件里（-f/--file）内容不可见，证明不了
// 无写——按危险走。
func sedScriptDanger(args []string) bool {
	var scripts []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-f" || a == "--file" || strings.HasPrefix(a, "--file="):
			return true
		case a == "-e" || a == "--expression":
			if i+1 < len(args) {
				scripts = append(scripts, args[i+1])
				i++
			}
		case strings.HasPrefix(a, "--expression="):
			scripts = append(scripts, strings.TrimPrefix(a, "--expression="))
		case strings.HasPrefix(a, "-") && len(a) > 1:
			// 其余 flag（含 -En 这类短旗捆绑）：不含脚本。
		default:
			scripts = append(scripts, a)
		}
	}
	for _, s := range scripts {
		if sedWCommandDanger(s) || sedExecRe.MatchString(s) {
			return true
		}
	}
	return false
}

// awkProgramDanger scans the awk program text for its exec/write
// primitives: system()、单竖线管道（print | "cmd"、cmd | getline——剔除
// || 与 && 后再找竖线）、print 重定向到带引号文件名（> "f" / >> "f"；
// 数值比较 $3 > 100 不带引号，不命中）。程序在文件里（-f/-E/-i/-p/-o
// 系）内容不可见——按危险走。
func awkProgramDanger(args []string) bool {
	awkFileFlags := map[string]bool{
		"-f": true, "--file": true, "-E": true, "--exec": true,
		"-i": true, "--include": true, "-p": true, "--profile": true,
		"-o": true, "--pretty-print": true,
	}
	// -v/-F/--assign/--field-separator 的**独立形**才吃下一个词；
	// 带值短形（-F:、-vx=1、--assign=x=1）自带值，不跳。
	valueFlags := map[string]bool{
		"-v": true, "-F": true, "--assign": true, "--field-separator": true,
	}
	var progs []string
	hasProgramFlag := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if awkFileFlags[a] || (len(a) > 2 && strings.HasPrefix(a, "-f")) {
			// -f 的捆绑短形（-fprog.awk）与全名都算脚本文件。
			return true
		}
		switch {
		case a == "--":
			// 分隔符本身不是程序，也不吃下一个词；下一个词是裸操作数。
		case a == "-e" || a == "--source":
			hasProgramFlag = true
			if i+1 < len(args) {
				progs = append(progs, args[i+1])
				i++
			}
		case strings.HasPrefix(a, "--source="):
			hasProgramFlag = true
			progs = append(progs, strings.TrimPrefix(a, "--source="))
		case valueFlags[a]:
			if i+1 < len(args) {
				i++
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			// 其余 flag（含自带值的短形 -F: / -vx=1 / --assign=x=1）不吃下一个词。
		default:
			if !hasProgramFlag {
				progs = append(progs, a) // 无 -e/--source 时第一个裸操作数是程序
			}
		}
	}
	for _, prog := range progs {
		if awkProgramUnsafe(prog) {
			return true
		}
	}
	return false
}

// awkProgramUnsafe 判一段 awk 程序文本是否含执行/写原语（system()、单竖线
// 管道、写文件重定向）。多条 -e 的程序逐段判，任一危险即危险。
func awkProgramUnsafe(prog string) bool {
	if awkSystemRe.MatchString(prog) {
		return true
	}
	// 单竖线：剔除逻辑或/与后再找管道（|| 与 && 是常见 benign 组合）。
	if strings.Contains(strings.ReplaceAll(strings.ReplaceAll(prog, "||", ""), "&&", ""), "|") {
		return true
	}
	return awkRedirectDanger(prog)
}

// awkRedirectDanger 扫描 awk 程序里的输出重定向（> / >>）。awk 里 > 也是
// 比较运算符，判据在右侧：裸数字常量（$3 > 100、NR>1）是比较；引号字符串
// （> "f"）、变量（> f）等非数字目标一律按写文件走（宁枉勿纵）。
func awkRedirectDanger(prog string) bool {
	for i := 0; i < len(prog); i++ {
		if prog[i] != '>' {
			continue
		}
		j := i + 1
		if j < len(prog) && prog[j] == '>' {
			j++ // >>
		} else if j < len(prog) && prog[j] == '=' {
			i = j // >= 是比较，不是重定向
			continue
		}
		for j < len(prog) && (prog[j] == ' ' || prog[j] == '\t') {
			j++
		}
		if j >= len(prog) {
			i = j - 1
			continue
		}
		if awkNumberStart(prog[j:]) {
			continue // 数值比较
		}
		return true
	}
	return false
}

// awkNumberStart 报告 s 是否以 awk 数值常量的形态开头（可带符号）。
func awkNumberStart(s string) bool {
	i := 0
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		i++
	}
	if i >= len(s) {
		return false
	}
	if s[i] == '.' {
		return i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9'
	}
	return s[i] >= '0' && s[i] <= '9'
}

// destructiveGit is the git subset that throws work away.
func destructiveGit(args []string) bool {
	for _, a := range args {
		switch a {
		case "clean":
			// git clean -fd（捆绑短旗同样带 f：hasFlag 认三种拼写）
			return hasFlag(args, "-f", "--force")
		case "reset":
			// git reset --hard
			return hasFlag(args, "--hard")
		case "push":
			// git push --force — and --force-with-lease, which overwrites
			// the remote the same way when the lease passes (it exists to
			// be run where --force would be; measured 2026-11-06:
			// --force-with-lease classified MODIFY, a silent bypass).
			return hasFlag(args, "-f", "--force", "--force-with-lease", "--force-if-includes")
		case "filter-branch":
			return true
		}
	}
	return false
}

// baseName is the program's name without its directory.
//
// A path is still a program: /usr/bin/rm is rm.
func baseName(name string) string {
	name = strings.TrimSpace(name)
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	return name
}

// hasFlag reports whether one of the flags is present, in any of the three
// spellings the command line allows:
//
//   - exact:             -f   --force
//   - bundled shorts:    -fdx carries -f（短旗可捆绑，rm -rf 早就如此）
//   - long with a value: --hard=HEAD~1 carries --hard
//
// 精确相等是旧规则，它把同一个动作按拼写分了两档：`git clean -f -d -x`
// 要确认而 `git clean -fdx`——更自然的写法——免确认直过（kit#23）。
// 误报方向是安全的：一次多余的确认；漏报方向是一次免确认的不可逆执行。
func hasFlag(args []string, flags ...string) bool {
	for _, a := range args {
		if len(a) < 2 || a[0] != '-' {
			continue // not a flag
		}
		if a[1] == '-' {
			// 长旗：--hard=HEAD~1 载有 --hard。
			if eq := strings.IndexByte(a, '='); eq >= 0 {
				a = a[:eq]
			}
			if slices.Contains(flags, a) {
				return true
			}
			continue
		}
		// 短旗或一捆短旗：-fdx 载有 -f。
		for _, f := range flags {
			if len(f) == 2 && f[0] == '-' && strings.ContainsRune(a[1:], rune(f[1])) {
				return true
			}
		}
	}
	return false
}

// isKillSignal 报告 token 是否指名 SIGKILL（信号名 / SIG 前缀形态 / 编号）。
// kill -s 的信号在下一个 token 上，得看值而不是 flag 本身。
func isKillSignal(s string) bool {
	s = strings.TrimPrefix(strings.ToUpper(s), "SIG")
	return s == "KILL" || s == "9"
}

// findExecBody 收集 -exec/-execdir 到它的 ; / + 终结符之间的命令（{}
// 是 find 填充的占位符，属数据不属命令词），返回去占位后的命令与消耗的
// 参数个数。ok=false：没有终结符——这条 find 自己跑不起来，内层不可定位。
// 终结符的 `\;` 形态：shell 里 ; 必须转义，parser 把字面量连同反斜杠
// 一起交下来（实测 AllCall 的 args 是 `\;` 两字符）。
func findExecBody(args []string) (cmd []string, consumed int, ok bool) {
	for j, a := range args {
		if a == ";" || a == "\\;" || a == "+" {
			return cmd, j + 1, true
		}
		if a == "{}" {
			continue
		}
		cmd = append(cmd, a)
	}
	return nil, 0, false
}

// bareStdinInstalls 列出「裸调用读 stdin = 安装/写入形态」的命令：表机制
// 表达不了「叶子命令裸跑即写」（见 classify 里的补丁注释），它们的裸调用
// 不能顶着 READ 档走。
var bareStdinInstalls = map[string]bool{
	"crontab": true,
}

// bareStdinInstall reports whether a bare (zero-argument) invocation of one
// of those commands appears in the command.
func bareStdinInstall(calls []bashguard.Invocation) bool {
	for _, c := range calls {
		if c.Name == "" {
			continue
		}
		if bareStdinInstalls[baseName(c.Name)] && len(c.Args) == 0 {
			return true
		}
	}
	return false
}

// crontabOperand 报告参数里有没有文件/stdin 操作数——crontab 的安装形态。
// `-` 是操作数（stdin 标记，不是 flag）；-u/--user 的值不是操作数。
func crontabOperand(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-" {
			return true // stdin 标记是操作数
		}
		if strings.HasPrefix(a, "-") {
			if (a == "-u" || a == "--user") && i+1 < len(args) {
				i++ // 限定用户的值不是操作数
			}
			continue
		}
		return true // 文件安装
	}
	return false
}

// ipLinkCut 报告这条 ip 调用是否断接口：`link set <dev> down`（拔网线）
// 与 `link del|delete <dev>`（删接口）。ip 的语法是 OBJECT + 操作词，按
// token 判，不按位置猜。
func ipLinkCut(args []string) bool {
	if !slices.Contains(args, "link") {
		return false
	}
	return slices.Contains(args, "del") || slices.Contains(args, "delete") ||
		(slices.Contains(args, "set") && slices.Contains(args, "down"))
}

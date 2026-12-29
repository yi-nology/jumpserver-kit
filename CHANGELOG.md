# 变更记录

本文件遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
本项目遵循[语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

### 变更

### 已知缺口（本轮新登记，**未修**）

### 新增

### 修复

## [0.24.3] - 2026-12-29
### 修复
- `pkg/risk`：awk 程序参数按真实取值语义解析——`-F:` 等带值短旗不再吞掉程序文本、多条 `-e`/`--source` 逐段判定（任一危险即 DANGEROUS）、`--` 只作分隔符；危险 awk 不再落 MODIFY 免确认（#74）。
- `pkg/risk`：新增 `busybox`/`toybox` 多调用包装器剥壳（跳过自身全局旗标取 applet，再按 applet 语义递归判定），`busybox sh -c 'rm -rf /'`、`sudo busybox rm -rf /` 等不再落 MODIFY 免确认（#75）。
- `pkg/risk`：`tar --checkpoint-action=exec`/`--info-script`/`-F`、`vim`/`vi`/`nvim` 的 `-c`/`--cmd`/`+cmd` 内 `:!cmd`/`system(...)`、`socat EXEC:`/`SYSTEM:` 识别为危险命令；同步移除 AGENTS.md 已知缺口中的 vim 一族（#76）。
## [0.24.2] - 2026-12-28
### 修复
- `pkg/jmsapi`：`apiURL` 只对 `?` 之前的路径段做穿越校验，查询串保留——修复 v0.24.1 中 `ValidateAPIPath` 在传输层误拒合法查询串路径（adhoc gather 报告 `?asset_id=`、`ListAll` 的「路径自带查询」约定）；`#` 片段、反斜杠、控制字符仍拒绝，`id`/`sub` 与委派签名路径中的 `?` 仍拒绝（#62 回归）。
## [0.24.1] - 2026-12-28
### 新增
- `jmsapi.ValidateAPIPath`：路径段校验（拒绝 `..` 路径穿越、内嵌查询符与控制字符），网关方法、`apiURL` 传输层与委派签名路径共用（#62）。

### 修复
- `pkg/risk`：`skipFlags` 末尾遇取值旗标返回 `len(args)`，`nsenter -t` / `systemd-run -p` / `watch -n` 缺参数不再切片越界 panic（#58）。
- `pkg/risk` 高危命令免确认绕过收口：`sudo`/`env` 长选项、`env -S` 载荷递归分类、`docker`/`podman`/`nerdctl` 全局选项、`kubectl` 全局值选项、`awk` 的 `system(` 与非数值重定向、`sed` 的 `1w/tmp/file` 紧凑写法（#59）。
- `pkg/jmsapi` 委派身份自动解析：`lookupIdentity` 必须精确（忽略大小写）匹配返回的 `username` 才采信 `id`，否则拒绝签发——防 AI 委派凭据错签给 admin 或其他用户（#60）。
- `pkg/jmsapi` 密钥文件权限：密码 / TOTP / 委派密钥文件在 POSIX 上拒绝组或其他用户可读（权限过宽），报错提示 `chmod 600`（#64）。
- `pkg/jmsapi` 分页：`listAll` 始终读取服务端 `EnvelopeCount`，`ListAll` / `ListAllQuery` 在夹断端点继续翻页，不再静默丢后半部分数据（#61）。
- `pkg/jmsapi` 写请求遇过期 Bearer 401：`invalidateBearer()` 清缓存并在错误里提示重试；写请求本身仍不自动重发（#63）。
- `pkg/rpcapi`：`execFace.Invoke` 入口判 `call == nil`，返回错误而不是 nil 解引用 panic（#65）。
- `pkg/httpapi`：`http.Server` 配 `ReadHeaderTimeout: 10s` 与 `IdleTimeout: 120s`；invoke 先 `bytes.TrimSpace` 再校验 JSON 对象，带前导空白的合法 JSON 不再被拒（#66）。
## [0.24.0] - 2026-12-26
### 变更
- **发布逻辑 Go 化**：两个服务仓的 `script/publish-mcp.py`（及其测试）移除。发布到运行时目录、启动自检、
  稳定指针 `current` 换靶、清理没人指向的旧副本、连接文件迁移 —— **实现只有一份**，在本仓的
  `pkg/integrations`（`runtime.go` / `runtime_publish.go` / `readers.go` / `repoint.go`）；两个服务各出一个
  薄壳子命令 `<二进制> runtime publish|status|point`（无需 Python）。发版链 `script/release.py` 改成薄壳：
  调 `runtime publish --json --repoint ~/.minimax/mcp.json`，只读它的结论（迁移逻辑随之搬进二进制）。
  ⚠️ **先发本仓的 tag，再更新两个服务的 require**（新 API：`integrations.Publish / Status / Point /
  Repoint / EntryEnv`）。
- `pkg/integrations` 的 `install` / `build`：`--binary` 指向**时间戳目录**时提示「这是钉版、稳定指针在哪」，
  但**不改写**传入的路径 —— 钉一版是正当需求，显式输入要算数（0.23.3 登记的缺口在此处置：选提示，不选自动改写）。
- 启动自检的应答判据收紧：stdout 上出现一行 **id 对得上的 JSON-RPC 应答**才算起得来（原先任何非空行都算）。
- 出处读取（`vcs.revision` / `vcs.modified`）直接读二进制的构建信息（`debug/buildinfo`），不再依赖 PATH 上有 `go`。
- 连接文件清单补上 codebuddy 的**项目级**落点（`<cwd>/.mcp.json`）；`script/test_release.py` 重写为薄壳的
  11 例（子命令说没起来必须停、结论缺字段必须停、`--dry` 什么都不跑、**只有迁移没成时链继续走**），并接进 CI。
- **发布成功但连接文件没迁成**是另一种状态，不再说成「发布失败」：子命令先把结论写成 JSON
  （`ok=true` + `repoint_error` 说原因）再退 1；`release.py` 按状态分流 —— 这种继续走并在末尾点名要手工改什么，
  其余的非零退出才停（并写清楚：tag 已推、current 仍指上一版、续走要**单跑**发布这一步、不要重打 tag）。
- `runtime point --json` 也交回机读结论（`stamp` / `current` / `current_link`）；旗标写错是**用法错误**
  （退出码 2，不再把 flag 包的话打第二遍）；`--` 之后全是位置参数；`--keep < 1` 与 `--launch-timeout <= 0`
  报用法错误（底座把 `<=0` 当「没给」，传 0 的人原本会静默拿到默认值）。
- 迁移认 **argv 数组形态**（MiMo 等：可执行文件在第 0 个，只换它、其余参数留着）与 **`~` 开头**的 command ——
  与扫描、清理同一个判据（此前这种条目既不改写也不列进钉版，还被报成「都已经指着」）。
- 迁移结论的 JSON **不带**正主条目的 env（里面是凭据；`runtime publish --json` 的 stdout 是给人抄进日志的）。
- 连接文件**不存在**不再被说成「不是合法 JSON」；env 里不是字符串的值点名报出（启动自检没带上它们）。
- `release.py --dry` 跳过 `--doctor`（它要真登录堡垒机；`--dry` 是「只看步骤」）。
- `script/mutate-runtime.py`：48 条变异；开跑前静态核每条 `-run` 匹配到真实测试；平台豁免要拿证据。

### 已知缺口（本轮新登记，**未修**）
- 启动自检的整组杀够不着 **setsid 另起会话**的孙进程（守护进程化的那种）：收尾仍有界（`WaitDelay`），
  那个孤儿活到它自己退出。两个服务都不这么做。
- `loadJSONDoc` 的 jsonc 注释剥离**不认字符串**（值里带 `/* … */` 的会被剥掉）：只在**读**时用
  （展示、取 env），带注释的文件本来就拒绝写回，所以不会把文件改坏。
- 文本 reader（jsonc）的扫描只认**字面**的 `<运行时根>/<时间戳>/` 路径片段（分隔符 `/` 与 `\` 都认）：
  相对路径、经软链别名进来的看不见（JSON 的 reader 走 `resolvedRef`，能认别名）。
- 「等一个空闲时间戳目录名要**有界**」没有变异盯着（拿掉上界是死循环），由测试断言本身守。

### 新增
- `integrations.Publish`（发布结论可机读：`ok` / `binary` / `connection_path` / `launch` / `provenance` /
  `pruned` / `repoint`）、`integrations.Status`、`integrations.Point`、`integrations.Repoint`
  （**自己核实** current 与新二进制是同一个文件，不信调用方）、`integrations.EntryEnv`。

### 修复
- 启动自检的收尾不再可能被拖住，也不再留孤儿：被检进程自成进程组、整组杀，`Wait` 另有兜底上限；
  整组杀撞上被检进程正在 fork 时漏网的那个子进程，等 `Wait` 回来再补一刀。
  ⚠️ 不能拿 `exec.ErrWaitDelay` 当「有漏网」的信号：进程是被我们杀掉时 `Wait` 报的是退出错误。
- 「按设计拒绝服务」收紧为**只有一种**：退出了、并且点名了缺哪个配置变量（`JUMPSERVER_URL is required` /
  `a credential is required: JUMPSERVER_TOKEN …`）。此前任何非 panic 的 stderr 输出都算「起得来」——
  一个因真 bug 启动即退的二进制会被换到 current 上，所有跟随者跟着起不来。
- 启动自检不再把「写 stdin 失败」当成「起不来」：被检进程可能退得比我们发请求还快（缺配置时
  十几毫秒就退；CI 的 amd64 机器上真撞上 broken pipe）⇒ 照常等它的 stdout 关上、按它自己的话分类。
- 启动自检的失败原因取 **`FATAL` 那一行**，不是 stderr 第一行：真二进制在它前面还有第三方库的 WARNING
  （dynamicgo），真原因原本藏在第二行（固件 `pkg/integrations/testdata/startup_refused.stderr`）。
- 换靶撞上另一个发布者时不再说谎：临时软链的名字独一无二（pid + 随机尾巴）、别人留下的只清**够旧**的
  （刚建的是对方正在用的）、rename 之后**读回核对** current 真的指到这一份。
- 清理删不掉的目录不再报成「已删」：`pruned` 里只有真删掉了的，删不掉的带原因另报（`prune_failed`）。
- 建时间戳目录以 `Mkdir` 为准（原子）：名字刚被另一个发布者抢走就等下一个名字，不报错；等待**有界**。
- `runtime status --json` 在运行时根还不存在时 `stamps` 是 `[]` 而不是 `null`；`prune_failed` 没有时是 `{}`。
- 结果的 JSON 键集有金样测试钉着（`TestTheJSONContractNamesEveryKeyExactly`）：`release.py` 按键名读它，
  跨语言的契约编译器不管。
## [0.23.3] - 2026-12-26
### 变更
- `script/release.py`：发服务时不再每次改写 `~/.minimax/mcp.json` 的 `command`，而是把
  **跟随本服务的条目迁移到稳定指针** `…-runtime/current/<bin>` —— 跟随者 = 正主（`jms-exec` / `jumpserver`）、
  已指着 `current` 的、与正主指着同一时间戳目录的（`jms-exec-1060` 这类）；指着别的目录的条目是钉版，不动；
  根目录外的不碰。⚠️ 只在 `current` **真的**指到这次发布的目录时才迁（`realpath` 比对）：publish 建不了软链时
  它不换靶且不算失败 ⇒ 条目退回时间戳路径，绝不指一个不存在的 `current`。冒烟走同一条判据选出的路径；
  `--dry` 不再拿占位路径去列「迁移」。此后每次发版都不再需要改连接文件 —— 发布脚本换靶，重启会话即新版。
  配套回归测试 `script/test_release.py`（5 例，不跑发版链任何一步）。两个服务仓的配套改动见各自 CHANGELOG。
- 文档：`AGENTS.md` 铁律 1「改源码 ≠ 生效」与「构建 + 验证」步骤按稳定指针改写。

### 已知缺口（本轮新登记，**未修**）
- `pkg/integrations` 的 `build` / `install` 仍把 `--binary` 原样写进插件与客户端配置：传了时间戳目录照样被钉住，
  三次发版后被清理 ⇒ `spawn … ENOENT`。本轮靠文档（传 `current` 路径）与 `publish-mcp.py --status` 兜；
  「自动改写成 `current`」要改本包并先发 kit tag，记为后续。
- `release.py --dry` 仍会真跑 `--doctor`（真 koko 登录）除非加 `--no-doctor`；预检要求干净树 ⇒ 未提交的改动只能验到预检这一步。
## [0.23.2] - 2026-12-24
### 修复
- 恢复 `google.golang.org/genproto` facade 间接依赖（`v0.0.0-20240227224415-6ceb2ff114de`）到 go.mod / go.sum / restore 清单：
  2026-12-24 地板波的 `go mod tidy` 把它删掉了，三仓 go.work 工作区模式的 MVS 回落旧版 genproto，
  与 `googleapis/rpc` 冲突（ambiguous import …/googleapis/rpc/status），Guard mutations 全灭（与 61c78b4 同因）。
## [0.23.1] - 2026-12-24
### 变更
- 文档：README「JumpServer 版本与能力」补充认证方式边界（SSH 公钥仅 koko 登录、REST 只认 PrivateToken / 登录 Bearer）；`llms.txt` 同步。
- 依赖地板追平（oekit BOM v0.16.14）。
## [0.23.0] - 2026-12-24
### 变更
- **能力清单 Since 预解析**：`initSince()` 在包初始化时把每个声明的 `Since` 解析成 `Release`，
  `State()` 不再每次重新解析常量字符串；畸形 `Since` 仍按 `CapabilityUnknown` 处理。
- **`Release.IsZero()`**：区分「未建立 release」与「零值」。

### 新增
- 探测测试：public/open 成功后不再触发回退的 chat-ai 探测；public/open 404/500 时正确回退；
  `ValidateVersionSetting` 覆盖首尾空白/大小写；所有 `Since` 声明格式自检。
## [0.22.0] - 2026-12-24
### 变更
- **能力清单扩展（JumpServer 5.3.0 对齐）**：新增 `CapSecurityOverview`（个人安全凭据概览
  `/authentication/security-overview/`，Since 5.3.0）与 `CapUserCredentials`（管理员视角的
  用户凭据总览 `/audits/user-credentials/`，Since 5.3.0），各带代价与缺失建议；真实机
  5.2.1 上为 absent、只知代次时为 unknown。

### 新增
- **`Profile.Capabilities()`**：按声明顺序返回每个能力的声明信息（Capability / Const / Name /
  Since）与三态 State（`CapabilityStatus`），供状态/诊断答复渲染能力表，避免调用方再抄一份清单。
## [0.21.0] - 2026-12-23
### 变更
- **精确 release 探测 + 版本化能力（JumpServer 5.3.0 对齐）**：
  - 新增 `Release`（`ParseRelease` / `AtLeast` / `SameRelease`），解析
    `v5.2.1-ce` / `v4.10.19-ce` / `5.2.1`（major 限 4/5，版本后缀只认字母数字）；
  - 版本探测先**免认证** `GET /api/v1/settings/public/open/` 读 `INTERFACE.version`
    （实测 v5 `v5.2.1-ce`、v4 `v4.10.19-ce`，一次请求、不依赖凭据），
    取不到/解析不了才回退原「chat-ai vs 必缺路径」双探测（只得出代次）；
  - `Profile` / `VersionReport` 携带精确 release，`VersionRowFor` 显示
    `v5.2.1-ce (detected)` 并在配置 release 与探测不一致时告警（建议精确版本）；
  - `CapabilityDecl` 新增 `Since`（代次内最低 release）与 `AbsenceAdvice`；新增
    `CapAgentAudit` / `CapAgentClients` / `CapLogCategory`（v5，≥5.3.0）；`CapDelegation`
    标 `5.0.0`；只知代次时晚于代次首版的 `Since` 返回 `CapabilityUnknown`（不猜）；
  - `JUMPSERVER_VERSION` 接受精确 release（`ValidateVersionSetting` 供两个配置装载器用，
    非法值启动即拒）。
- **分页 walker 修复服务端夹断页大小**：`listAll` 在服务端 `count` 大于已读行数时按
  实际返回行数续翻（5.3 Agent 审计 `page_max_limit=100` 不再被 1000 页大小误判读完），
  并给无 id 行补规范 JSON 去重键防止忽略 offset 的端点死循环。
- `api.go` 补 5.3 端点常量（`ResAgentAuditSessions` / `ResAgentAuditActions` /
  `ResUserAgentClients` / `ResSecurityOverview` / `ResUserCredentials` /
  `ResSettingsSearch` / `ResPublicOpen`），修正「全部端点 v4/v5 同路径」的过时注释。

### 新增
- 测试：`release_test.go`（解析/比较、public/open 单请求无 Authorization、回退探测、
  按 release 的能力状态、报告/doctor 文案、配置值校验）与 `list_walk_test.go`
  （夹断页续翻 / 忽略 offset 停止）。
## [0.20.2] - 2026-12-20
### 变更
- **`github.com/oekit/pkg` `v0.84.0` → `v0.85.0`**（依赖地板追平；同步 `script/restore-go-modcache.sh`）。
- **jmsapi 分页遍历合并为单一 walker**：`listAll` 与 `listAllCounted` 两份几乎逐字重复的
  分页循环合并为 `listAll(ctx, path, extra, counted)`（`ListAll` / `ListAllQuery` /
  `ListAllCounted` 共用）：首次页降级、重复 id 防死循环、服务端 count 截止与中途错误文案只留一处；
  `list.go` 240 → 185 行。
- **jmsapi 请求构建与 401 刷新去重**：抽出 `staleBearer` / `withBearerRefresh` /
  `authedGet` / `apiError` 共用助手，三份「401 刷新 Bearer 重试一次」与
  `doOnce` / `doBinaryOnce` / `doBinaryToOnce` 的请求构建、状态错误构造合并为
  单份（`jmsapi.go` 754 → 729 行）；行为与错误文案不变。
- staticcheck 清零：简化 `pkg/arch/verdict.go`（S1011）；`pkg/audit/audit_test.go`
  补上被丢弃的过滤后 `total` 断言（应为 2）。
## [0.20.1] - 2026-12-20
### 变更
- **`google.golang.org/grpc` `v1.85.0` → `v1.86.0`**（含 `genproto/googleapis/api` 对齐）：修 `ServeHTTP` 无界缓冲安全问题、`v1.85.0` `ClientConn.Close()` 挂死回归、RLS 缓存键冲突与多处 xDS 溢出/panic；gzip 解压提速约 30%，流式 RPC 去掉每调用监控 goroutine，HTTP/2 控制缓冲改环形缓冲；同步 `script/restore-go-modcache.sh`。
## [0.20.0] - 2026-12-20
### 变更
- **全量升级依赖地板**（`go get -u ./...`，17 个模块）：
  - `oagentkit/guardx` `v0.31.0` → `v0.34.0`：permgate 派发器解包词法面单源化
    （`UnwrapDispatch`），补上 `sudo bash -c 'rm -rf /'` 等前缀派发链 / 选项间夹裸参数
    的内层段可见性（deny 更拦、allow 更严，均取保守侧）；
  - `oagentkit/tools` `v0.19.0` → `v0.21.0`：`bashguard` 解包委托 `permgate` 单源
    （本仓仅用 `bashguard`，不涉及 `cmdpolicy.New` 空规则集 BREAKING）；
  - `mvdan.cc/sh/v3` `v3.14.1` → `v3.15.0`：syntax 解析加固（本仓仅用 `syntax` AST，
    不涉及 `interp` 两项行为变更）；
  - `google/jsonschema-go` `v0.4.3` → `v0.4.4`：`$ref` 循环报错替代栈溢出、正确分类
    `json.Number`（配合 go-sdk v1.9.1）、`$ref` 默认值解析修复；
  - 间接依赖同步抬升：`x/net v0.65.0` / `x/sys v0.51.0` / `x/text v0.45.0` /
    `x/arch v0.34.0` / `sonic v1.16.0` / `dynamicgo v0.9.3` / `gjson v1.21.3` 等，
    同步 `script/restore-go-modcache.sh`（59 个模块）。
## [0.19.1] - 2026-12-20
### 变更
- **依赖地板追平**：`oekit/pkg` `v0.82.0` → `v0.84.0`、`oekit/kitex` → `v0.12.0`（含 genproto rpc 新伪版本），同步 `script/restore-go-modcache.sh`；无业务行为变化。
## [0.19.0] - 2026-12-20
### 新增
- **`pkg/integrations`**：客户端接入安装器（`install`：ZCode / MiniMax / CodeBuddy / Qoder / MiMo）
  与插件/技能包构建器（`build`、`octop`）的共用 Go 实现（纯标准库，零 Python 依赖）。
  收编原先在两个服务仓各存一份、几乎逐字重复的 `install.py` / `build.py` / `octop/build.py`：
  保留 dry-run 脱敏预览、`.bak-<UTC>` 0600 备份、原子替换、保留符号链接、同传输合并
  env/headers、拒写非法 JSON / 含注释 JSONC、MiMo 版本化运行目录与扩展登记、Octop 压缩包
  体积/成员/压缩比上限与符号链接拒绝。原 24 个 Python 用例全部翻成 Go 表驱动测试并补充边界用例。
## [0.18.0] - 2026-12-19
### 变更
- **MCP Go SDK `v1.8.0` → `v1.9.1`**（同步 `script/restore-go-modcache.sh`）：
  支持协商 `2026-07-28` 协议修订；收紧 JSON-RPC 错误码（handler 未带码错误回 `-32603`、
  初始化前请求回 `-32600`）、HTTP 重定向仅同源、`StructuredContent` 数字保精度
  （`json.Number`），并包含 `v1.9.1` 对 `3.0` / `1e2` 整数入参反序列化回归的修复。
  全部既有测试（含 `-race`）零改动通过。
## [0.17.3] - 2026-12-19
### 新增
- `script/test_check_tool_docs.py`：工具表守卫自测（带注释标记块、坏标记 fail-closed、
  `--count` 对账），接入 CI `test` job。

### 修复
- **`check_tool_docs.py` 静默漏检带括号说明的标记块**：`<!-- tools:exec（…） -->`
  此前不匹配正则，整块被跳过还报绿（执行面 README 因此漏了 `jmsx_pool_status`）。
  现在支持全/半角括号说明；无法识别的标记与开闭块名不一致直接报错；`--count`
  先与注册表实际工具数对账，不再只在块内空转。
- `SECURITY.md` 写清两个服务默认共写 `~/.local/state/jumpserver-mgmt/audit`，且
  `service` 列不区分多堡垒机实例。
## [0.17.2] - 2026-12-13
### 变更
- **依赖地板：golang.org/x/net 抬到 v0.64.0**（GO-2026-7051 的修复版 ——
  net/http 的 IDNA 处理过量 CPU 消耗；govulncheck 把它归到本仓依赖面，
  实测「Found in golang.org/x/net@v0.62.0 / Fixed in v0.64.0」）。
  ⇒ 消费方 `go get github.com/yi-nology/jumpserver-kit@latest` 随之拿到修了洞的 x/net。
- **CI 的 govulncheck / lint / test 工具链抬到 go1.27.5**（CI 侧改动，不改消费方地板）：
  GO-2026-7051 / 7052 / 7049 / 6859 是**标准库**那一批（net/http、
  net/http/internal/http2、encoding/json、crypto/x509、crypto/tls、net/textproto），
  修复版在 go1.27.5。⚠️ go.mod 的 `go 1.27.0` **不动** —— 不抬消费方的 Go 地板。

### 已知缺口（本轮新登记，**未修**）

### 新增

### 修复

## [0.17.1] - 2026-12-10
### 变更
- **`docker`/`kubectl exec -i` 的裸 shell 改判危险**（收窄复审 2026-12-10 抓的真漏报）：
  「容器通道 stdin 不接」这个豁免理由**没查 `-i`** —— `echo 'rm -rf /' | docker exec -i
  web sh` 当时判 MODIFY 免确认，而它真能执行。现在带 `-i` / `--interactive` / `--stdin`
  （含 `-it`、`-ti` 捆绑）时裸 shell 不再豁免。⚠️ 代价：`kubectl exec -it pod -- bash`
  这类**交互排障要一次确认**（exec 面 skills 里没有 exec 形态，grep 零命中；误报=一次
  确认，漏报=一次免确认的任意执行）。红绿：7 条 `-i` 用例在 v0.17.0 的 `risk.go` 上全
  MODIFY（红）、真仓绿。

### 已知缺口（本轮新登记，**未修**）
- **git 在 `-c` 之外的两条路**（收窄复审 2026-12-10 实测）：
  - `GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.pager GIT_CONFIG_VALUE_0='sh -c "…"' git log`
    判 **READ**（环境变量不是这一行命令里的词，分类器看不见）；
  - `git config core.pager 'sh -c "…"'` 判 **MODIFY**（写配置这一行本身无害，执行发生在
    下一次 `git log` —— 分类器只判这一行）。
  根子是「分类器只看这一行命令」：环境变量与未来执行都不在这一行里，和编辑器执行、
  ProxyCommand 同一类边界。

### 修复
- **配方守卫的断言收紧**（`bypass_test.go`，v0.17.0 发版后补）：守卫原先只判
  `RequiresConfirmation` ⇒ 配方命令掉成 `UNKNOWN` 时**守卫仍绿**、而 skills 表格里逐条
  写着 READ/MODIFY（这是复审实测到的盲点，本段初版却写了「已收紧」——实际那次编辑因
  空格不匹配没落上，2026-12-10 才真改）。现在断言 `cls == READ || cls == MODIFY`；
  变异已证：把其中一条换成 `export FOO=bar`（判 UNKNOWN）⇒ 当场红。
## [0.17.0] - 2026-12-10
### 变更
- **命令风险分类：看不见的载荷一律 fail closed，同时收回三条预存误判**（`pkg/risk`；
  行为变化，按 minor 发）。判据仍是本仓那条不对称规则：**误报 = 一次确认（可承受），
  漏报 = 一次免确认的不可逆执行（不可承受）**。
  - **动态命令名 ⇒ DANGEROUS**：`$CMD -rf /`、`CMD=rm; $CMD -rf /`、`$(echo rm) -rf /`。
    上游把动态名交成占位词 `<dynamic>`，旧版「名字为空就跳过这一条」⇒ 载荷挂在
    占位符上、整句落 MODIFY 免确认。
  - **shell 的脚本不在参数里 ⇒ DANGEROUS**：`printf 'rm -rf /' | sh`、
    `curl … | bash`、`sh -s`、`bash -`、裸 `sh`。旧版「没有 `-c` 就 return false」。
  - **`-c` 可能捆在别的短旗里**：`bash -lc '…'`、`bash -ec '…'` 旧版只认字面
    `-c` ⇒ 载荷整个逃逸。
  - **双层 shell 的内层载荷**：上游对双引号词保留 `\"` 转义，再解析时 `\"rm`
    成为一个词、命令名不再是 `rm` ⇒ 旧版逃逸。现在递归前还原 `\"`/`\'`。
  - **写目标看不见 ⇒ DANGEROUS**：`> $DEV`、`> $(…)`（旧版直接跳过，落 UNKNOWN ⇒
    不要求确认）、`tee $LOG`、`dd … of=$DEV`、`cp/mv/install … $DEST`。
  - **解释器的内联代码 ⇒ DANGEROUS**：`perl -e`、`python3 -c`、`ruby -e`、`node -e`、
    `php -r`、`lua -e`。判不了这门语言要干什么（`unlink`、`shutil.rmtree` 都不是
    shell 原语，靠关键字表只会漏）⇒ 不设关键字表，内联即危险；裸解释器读 stdin
    （`python3 <<EOF`、`python3 -`）同样危险。⚠️ 解释器按**名字族**认（`python3.11`、
    `perl5` 与不带版本号的是同一件事，精确名字表会漏），但族匹配收紧到「python +
    数字/点」—— 放宽成前缀会把 `node_exporter` 这类**只带旗标的守护进程**误判成
    「裸解释器读 stdin」。
  - **「载荷在别处执行」的三条新通道**（本轮对抗式探针自己攻出来的，不在旧登记里）：
    - `tar --to-command='sh -c "…"'` / `--use-compress-program=` / `-I` —— 值就是一条命令行，
      tar 解包时每个文件跑一次；
    - `ssh host 'rm -rf /data'` —— 主机之后的操作数被 ssh 拼成一行 shell 交给远端；
    - `docker run --entrypoint sh img -c 'rm -rf /'` —— `--entrypoint` 才是容器里跑的程序，
      镜像后面的操作数是**它的参数**（旧版把 `-c` 当成内层命令名，载荷整个逃逸）。
  - **剥壳之后的动态命令名**（独立审阅抓的，第二轮修）：`sudo $CMD -rf /x`、`env`/`nohup`/
    `nice`/`timeout`/`xargs`/`command`/`exec $CMD`、`find . -exec $CMD {} \;` —— 顶层只看到
    包装器，剥到内层才是那个看不见的名字（`judgeInvocation` 是剥壳 / `find -exec` /
    `peelElsewhere` 的共同入口 ⇒ 一处覆盖全部路径）。⚠️ 判据用 Contains 不用相等：上游对
    `/usr/local/bin/$TOOL` 交下来的是 `/usr/local/bin/<dynamic>`（字面前缀跟着留下）。
  - **解释器把代码字母捆进短旗**（同一个审阅抓的）：`perl -ne`、`perl -lane`、`python3 -uc`、
    `node --eval`、`ruby -we` —— 只认精确 `-e`/`-c` 等于放过内联代码最常见的写法。
  - **shell 的脚本操作数是动态的 / 是 stdin 伪文件**：`bash $SCRIPT`、`bash <(curl …)`、
    `bash /dev/stdin < x.sh`（伪文件不是脚本文件，读的还是 stdin）。
  - **载荷是一整条命令字符串的包装器**：`watch 'rm -rf /x'`（旧版把它当程序名，判不动）。
  - **git 自己的执行钩子**：`git -c core.pager='sh -c "…"' log` 旧版判 **READ**（连写都不算）——
    `git -c <键>=<值>` 里键是执行钩子（`core.pager`/`core.sshCommand`/`core.editor`/
    `core.fsmonitor`/`core.hooksPath`/`diff.external`/`gpg.program`/`alias.*`/`filter.*`）时
    把**值当命令再判一遍**；且这类「表里是只读、实际会 spawn」的形态要在**只读短路口之前**
    掀掉（否则永远走不到判定）。
  - **rsync 的 `-e` / `--rsh` / `--rsync-path`** 也是一条命令（前者本机起，后者远端起）。
  - **写设备的另外三条通道**：`cp img /dev/sda`、`mv … /dev/sda`、`install … /dev/sda`
    旧版整族 MODIFY 免确认（入档的只有 dd / 重定向 / tee）。
  - **收回本轮自己引入的摩擦**（独立审阅抓的）：`/dev/shm`、`/dev/mqueue`、`/dev/hugepages`
    是**挂载点**不是设备节点（`cp -a /opt/app /dev/shm/` 曾是写普通文件）；解释器的
    `-V`/`-v`/`-h` 与 `--version`/`--help` 是同一个动作（`python3 -V`、`node -v` 曾要确认）；
    容器 / pod 里起**裸 shell**（`docker exec web sh`、`kubectl exec -it pod -- bash`）在这个
    通道上 stdin 不接、跑不出载荷，维持 MODIFY。
    ⚠️ 2026-12-10 更正（复审抓的洞）：这个理由**只在不带 `-i` 时成立** —— `-i`/`-it` 把
    stdin 接进去后 `echo … | docker exec -i web sh` 真能执行。已在 Unreleased 改判：
    不带 `-i` 才维持 MODIFY，带 `-i` 即危险。
  - **收回预存误判**（同一个破坏面的错判，方向相反）：`dd of=/tmp/img`（写普通文件，
    与 `> file` 同档）、`dd of=/dev/null`、`tee /dev/stderr`、`> /dev/stderr`、
    `> /dev/tty`、`> /dev/fd/2` —— 旧版「任何 `of=` 都危险」+「只豁免 /dev/null 与
    /dev/zero 两个名字」⇒ 日常写法要一次多余确认。
  - **`command -v a b c` 不再被当成「跑 shell」**：`command` 是剥壳包装器，剥掉
    `-v` 后 `bash` 就成了「无 `-c` 的 shell」（而它后面正好跟着一串名字）⇒ 一次纯
    查询要被确认。**这是执行面 connectivity 配方里的第一条命令**（实测误判），
    由新增的配方守卫当场抓住。
  - ⚠️ **刻意不升级的两处**（同一个动作不许两种待遇）：`bash deploy.sh` 与
    `./deploy.sh` 都是「跑一个看不见的脚本」⇒ 都 MODIFY；`python3 manage.py`（脚本
    文件 / `-m 模块`）同理。把前者判危险只会教人绕开 shell。
  - ⚠️ **接受的摩擦**（写进文档，别当缺陷）：`cp /opt/app \$DEST/`、
    `echo x > $LOG`、`mv app \$BAK/$(date +%F)` 这类**目标动态**的写现在要一次确认
    —— 想免确认就用字面路径。

- **依赖地板全量跟 latest，guardx/tools 的钉子拔掉；脱敏规则表改为 kit 侧组合**
  （`pkg/redact`；行为变化，按 minor 发）。guardx v0.23.4→v0.31.0、
  tools v0.13.4→v0.19.0、concurrency v0.44.1→v0.45.0、pkg v0.74.1→v0.76.0
  （后两者本版内为纯新增，无行为变化；perm gate/invoke/toolfail 的修复随
  guardx 一并吃到——含 deny 侧命令替换命中、只读档钥匙位次、裸 userinfo 规则）。
  - **为什么此前钉着**：guardx v0.25.2 起 kv 家族两条政策与本仓冲突——
    `credential-kv` 的未引号值吃满行尾（guardx#177，changelog 明文把
    「URL query 的 `&` 后段」列为已知代价），吃掉的正是留痕存在的意义；
    词表收编裸 `key`/`keys` + 词可居中（#132/#178），`key_id`/`public_key`/
    `monkey` 这些本仓**故意不掩**的键名被掩。
  - **拔钉方式**：`Text()` 不再跑整张内置表，改跑「内置表 − kv 家族 − 裸
    `authorization-header`」（`upstreamDropRules`；`applyRules` 是上游
    applyRule 的同款三分支，`upstream_rules_test.go` 双向钉住保留面 +
    Guard 分支行为）。值形状面全部保留（vendor token 前缀、JWT、长 hex、
    PEM、userinfo、auth scheme、authorization 引号形态）。键名面回到本仓
    词表——**`passwords` 不再是「必须掩」**：v0.19 对上游复数的验收随
    过掩一起退役，与管理面答复面（`TestRedactSecretsKeepsTheFacts`）口径一致。
  - **兜底层补一处**：普通引号值的内容类认 `\\.`（上游同款）——此前带
    转义引号的值（`"s3cret\"line2"`）靠上游 kv 规则兜住，kv 家族退场后由
    本仓兜底独力承担，旧内容类在这个形状上整段失配、零宽裸值分支会把
    键+分隔符吃掉而值原文留在明文（audit 测试实测红出）。
  - ⚠️ `script/mutate-audit.py` 的变异登记不受影响（97 条锚点全部幸存；
    地板钉死理由更新为「判词可复现」）。

### 已知缺口（本轮新登记，**未修**）
- （`git -c <执行钩子键>=<命令>` 与 `rsync -e/--rsh/--rsync-path` 已在第二轮修掉，见「变更」；
  它们的键表是**白名单**（`gitExecKeys`），认不出的键维持原判定 —— git 新增执行钩子时
  要记得加进去。）
- `vim -c '!rm -rf /'` 一族：编辑器的 `-c`/`--cmd`/`-S`/`+cmd`（以及 `-u <vimrc>` 加载脚本）
  都是「在编辑器里执行命令」，语法是 ex 不是 shell。
- `ssh -o ProxyCommand='…'`：ProxyCommand 是**本机**执行（上面的 ssh 规则只判远端命令）。
- **以旗标写文件的工具族**（`openssl enc -out /dev/sda`、`gpg -o`、`docker save -o`、
  `kubectl cp` 的目标……）：判它们要一张「哪个旗标是写目标」的表，而那张表覆盖不全时
  只会给人「已经判过了」的错觉。当前只有 dd / 重定向 / tee / cp / mv / install 五条通道。
- **管道里的数据流不建模**：`printf 'rm -rf /' | xargs -I{} sh -c '{}'` —— 载荷经管道从
  另一条命令流进来，分类器只看本行的词。这类形态判不了，也不假装判得动；真正的载荷
  如果直接写成 `sh -c 'rm -rf /'` 是会被抓住的。

### 新增
- **配方的机械守卫**（`pkg/risk/bypass_test.go` 的 `TestTheOpsRecipesNeedNoConfirmation`）：
  执行面 skills 里写着「不需要 confirm」的 **25 条**命令（health-check 10 + connectivity 10 +
  kubectl 5）逐条在测。此前这句话只靠人回查（文档里记了两次回查日期）；现在分类器
  一升级就转红 ⇒ 要么改回去、要么同步改 skills 与 CHANGELOG。
- **四组回归测试**（`bypass_test.go`）：旁路家族 `TestInvisiblePayloadFamiliesAreDangerous`
  （**38 条**）、收窄对照 `TestNarrowingKeepsEverydayWritesAndQueriesUnaffected`（**27 条**）、
  剥壳与捆绑短旗 `TestWrappedAndBundledFormsAreJudged`（**24 条**）、摩擦对照
  `TestNewRulesDoNotInflateEverydayCommands`（**17 条**）。
  红绿已验（2026-12-10 按发版时的测试文件在 v0.16.1 的 `risk.go` 上重测）：**37 条旁路红 +
  6 条收窄对照红 + 24 条剥壳/捆绑红**；摩擦对照与配方守卫在旧版上**绿** —— 它们防的是
  本轮自己引入的摩擦，不是旧缺口。
  ⚠️ 2026-12-10 更正：本段初版写的「22 条 / 27 条 / 26 红」是用例补齐之前量的（26 红测的
  是 27 条那一版），数字对不上发版时的测试文件 —— 以上为重测真值。
- **AGENTS.md §4.10**：把「宁枉勿纵」这条判据、以及「判不动的要和同类同档」写进
  agent 契约（此前只散落在 `risk.go` 的注释里）。

### 修复
- 上一条 v0.16.1 登记的**风险分类已知缺口**：**六条里五条关掉**（动态命令名、写设备的另外
  两条通道、动态重定向目标、载荷藏在解释器里、引号嵌套退化、预存伪设备误判 —— 其中
  「动态命令名」与「解释器内联代码」在第二轮的独立审阅里补了**剥壳路径**与**捆绑短旗**
  两个更常见的拼写，见下），**一条只收窄未关闭**（解释器的语言语义：现在按「内联即危险」
  整体收口，不再逐条识别）。原清单在 0.16.1 段，标 `已修`：
  动态命令名 / 写设备的另外两条通道 / 动态重定向目标 / 载荷藏在解释器里 /
  引号嵌套退化 / 预存伪设备误判。**未关的两条**如实留在这里：`the password was x`
  那类无键名散文（脱敏，不是风险分类）与「内联代码里我们能认出的原语」之外的
  语言语义（现在按「内联即危险」整体收口，不再逐条识别）。
## [0.16.1] - 2026-12-09
### 变更
- **发版编排器 `script/release.py` 三处修正**（脚本层，零运行时影响）：
  - `--dry` 预演**不再真推**：原先 `push()` 直接调 subprocess（没走 `run()`），
    预演会把 main 推上远端、再因 tag 不存在报「src refspec … does not match any」
    的假红 —— 一个把「推了一半」说成「预演失败」的结果；
  - CHANGELOG 切段后的 `[Unreleased]` 模板**沿用原有小节标题**（原先写死
    变更/新增/修复，发一次版就把 exec 的「### 已知缺口」悄悄删掉）；
  - `TOOL_COUNT` 的 exec 钉值 18 → **19**（带 REST 凭据的实例；无凭据的
    `jms-exec-1060` 仍是 18 —— `jmsx_inventory` 是条件工具）。
- **`pkg/jmsapi.Str` 的注释更正**（零行为变化）：原注释写「`convert.AnyToStr` 把
  缺席字段读成四个字符 `"<nil>"`」—— 上游自 oekit/pkg #295 起 `AnyToStr(nil)` 已
  返回空串，那句话今天只在两类输入上成立：**未覆盖的 nil 指针类型**与**字段值恰为
  字面量 `"<nil>"`**。`Str` 多做的两件事因此是**指针 deref**（非 nil 的 `*string`
  会被渲染成地址）与 **`<nil>` 归一**。⚠️ 后者有一处窄语义变化：字段真实值恰为
  字面量 `"<nil>"` 时会被读成空串（既有行为，本次未改）。

### 新增
- **风险分类的已知缺口登记**（`pkg/risk`，本轮只登记、**不修**）：v0.16.0 把三条
  「判定缺席」改成 fail closed，独立审阅点名下面这些形态仍免确认，需单独立单。
  ⚠️ **这些绝大部分已在 v0.17.0 修掉**（见 Unreleased 的「变更」与「修复」；仍未修的
  形态登记在同一段的「已知缺口」里）—— 这一段原样保留，作为「当时确实是这样」的证据，
  别照着它判今天的行为：
  - 动态命令名：`$CMD -rf /`、`$(echo rm) -rf /`（bashguard 给的名字是空 ⇒ 不判）；
  - 写设备的另外两条通道：`cp img /dev/sda`、`mv … /dev/sda`、`install … /dev/sda`
    （入档的只有 dd / 重定向 / tee 三条）；
  - 动态重定向目标：`> $DEV`（判 `UNKNOWN`，不要求确认）；
  - 载荷藏在解释器里：`printf 'rm -rf /' | sh`、`perl -e 'system("rm -rf /")'`；
  - 引号嵌套退化：`bash -c 'bash -c 'bash -c "rm -rf /x"''` 落 MODIFY —— 第 2 层起
    内层文本带着引号被当成一个词，命令名不再是 `rm`（新旧版本一致，非本次引入）。
  - 预存误判（两版共有）：`> /dev/stderr`、`> /dev/tty`、`> /dev/fd/2`、
    `tee /dev/stderr`、`dd of=/dev/null` 判 DANGEROUS（豁免只认 `/dev/null` 与
    `/dev/zero` 这两个名字）。

### 修复
- **更正 v0.16.0 段的三处措辞**（代码与行为不变；均由实测得出）：
  - 原文写「`session` 这些本仓故意不掩的键名会被掩掉」—— 实测 guardx v0.30.1 掩的是
    `public_key` / `key_id` / `monkey` / `secret_type` / `secret_length` / `session_key`
    （无引号数值还会把对象的闭括号一起吃掉 ⇒ JSON 被改坏），而 **`session` 与
    `session_id` 不被掩**；布尔与 `null` 值仍不掩。
  - 原文写「递归预算用尽（剥壳链 / `shell -c` / `eval` 嵌套过深）」—— 剥壳链不吃预算
    （`judgeInvocation` 逐层剥，不走 `classify`），带引号的 `bash -c` 嵌套在第 2 层就
    退化成 MODIFY；真正吃得到预算的是**不带引号的 `eval` 串接**（7 层起）：
    `eval … eval ls` 由 MODIFY 变 DANGEROUS —— **良性命令也会要确认**，方向安全但要知道。
  - 原文写「`pkg/redact` 10 红」—— 实测是 **9 红**（+ `pkg/audit` 2 红）。
  - 另补记一条 v0.16.0 实际带来的行为变化（原文未记）：`eval "$X"`、
    `bash -c "$(cat …)"` 这类**动态载荷**因 bashguard 把动态词换成字面量
    `<dynamic>`、递归解析失败而落到「解析器拒绝」分支 ⇒ 由 MODIFY 变 DANGEROUS。
## [0.16.0] - 2026-12-09
### 变更
- **oekit 地板抬到当前 latest**：`pkg` v0.71.0→v0.74.1、`concurrency`
  v0.43.2→v0.44.1、`core` v0.22.0→v0.23.0、`kitex` v0.11.1→v0.11.2；
  `script/restore-go-modcache.sh` 的钉死清单同步（`TestTheDependenciesArePinned`
  盯着它）。本仓用到的上游导出面在区间内**只增不改**，零行为变化。
- **`oagentkit/guardx` v0.23.4 与 `oagentkit/tools` v0.13.4 继续刻意钉住**
  （不是忘了升）：tools 自 v0.14.0 起 `require guardx v0.24.0+`，**两者绑死**；
  而 guardx v0.24–v0.30 的 logredact 把裸 `keys?` 收进凭据词表（#178），
  `public_key` / `key_id` / `monkey` / `session` 这些本仓**故意不掩**的键名会被
  掩掉。实测 v0.30.1：`pkg/redact` 10 红 + `pkg/audit` 2 红（`，&` 之后的文本
  丢失、查询串其它参数被吃掉、JSON 被改坏）。要重新评估请在临时副本里做，
  **别在同一轮既升级又改 `redact.go`**。
- **凭据参数守卫改问脱敏器本身**（`pkg/arch`）：判据从 `redact.IsCredentialKey`
  （本仓自持词表）换成行为探针——把参数名包成 `{"<name>":"JMSPROBEVALUE"}`
  交给 `redact.Scrub`，看值还在不在。**变异验证**：把新守卫放到 guardx v0.30.1
  的副本上，管理面的 `TestTheRepositorysOwnParametersAreNotMistakenForCredentials`
  当场变红并点名 `public_key` / `key_id` / `secret_type` / `secret_length`；
  旧判据在同样情况下**一声不吭**（它问的词表与真正刷洗留痕的那份不是同一份）。
  载荷字段（`content` / `content_base64` / `body`）按设计被 `Payloads` 换成大小，
  不算凭据，守卫不把它们算进来。

### 修复
- **判定缺席不再换一张免确认的通行证**（`pkg/risk`，安全）：`RequiresConfirmation`
  只认 `DANGEROUS`，而三条「什么都没判出来」的路此前都归 `UNKNOWN` ⇒ **不带
  confirm 就跑**。现在都 fail closed：
  - **解析器拒绝**（语法错误）⇒ `DANGEROUS`。实测 `rm -rf /x; (`、`if then fi`、
    `'unterminated` 此前全部免确认直跑；理由与「超长」那条一致——判定缺席本身
    就是风险信号。
  - **裸重定向写设备** ⇒ `DANGEROUS`。`> /dev/sda` 与 `cat img > /dev/sda`
    是同一次写盘，后者一直被判危险，前者因为重定向判定排在这个早退分支**下面**
    而溜过去。
  - **递归预算用尽**（剥壳链 / `shell -c` / `eval` 嵌套过深）⇒ `DANGEROUS`：
    看不穿的嵌套不能免确认。
  - 解析得了但没有可判的调用（裸赋值 `FOO=bar`、空串）仍是 `UNKNOWN`——什么都没跑。
  - 回归用例：`pkg/risk/failclosed_test.go`。
- **文档漂移四处**（`AGENTS.md`）：依赖版本那一行写着一串过期版本号（pkg v0.31.0 /
  network v0.6.1 …，而 `go.mod` 早已是另一套，且本仓根本没有 `network` 依赖）——
  改成「以 `go.mod` 为事实」并写明 guardx/tools 钉住的理由；目录树漏了
  `confload` / `rpcapi` / `faces` 三个包；引用了**不存在**的
  `script/verify-mcp-launch.py`；`would_execute` 那句「上游还没有」已过期
  （v0.23.4 的 `invoke.Outcome` 就有，本仓保留 `*bool` 是因为「没说」与「false」
  是两件事）。
- `mutate-audit.py` 的两条锚点随「轮转失败写 `.stopped` 标记」与
  `pruneTrail` 的 `.stopped` 识别更新（「轮转失败继续写」/「名字过滤失效」）；
  全套 97/97 被测试杀掉。⚠️ 这是脚本修复，v0.15.1 的 tag 树里还是旧锚点，
  Go 源码不受影响，下一个 tag 会带上。
## [0.15.1] - 2026-12-07
### 修复
- **审计留痕的哈希链修复批**（独立审阅发现）：
  - `reopenIfGone` 在 `t.f` 为 nil（首次打开失败 / 轮转重开失败）时不再对 nil
    接口调 `Close` —— 该 panic 发生在门禁的 `onRecord` defer 里，没有 recover。
  - 写/算 hash 前把 Entry 的所有字符串归一为合法 UTF-8：`encoding/json` 对
    **非法字节**的编码形态不是跨 Go 版本稳定契约（`\ufffd` 转义 vs 原始
    U+FFFD 字节），行哈希不能跟着编码器漂。回归用例断言落盘文件本身是合法
    UTF-8，且非法字节的行仍能验链。
  - `VerifyFile` 对末行半写的豁免加上 `halfWrittenGrace`：文件安静超过宽限期
    仍解析不出最后一行 ⇒ 那是死进程/截断留下的半行，报断点；只有活文件才
    把半行当「正在写」。
  - `CheckTrail` 先报**已经发现的** broken-chain，再报目录不可读：不能因为
    后面一个文件读不了，把前面已经看到的篡改降级成 unreadable。
  - 轮转失败时在文件旁写 `.stopped` 标记（0600），`--doctor` 的 `audit_trail`
    据此报 `warn` / `stopped`。此前 writer 在触界前就停写，文件永远不超过
    cap，`OverCap` 的 `>` 比较永远看不到这次失败 —— doctor 会对一个已经停掉
    的文件留痕说 ok。标记随 trail 文件一起按保留期清理。
  - `audit_trail` 的 broken-chain detail 不再重复 advice 里的
    「preserve/investigate」文案。
## [0.15.0] - 2026-12-07
### 变更
- **oekit 依赖矩阵升级到当前 BOM**（v0.12.13）：pkg v0.71.0 / concurrency
  v0.43.2 / logx v0.15.0 / core v0.22.0 / bootstrap v0.9.1 / kitex v0.11.1 /
  metrics v0.4.3。随车吃掉的行为修复包括：concurrency 的 Retry-After 建议值
  不再叠客户端抖动（`DelayHint` 封顶直返）、logx 渲染面脱敏组链双匹配、
  bootstrap 关停错误上抛与生命周期相位化、kitex 的关停看门狗与错误脱敏。
- **pkg v0.70/0.71 的破坏性移除已迁移**：`slicex.Contains` 改
  `slices.Contains`（stdlib 同形）。本仓没有 `slicex.Index/Chunk` 或
  `contextx.ValueOnlyFrom` 的调用。

### 新增
- **留痕文件升级为 append-only 哈希链**：每行新增 `prev_hash`/`hash`
  （SHA-256，canonical 形式为清空 `hash` 后的 Entry JSON），写侧在锁内推进
  链尾，轮转/文件被清理重建时从创世锚重新起链。新增 `VerifyFile` /
  `VerifyDir` / `ChainCheck`：篡改、删行、插行与混排都会指出首个断点；
  旧的无链文件报 `Unchained`（不是坏链，升级不应报假警）。
- **`--doctor` 的 audit_trail 检查会验链**：断链报 `fail` /
  `broken-chain` 并给出文件与行号；读取按「最新文件优先、64 MiB 预算」
  限界，跳过的文件在 detail 里如实说明。

### 修复
- 留痕写入的链尾只在整行写成功后才推进：部分写/写失败留下的半行不会让
  下一行指向一个文件里不存在的哈希。轮转出的新文件与重建的文件各自从
  创世锚起链，归档代保持自己的完整链。
- **mutate-audit 在 CI 三仓工作集下 4 条变异假存活**（#41）：扫描的每条判词
  依赖「哪个家编译哪份代码、吃哪套地板」，而这两件事原来都继承外面的环境 ——
  单模块跑，服务仓的守卫经 go.mod require 从 module cache 解析 kit，对 kit
  源码的 overlay 变异到不了编译里（「词表长出自家参数名」「词表漏掉
  authorization」假存活，实测 95/97）；三仓工作集跑，服务仓把 guardx 抬到
  v0.28.0，kit 自己的 pkg/redact、pkg/audit 守卫测试**未变异就红**（上游
  v0.24–v0.28 的 over-mask：credential-kv 未引号值吃到行尾——`&` 后的尾巴与
  下一截正文一起被掩，凭证词可带 `[-_]` 后续段、词表收编 `keys?`——SESSION/
  KEY_ID/MONKEY/PUBLIC_KEY 这些本仓故意不掩的键名被掩）⇒ 散文兜底三条因上游
  把形状也盖住而假活、「键名规则退回分隔符前缀」那条登记边界的「变红 ⇒ 复核
  登记」其实是基线红。修法：扫描自己钉地板 —— 本仓（kit）的家一律
  `GOWORK=off`（kit 的 go.mod 地板，登记的校准基准），服务仓的家用脚本自己
  生成的工作集 go.work（kit 源码变异必须落到服务仓守卫编译的那份 kit 上）；
  并新增第二道自检：全部目标测试**未变异**先跑一遍基线，有红当场点名退出
  （「地板漂了」报自己的红，不混进「守卫是假的」）。CI 的 Download 步骤补
  `GOWORK=off go mod download`（kit 地板的模块也要进缓存，否则扫描在
  GOPROXY=off 下集体编译失败），并**撤掉 `go work sync`**：sync 把工作区
  build list 写回每个仓的 go.mod，kit 的 checkout 地板被抬到服务仓的版本
  （v0.23.4 → v0.28.0）——第一轮 CI 实测基线自检当场红出来的，就是它。第二轮
  CI 又暴露一处被 sync 悄悄盖住的漂移：接线 go.work 写的 `go 1.26.0` 落后于
  三仓 go.mod 的 `go 1.27.0`，工作区加载直接报错——对齐到 1.27.0。

## [0.14.0] - 2026-11-29
### 变更
- **CI 变异守卫的路径→脚本映射收敛为唯一一份**：filter step 算出 `scripts`
  传给 `Run mutation sweeps`，不再两处各写一份。原 filter 正则缺 `pkg/render`
  / `pkg/jmsapi` / `pkg/rpcapi` / `pkg/faces` / `cmd`（映射认、filter 不认），
  且 `pkg/errs` / `model/jms` / `pkg/httpapi` / `pkg/testsupport` 两边都不认
  ⇒ 改这些守卫时 filter 判 `run=false`，映射那几行永远执行不到，变异自证被
  静默跳过（守卫看着有、其实没牙）。顺带补 `pkg/risk` → primitive-guards
  （它扫 `risk.go` 的 `TestRehearsal` 却不跑）。
- **只读矩阵补第 7 个条件工具 `jmsx_bg_check`**：矩阵注释声称「镜像执行面
  目录」，却漏了后加的 bg_check（cleanup=true 删作业标记，是条件写）——
  镜像关系曾是假话，新增条件工具不会让任何测试变红。
- **RPC 目录行补逐字段断言**：`risk` / `input_schema` / `output_schema` 与
  registry 的 `Catalogue()` 比对。该拷贝是手写的（rpcapi.go），原先只断
  name/description/confirm ⇒ 丢字段不会红，而 HTTP 面直接序列化无此问题。
- 删 `registry.go` 末尾描述已删除 `summary` 的墓碑注释（其历史价值已由
  `render.ResultText` 的注释承载）。

### 修复
- **只读模式对经 `reg.Add` 注册的工具整体失效**（#38，安全）：`reg.Add`
  曾给每个注册工具无条件写 guardx 的 `AllowedTools` 白名单，而 guardx 的
  白名单 break-glass 判定先于只读拦截——`JMS_READ_ONLY=1` 下带
  `confirm=true` 的条件确认写工具（jmsx_exec / jmsx_run / jmsx_collect /
  jmsx_collect_multi / jmsx_exec_multi / jmsx_bg_start）可直达 handler。
  修法两层：注册不再写白名单（白名单回归「运维显式配置」语义）；kit 的
  capability 段在只读模式下对非只读工具覆盖 gate 的 Allow，使「只读拒绝
  一切写」成为结构性保证，不再依赖 guardx 判定序。补 6 个条件工具 + 5 个
  无条件工具的只读×confirm 矩阵与默认模式对照测试。
## [0.13.0] - 2026-11-12
### 修复
- **kubectl 的「创建并进去执行」载荷全族重判**（#28）：剥壳表的 kubectl
  内层定位从只认 exec 扩成 exec / run / debug 三兄弟——`kubectl run … --
  rm -rf /data` 的载荷此前落 MODIFY 免确认；run 与 debug 的内层只在 `--`
  之后（NAME/TARGET 不是命令，无 `--` = 没有载荷）。kubectl cp 的方向性
  拷贝确认面与 put_file 的一致性属工具策略层，不在分类器内强求。
- **kubectl config 收窄到真只读形态**（#29）：整族放行让 use-context（改
  current-context——决定后续 kubectl 打哪个集群、用哪份凭据）顶着 READ 档
  免确认生效。收窄到 view / current-context / get-contexts，写动词按缺席
  机制落 MODIFY 档。顺带补齐旗标精度：全局旗标（-n/-A/--context/
  --kubeconfig 等，写在子命令之前）与子命令旗标（get 的 -o/-A/-w、logs 的
  -f/--tail 等）分别归位，`kubectl get pods -A` / `-o wide` 拿回 READ 档
  ——纯标签精度，MODIFY 与 READ 都免确认，无门禁影响。
- **helm 入档**（#30）：delete/uninstall（含 del / delete / un 别名族，
  换拼写换档就是 #23 那条旁路）删整个 release——与 kubectl delete 同破坏
  面，判 DANGEROUS 要确认；rollback 可逆、install/upgrade 落原判定。只读
  侧补 status / list / history / get / env / show / template 进只读表。
- **kubectl 的删除路径旗标入档**（#31）：apply `--prune` 把 apply 变成
  delete（清单之外的现存资源被删除，删除路径不可逆）；drain 的
  `--delete-emptydir-data`（emptyDir 随驱逐清空）与 `--force`（删不受控制
  器管理的 pod）带删数据语义——都判 DANGEROUS。裸 drain 只是驱逐（可恢复）
  ，维持原判定；`--dry-run` 照旧放行。
- **tee 到设备节点入档**（#32）：设备写入的三条语法通道（dd、重定向、
  tee）补齐第三条——tee 的目标操作数落在 `/dev/*` ⇒ 与 `dd of=` 同破坏面
  判 DANGEROUS。/dev/null 与 /dev/zero 的豁免与重定向通道共用同一份判据
  （isDeviceNode 单源，两通道不再漂）；普通文件目标维持原判定（tee
  /etc/hosts 与 > /etc/hosts 同档）。
- **truncate 全量入档**（#33）：对任意文件的 truncate 本就是数据销毁原语
  （不可逆截断），是 journalctl --vacuum（已判 DANGEROUS）的同意图旁路。
  全量判 DANGEROUS（方案 A，宁枉勿纵：误报=一次确认，漏报=一次免确认的
  销毁；按路径收窄的清单换个路径照样销毁），与 shred 同族对齐。
- **crontab 入档**（#34）：`-r` 删整张 crontab（不可逆，原调度内容丢失）
  与安装形态（文件 / stdin，含裸调用读 stdin——改调度=改「什么在什么时候
  以谁的身份跑」的持久化原语，与 useradd/passwd 同族）判 DANGEROUS；
  `-l` 进只读表拿 READ 档（带 `-u` 限定照旧），`-e` 交互态维持原判定。
  ⚠️ 只读表机制表达不了「叶子命令裸跑即写」（NoBareOperands 只对有子命令
  的条目表达这个语义）⇒ classify 在只读短路之前补了 bareStdinInstall——
  裸 crontab 的只读证明被掀掉，安装形态不能顶着「已证明无害」的 READ 档走。
- **ip 族入档**（#35）：flush 家族（route/addr/neigh，`ip -6` 同逃）清空
  路由/地址/邻居表、`link set <dev> down` 拔网线、`link del|delete <dev>`
  删接口——远程断网+把操作者自己锁在外面，与 iptables -F 同破坏面判
  DANGEROUS。只读侧补 route/addr/link/neigh 的 show/list/get 进只读表；
  单条 add/del、拉起接口可逆，维持原判定。

### 依赖地板

- **地板抬升**：`oekit/concurrency v0.32.0→v0.33.0`、`oekit/core v0.14.0→v0.14.2`、
  `oekit/pkg v0.42.0→v0.44.0`、`oekit/bootstrap v0.7.5→v0.7.6`、`golang.org/x/crypto v0.58.0→v0.59.0`
  （`go get -u` 全量追平，2026-11-12）。
- **钉回**：`oagentkit/guardx 钉在 v0.23.4`——v0.24.3 仍带掩码/脱敏回归
  （`secret_type=password` 这类**字段名**里含 secret 字样的无辜值被整值打码，
  `TestTheCredentialWordList` / `TestTheProseFormDoesNotOverMask` 实红）。
  上游修复掩码回归后再随（详见 oagentkit 侧钉回台账）。

## [0.12.5] - 2026-11-11
### 变更
- **地板提升**：go 指令 1.26.0 → 1.27.0；`go get -u ./...` 全量升级后
  guardx v0.24.1（连带 tools v0.14.3）**钉回** v0.23.4 / v0.13.4——v0.24.1
  的 logredact 把 `secret_type` / `SECRET_TYPE` 这类无辜键也刷掉，破坏本仓
  钉住的「不过度脱敏」契约（TestTheCredentialWordList /
  TestTheProseFormDoesNotOverMask 红）；上游修了过度匹配再随。其余依赖
  （oekit 系、grpc、prometheus 系、golang.org/x 系）全量跟进。

### 修复
- **hasFlag 认全三种拼写**（#23）：精确匹配把同一不可逆动作按书写形态分
  两档——`git clean -f -d -x` 要确认而 `git clean -fdx` 免确认直过。现在
  短旗捆绑（-fdx 载有 -f）、长旗等号（--hard=HEAD~1 载有 --hard）与规范
  拼写同判；kill 族补 `-s KILL` 分离形态（信号名在下一个 token 上，POSIX
  写法）。git / journalctl / kill / chmod 四族同根因一次修掉。
- **destructive() 补 find 分支**（#24）：`find -delete` 与 rm -rf 同破坏面
  直接判不可逆；`-exec` / `-execdir` 按 sudo/xargs 同一条纪律把内层命令
  再走一次判定（`find . -exec rm -rf {} +` = DANGEROUS，`-exec gzip {} ;`
  照旧免确认）。双源约定写死在 destructive 的文档里：kit 自维护一张宽过
  上游 Decision.Destructive 的表，钉测试是漂移门禁。
- **iptables/nft 删链入档**（#25）：`-X` / `--delete-chain` 与 `-F` 同级
  （链上规则全失且不可撤销）；nft 拆成自己的子命令分支——`delete` /
  `flush`（table/chain/rule、`flush ruleset` 一句清空整张防火墙），list 系
  照旧。
- **剥壳机制补「别处执行」包装器**（#26）：peelElsewhere 表——docker /
  podman / nerdctl exec 与 run（容器名/镜像之后）、kubectl exec（`--` 之后，
  兼容全局 flag 前置）、chroot（第二个操作数）、nsenter（`--` 之后）、
  su -c（载荷按 shell 文本递归分类）、systemd-run、watch。内层 rm -rf
  不再因为跑在容器/别的命名空间/别的用户下就免确认下发；定位不到内层时
  按原样走 destructive()，docker system prune / kubectl delete 的既有判定
  不受影响。
## [0.12.3] - 2026-11-09
### 变更
- **FromEnv 增加 env 值裁剪步**（core #88 收编的契约决定）：core v0.13.5 起
  ApplyEnv 保留 env 值首尾空白，但本仓部署形态里那几乎都是意外——Token
  带尾随空格 = 每次 API 调用 401 且症状指向别处；枚举字段（JMS_AUDIT/
  JMS_BACKEND/JUMPSERVER_VERSION）带空白 = 拒载起不来。两面 env 配置统一
  在 confload 一处裁剪（钉测试盖平铺；嵌套递归由两面集成测试覆盖）。
- **运维注记**：bootstrap v0.7.0（#80）起关停错误上抛——`serve http/all`
  在排干超时（如 SSE 长流没在预算内结束）时**退出码非 0**（升级前恒 0）。
  `Restart=on-failure` 的部署会把「到点没排干」当失败重启；语义是诚实的
  （没排干就是失败），但部署侧要知道。
## [0.10.1] - 2026-11-06

### 变更

- **`would_execute` 上游收编**（kit#5）：guardx 抬 v0.17.1（v0.17.0 的
  `Outcome` 自带第三格「这次演练若真跑会不会跑」）——答案声明的演练结局
  同步进嵌入的 invoke.Outcome，链上记录成为审计读的那份；本地 `*bool`
  保留「没说/说了不会跑」之分（留痕 omitempty 靠它，上游裸 bool 表达不了）。
  guardx v0.18 的 logredact 重写（#44/#45）刻意不随这次抬——它与留痕
  幂等/可读性的交互是一桩独立收编，另行立项。
- CHANGELOG 还原 0.9.0/0.9.1 两段（0.10.0 切段时丢失；GetBinaryTo 的
  归属纠正回 0.9.0）。

## [0.10.0] - 2026-11-06

### 修复

- CI mutations job 依赖下载的 `go mod download` 在工作区根目录报
  no modules specified——每条 cd 进自己的仓（路径过滤把这个坑藏到了
  首次真跑）。

## [0.9.1] - 2026-11-06

### 变更

- **危险分类三处实测空隙收口**：`git push --force-with-lease`/
  `--force-if-includes` 判 DANGEROUS；块设备重定向（`cat img > /dev/sda`，
  走 `Stmt.Redirs` AST）判 DANGEROUS，`/dev/null`/`/dev/zero` 除外；
  `kubectl delete --dry-run` 不再要确认。
- CI mutations job 加路径过滤：守卫没变不跑 15 分钟，tag 全量兜底。

## [0.9.0] - 2026-11-06

### 变更

- `GetBinary` 改为 `GetBinaryTo`（流式落盘）的薄封装——回放类大文件的
  OOM 面收口到调用方一处。
- **release.py 硬化**：doctor 与冒烟提前到 push 前、push 退避重试、
  CHANGELOG 自动切段、工具数口径 18/97。

### 新增

- 网关形状 `ListSubQuery` 与 `PutSub`：子资源的读与写都进了资源词汇。
- **`CheckToolTableMatchesRegistry`**：文档 `<!-- jms-tools -->` 标记块与
  注册表的工具名集合机械一致（含自测 7 场景），两个服务已接线。
## [0.8.0] - 2026-11-05

### 变更

- **契约命名守卫认两种 IDL 布局**：单词汇仓摊平在 `idl/`（包名由全目录一致的
  `namespace go` 命名，入口 `<包名>.thrift`）；多词汇仓保持 `idl/<包名>/`
  （目录名命名包）。历史漂移形态（目录与命名空间不一致）在两种布局下仍被抓。
- 守卫首次有了**仓内夹具测试**（`pkg/arch/naming_test.go`，7 场景）与
  **变异脚本**（`script/mutate-naming-guard.py`：6/6 变异被杀，canary 钉
  overlay 生效，「thrift 语法不查」登记为边界）。

## [0.7.0] - 2026-11-05

### 修复

- **risk：包装/隐藏的破坏性命令全部逃不过确认门禁**（Critical）：`sudo -n rm -rf /x`、
  `nohup/timeout/env/xargs` 包裹的 rm、管道后半的 `true | rm -rf /x`、`$(...)`/反引号里的
  rm、`eval "rm -rf /x"` 此前全被判成 MODIFY——确认门禁一声不吭。根因：bashguard 的
  Invocations 只带最外层调用。判定层改走完整 shell AST（mvdan/sh，已是依赖）：
  每个 simple command 经 wrapper 剥壳（含值旗标消耗）递归判定，shell -c / eval 递归分类。
  20 个新用例钉住；日常命令探针零误伤。
- **jmsapi：翻页中途失败不再静默截断**：listAll/listAllCounted 在第 N 页失败时曾
  break 后返回残页+nil error（「全量」是假的）；现在带 offset 的错误原样上报。
- **jmsapi：assetRows 改翻页**：资产解析原先单发一页（page_size=500），开启分页的部署上
  窗口外资产被报成「不存在」；走 ListAllQuery 全量翻页。
- **jmsapi：matchAssets 的 `<nil>` 字面量**：缺失字段曾以 `fmt.Sprint(nil)` =
  `"<nil>"` 进答案（platform 最典型）；改用 Str()。
- **jmsapi：ReportVersion 不再丢配置版本解析错**：configured 分支现在先取 profileError。
- **reg：OutputSchema 解析失败在启动即 panic**：原先 `resolved=nil` 但仍标 declared，
  「已声明却从未校验」；Add 是启动期入口，与重名注册同一处理。
- **jmsapi 新增 GetBinary**：非 JSON 体（回放归档、HTML 报告）走与 JSON 调用相同的
  凭据（Token/自动刷新 Bearer）、限流与 401 重读——修掉两个调用方手拼
  `Authorization: Token `（登录凭据下是空 key，v4 必 401 且被读成 tar 的 "unexpected EOF"）。
- render.FillVerdict 的字段查找复用 outcome.go 的防 panic fieldByName（原裸 FieldByName
  在 nil 嵌入指针提升时会 panic）。

### 变更

- **jmsapi 新增 ListCounted（网关形状）**：ListAllCounted 的资源形版本；工具层的
  9 处裸路径调用改走它。rawCalls 守卫表补上 ListAllCounted 后立刻抓到这些存量违规
  （守卫之前对它是瞎的）。
- redact：散文空白分隔符的已知过遮面（"the password was x" → 遮蔽 x）钉了测试并写明取舍。

### 依赖

- mvdan.cc/sh/v3 由间接抬为直接（risk 的 AST 判定层使用）。
 - 2026-11-05

### 新增

- **`pkg/confload` —— 两服务共用的配置装载底座**：三段式读档（env → 默认 → 校验，每段
  报自己的错）、HTTP/RPC 两张脸的「地址不带 token 即拒绝」纪律、登录密码与 OTP 的
  文件回退读档。两服务仓的 `Load()` 此前各持一份逐字相同的拷贝，收编成一份。
- **`audit.EffectiveLimit`**：`Read` 实际生效的 limit 的唯一出处，执行面的
  `jmsx_audit_query` 在 note 里复述生效值时不再自持一份钳制副本。
  ⚠️ 与 `render.NormLimit` 语义不同（超上限一个钳到 max、一个回落 def），勿混用。
- **`render.FillRehearsal` / `render.FillRefusal` / `render.RehearsalNote`**：判定词汇
  （risk/dry_run/would_execute/executed/blocked/note）的反射式**写**侧，与
  `render.OutcomeOf` 的读侧同一套 Go 字段名。两面的演练/被拒答复从此一个写法，
  契约类型保持 thrift 生成物、不挂方法。

### 移除

- `arch.ASTFiles` / `jmsapi.ToMap` / `redact.Secrets`：三仓交叉验证零引用的死导出。
  （对 0.x 的消费者构成 API 移除；无人引用，语义上兼容。）

## [0.5.0] - 2026-11-05

### 新增

- **`pkg/rpcapi` —— 注册表的第三张脸（kitex）**：`New` 同步 bind（端口冲突当场失败），
  `RunBackground`（stdio ride）与 `Svr()`（组合根 `oekit/kitex.RunServer`）双生命周期
  入口；token 逐调用、每方法、常量时间校验，**无匿名访问**（Catalogue 同验）；Invoke
  走 `reg.CallTool` 同一扇门——门禁拒绝 / unknown tool / 入参不合 schema 是
  **is_error 答案**，token 错是**传输错误**（与 REST 401 同位，无留痕行）；caller=`rpc`
  （自报姓名经 `/` 附加）；text=`render.ResultText` 唯一定义；目录行= `reg.Catalogue()`
  唯一装配。
- **`pkg/faces` —— 唯一生命周期主人**：serve 子命令变成数据（`''`/`http`/`rpc`/`all`）。
  `plan()` 纯函数钉住 dispatch 矩阵；stdio 模式保持现网形状 + RPC ride（bind 失败按
  启动失败处理，不留静默降级）；常驻模式组合在 `oekit/bootstrap` 上（信号、逐资源
  关闭预算），kitex 面交 `oekit/kitex.RunServer`；调用方 ctx 可干净停机。
  `httpapi.Run/serveUntilSignal` **搬**入 faces（不是拷贝）；`httpapi` 保留
  `Start/ServeOptions/Handler/OpenAPI`。
- **RPC 契约**：`idl/jmsrpc/jmsrpc.thrift`（`ToolCall{tool,args,token,caller}` →
  `InvokeResult{is_error,text,structured}` + `Catalogue(token)`——无匿名目录）→
  `kitex_gen/jmsrpc`（kitex 工具生成，**入库**，`script/gen-rpc.sh`）。工具契约唯一源
  仍是 MCP schema，RPC 面不出现第三份入参形状。
- **守卫与变异**：`script/mutate-rpc-face.py` **6 条变异全红**（rpc: token 校验旁路 /
  unknown 放行 / text 脱离唯一定义；faces: all 无面仍服务 / 提示丢 JMS_HTTP_ADDR /
  示例端口硬编码）；serve 生命周期的 2 条变异自 `mutate-primitive-guards.py` 迁入
  （彼处计 13→11）。

### 变更

- **底座依赖**：+ `cloudwego/kitex v0.16.4`、`oekit/kitex v0.7.6`、`oekit/bootstrap v0.6.8`。
- `CheckBaseSharedByBoth` 现在也守 `pkg/rpcapi` 与 `pkg/faces`（两服务都接线后即绿）。

## [0.4.0] - 2026-11-04

### 变更

- **枚举的 wire 值表收编**：`model/jms.WireEnums`（各枚举的 `*Values` 列表）是 wire 名的
  唯一源，`pkg/render` 的 schema 钉词从它派生（`wireSchemas`）。原来只钉 `Status` 一个
  枚举 ⇒ `CommandClass` / `Risk` / `Delivery` 的字段在契约里说 "integer"、答复却是词
  （`"DANGEROUS"` / `"read"` / `"maybe_sent"`）—— 工具在违自己的声明形状。`Delivery`
  补上名字进出的 Marshal/Unmarshal，与其余枚举一致。两表对账（生成常量 ↔ WireEnums）
  有守卫（`model/jms/enum_values_test.go`）。
- **「工具说了什么」收编为 `render.ResultText`**（所有 text 块按行拼接）：留痕原来只取
  **第一块**、REST 面却全拼 ⇒ 同一个多块答复，留痕记一句、HTTP 面记全文。现在一处定义。
- **门禁拒绝的精确类型判定收编为 `errs.GateDenial`**（`*invoke.DenyError` 精确匹配，
  不用 errors.As）：`pkg/reg` 的 refusal 与 `pkg/audit` 的 toolFailed 共用一个判据。
- **演练判定收编为 `risk.Rehearsal(c, confirmed)`**：「这命令会不会跑、缺什么」的措辞
  唯一源 —— 两个面各拼过一份，其中一面把 "DANGEROUS" 硬编码进本该报**实际**类别的
  句子里。
- **注册表收编**：call 的三个跨界自由变量收进 `callFacts`；新增 `Registry.Has`（唯一
  成员判定）与 `CatalogueEntry` / `Registry.Catalogue()`（目录行的唯一装配，REST 面
  原样上桌 —— 两个面各自拼行就是两份会漂的装配）。
- **脱敏的幂等性不变量只在 `pkg/redact.Scrub` 一处陈述**：audit/reg 原来各自复述一份
  （两份复述就是两个漂移点），现在只指路。

### 新增

- **`render.ListSpec[S,T].Build()` + `render.NormLimit`**：列表信封的唯一形状 ——
  filter → map → sort → truncate → count，`total` = 匹配数，`Max<=0` 无上限，
  `Less=nil` 保源序，动态 Note 在 Build() 后设；`NormLimit` 走 oekit pagination 归一。
- **`httpapi.ServeOptions` + `httpapi.Run` / `httpapi.Start`**：两个服务共用的 serve
  生命周期（`serve` = stdio + 可选随行 HTTP；`serve http` = 信号等待 + 5s 优雅关闭；
  `Start` 回真端口）。两个服务各自的 `startHTTP` / `serveHTTP` 拷贝收编进来（两份拷贝
  的日志措辞已经漂了）。
- **`reg.CatalogueTable(w, specs, hint)`**：`tools` 子命令的目录表格；conditional 确认的
  Hint 经回调传入（policy 表在服务侧，底座不依赖服务）。
- **`testsupport.OpenAPICheck` + `CheckOpenAPI`**：两个服务共用的 OpenAPI 守卫身
  （首差异行、版本 hint、非空探针）—— 守卫两仓各一份就会漂。
- **守卫与变异**：`script/mutate-primitive-guards.py` **13 条变异全红**（list 流水线 ×4、
  枚举两表对账与钉词 ×2、Rehearsal、GateDenial、CatalogueTable、Start 回真端口、
  serve http 缺地址 ×2（含「示例端口必须来自 ServeOptions.ExampleAddr」—— 共用文案
  硬编码某一个面的端口，会把另一个面的操作员指去错误的面）、firstDiffLine）。

### 修复

## [0.3.0] - 2026-11-04

### 变更

### 新增

- **HTTP 面底座 `pkg/httpapi`**：REST（`GET /api/v1/health`、`GET /api/v1/tools`、
  `POST /api/v1/tools/{name}/invoke`）+ MCP over streamable HTTP（`/mcp`），
  与 stdio **共用同一个注册表** ⇒ 同一道风险门禁、同一套确认语义、同一份留痕。
  - Bearer 令牌认证（常量时间比较）；**无 token 拒绝构建**，没有「不开认证」模式；
    `/api/v1/health` 是唯一免认证路由。
  - **结果的读法与 stdio 逐字相同**：拒绝、失败、入参不合形状一律 HTTP 200 +
    `is_error=true`；请求本身坏才 400，没有这个工具才 404。
  - **OpenAPI 3.1 文档生成**（`httpapi.OpenAPI`）：从注册表渲染，字节确定
    （map 键排序）⇒ 服务仓可以把它签入仓库并用守卫逐字节比对。
- **`pkg/reg` 扩展**：schema 捕获（`reg.Add` 自派生 input schema，镜像 SDK 派生）、
  `Registry.Schema`、`Registry.CallTool`（内存会话调用，REST 面用）、
  `Registry.StreamableHTTPHandler`（SDK streamable HTTP 接线）。
- **镜像有钉**：`pkg/httpapi` 的 `TestTheCatalogueSchemaIsWhatTheWireSends` 拿
  REST 目录捕获的 schema 与 `/mcp` tools/list **线上字节**逐字节比对（五种入参形态）——
  SDK 升版若让派生漂移，这道测试会红，而不是两个面静默分岔。

### 修复

- **invoke 的传输层失败改映射 HTTP 500**（原 400）：`CallTool` 返回 err 是
  会话/传输层故障（入参不合 schema 实测走 200 + `is_error`，与 stdio 逐字相同）——
  400 会把进程内部的故障说成「你的请求坏了」。OpenAPI 文档的 400 描述同步改正。

## [0.2.0] - 2026-11-04

### ⚠️ 更名（breaking）

- 项目名去掉 `mcp`（本项目不止 MCP——两个服务接下来同时提供 HTTP API）：
  - **`jumpserver-mcp-kit` → `jumpserver-kit`**（本仓；模块路径
    `github.com/yi-nology/jumpserver-kit`）
  - `jumpserver-mcp` → `jumpserver-mgmt`
  - `jumpserver-mcp-exec` → `jumpserver-exec`
- GitHub 仓名同步更名（旧 URL 自动跳转）。旧模块路径
  `github.com/yi-nology/jumpserver-mcp-kit` 停在 **v0.1.9**（该 tag 的 go.mod
  声明旧路径 ⇒ 旧消费者不受影响）；新路径从本版起。
- 历史条目里的旧名已统一改写为新名，旧 → 新映射以本条为准。

### 变更

- 本次只动名字（模块路径、文档、脚本、CI 里的引用），行为不变。

## [0.1.9] - 2026-11-04

### 变更

- **豁免标记改为锚定识别**（第二轮独立审阅 M-3）：散文里**提到**标记的行
  （「标记叫 jms:allow-credential」）之前会因 `strings.Contains` 被当成标记
  ⇒ 连带豁免下一行 ⇒ **文档自己造盲区**，且被记成合法豁免。现在只认两条
  锚定形态：**整行**标记（可带注释前缀）⇒ 豁免下一行；**行尾注释**标记 ⇒
  豁免当行。
- **同一行按「值」去重**：`Authorization: Bearer <…>` 同时像「认证头」与
  「空白分隔的键值对」（键成了 `Bearer`）⇒ 该形态只报一次。
  ⚠️ 不是通则：`${VAR:-<hex>}` 仍报两条（键值规则捕获的值带前导 `-`、
  默认值规则不带 ⇒ 按捕获值合并不了）——报告噪音，不是漏报。
- **URL 里的值判定收紧为「URL 凭据字母表」**：`looksOpaque` 只看大小写混排，
  CJK 散文、源码碎片、`[REDACTED]@ss` 都算「不透明」⇒ 守卫扫自己仓时三处
  误报。现在 URL 形态的值还必须落在 base64url + `.`（JWT）/ `%`（百分号编码）
  / `@`（密码内嵌）/ `=`（base64 垫）的字母表里。

### 新增

- **漏报规则补齐**（第二轮审阅 O-1…O-6、O-9 的形态；修了的形态不止
  六条 —— 反引号引号类也在其列）：
  - `token := "…"`（Go 短声明 / 海象）：分隔符表补 `:=`；
  - **URL 内嵌凭据**（`db://deploy:<…>@host`）：无键名 ⇒ 自己一条规则，
    密码吃到**最后一个** `@`；
  - **查询串参数**（`?token=<…>`）：键值规则看不见 URL ⇒ 自己一条规则
    （**别的参数要留着** —— 记录要说得清「跑了什么」）；
  - **空白分隔**（`.netrc` 的 `machine … password <…>`）：值须在**行尾**
    （否则 `export K=V` 会被吞成键 `export`）；
  - **无后缀文件的 PEM 头嗅探**（`id_rsa`/`id_ed25519` 那一类）。
    ⚠️ 边界：只对**完全无后缀**的文件嗅探 ⇒ `id_rsa.bak` 这类副本不被读
    （与 O-3 口径一致；连同 YAML 块标量（O-7）、AKIA 标识符（O-8）记为
    已知边界）；
  - **已知名字的变体**（`Dockerfile.prod`/`Makefile.local`）。
- **缩写键名改成「分隔符边界后缀」**（O-5）：`MY_TOK`/`api-tok`/`TOK2`
  之前两边都不认；`oauth` 仍不误伤（窄名单留在守卫内，**不进 `pkg/redact`**）。
- **测试 13 个**（M-1/M-2 的钉子 + 新规则各一）：含 `${VAR-<…>}` 单横线
  形态**断言 Kind**（`:-` 形态键值规则也会命中 ⇒ 钉不住默认值规则）、
  `.env.secrets` 点文件、散文提及标记不豁免、JWT 查询串断言 Kind+Key 等。
- **变异 12→24 条**（M13–M24）：点文件 / 单横线默认值 / 散文标记 /
  裸标记行 / `:=` / URL 内嵌 / 无后缀 PEM / 反引号 / `.netrc` /
  `Dockerfile.prod` / 查询串 JWT，外加「文档里的 URL 仍是绿」边界。⚠️ 夹具路径避开了仓根真实的 `main.go`
  （撞名会误报「真仓被改」）。

### 修复

- **M-1**：点文件规则无测试钉住 ⇒ 补单测 + 变异 M13。
- **M-2**：`defaultValueRE` 无测试与变异钉住（M10 靠键值规则偶然命中而
  「假死」）⇒ 单测断言 Kind + 变异 M14 用**独占形态**（单横线）。

## [0.1.8] - 2026-11-04

### 修复

- **删除误入库的临时脚本** `script/.tmp-mutate-cred.py`（`00d9860` 引入、
  `1085700` 删除）：临时产物不进仓。⚠️ 它仍在 git 历史里（内容无凭据）。

## [0.1.7] - 2026-11-04

### 变更

- ⚠️ **凭据守卫的判据补齐了「事故原形」**（v0.1.6 的守卫抓不住它要防的那件事）：
  独立审阅把归档仓历史里**真实带令牌的那几个文件**原样喂给守卫，**0 命中**
  ⇒ 守卫的立论前提没有被它自己复现。三处漏报都已修：
  - **缩写键名**（`TOK = "…"`）：共享词表不认识这个缩写 ⇒ 守卫另立一份
    **窄名单**（`tok`/`auth`/`credentials`，**精确匹配**，不作后缀）。
    ⚠️ 刻意**没有**把它们加进 `pkg/redact` 的词表 —— 那张表决定留痕记什么、
    答复掩什么，加词会改变另外两条路径的行为。
  - **位置参数**（`env.setdefault("JUMPSERVER_TOKEN", "…")`）：键与值之间是
    **逗号** ⇒ 新增一条「位置参数」规则。
  - **shell 默认值**（`JUMPSERVER_TOKEN="${JUMPSERVER_TOKEN:-…}"`）：值躲在
    `${…:-…}` 后面 ⇒ 新增一条「默认值」规则。
  - **JSON 成员**（`{"token": "…"}`）：键与冒号之间隔着一个闭引号 ⇒ 键的
    闭引号改成**可选**。⚠️ 旧注释写着「引号会被连同键一起捕获」，而代码其实
    **没实现**那句话 —— 正是本仓反复警告的「抄本漂移」。
  - **非十六进制的凭据**（base64 形态的密钥 / GitHub PAT / AWS secret）：
    值形态从「必须是 hex」放宽为「hex 或 **不透明**的 base64」。
    ⚠️ 「不透明」是关键：全小写的散文（`my-very-long-service-name`）不算。
- **豁免记账改为打印**（不是 `t.Logf`）：`go test` 在包通过时会丢掉
  stdout ⇒ 记在 log 里等于没记。
  ⚠️ 但**不带 `-v` 时打印同样会被丢** ⇒ **三个仓的 CI 都跑 `go test -v`**
  ⇒ CI 里可见；本地要加 `-v` 才看得到（AGENTS.md 已写明）。
- **点开头的文件一律读**（`.env.local`/`.env.production` 之前是盲区）。

### 新增

- **`pkg/arch/credential_test.go`** 补 6 个用例：JSON 成员 / 位置参数 /
  shell 默认值 / 缩写键名 / base64 凭据 / 散文不误报。
- **`script/mutate-credential-guard.py`** 补 5 条**事故原形**变异
  （缩写键名 / 位置参数 / shell 默认值 / JSON 成员 / base64）⇒ 12 条变异。

### 修复

- **变异脚本的三条边界用例没传 `expect="green"`** ⇒ 脚本把「边界守住了」
  报成「守卫是假的」，并以非零码退出 ⇒ 这条守卫当时**没法用变异脚本证明
  自己会红**（脚本红 ≠ 守卫红，恰恰相反：脚本红是脚本自己接线错）。
  ⚠️ 抄漏了：同仓 `mutate-entry-layer.py` 的边界用例是**显式**写了这句的。

## [0.1.6] - 2026-11-04

### 变更

### 新增

- ⚠️ **明文凭据不许进仓**（守卫体在 `pkg/arch/credential.go`）：扫工作树，
  报「凭据形状的值躺在凭据语境里」。
  - **动机**：本机一个未推送远端的归档仓的 git 历史里，明文躺着一枚
    JumpServer 堡垒机 **admin 用户的 PrivateToken**（40 位十六进制）——
    在发布脚本、校验脚本与 e2e 测试里。**三个公开仓全历史 0 命中**
    （公网没有这把令牌），但它是被人**手工翻历史**才发现的：构建抓不到它，
    因为脚本里的凭据是一个完全合法的程序（它编译通过、它跑得动、它把活干完了）。
  - **判据是「形状 + 语境」两半**：形状（PEM 私钥块 / `Authorization: Token|Bearer|Basic <值>`
    / 长的十六进制串）说「这可能是秘密」；语境（键名经 `redact.IsCredentialKey`
    判定为凭据）说「它本来就是一个凭据」。
    ⚠️ **只认形状会误伤** `.github/workflows/` 里每一个 commit SHA pin
    （40 位十六进制，与堡垒机令牌同长）；**只认语境会误伤**任何写在
    `digest` 键下的长哈希。
  - **凭据词表不另写一份**：用 `redact.IsCredentialKey`（要求凭据词在键名
    **结尾**）⇒ 与留痕、答复两条路径认的是同一批词 ⇒ 不会漂。
  - **行级显式豁免**：标记 `jms:allow-credential`（写在当行或上一行）
    ⇒ 豁免当行；**每一处豁免都被守卫用 `t.Logf` 列出来**。
    ⚠️ 作用域刻意窄：文件级的豁免是「整个文件不再被读」⇒ 真凭据可以藏在
    里面而没人看见。
  - 守卫体一份，三个入口都接上：底座自己、两个服务仓各一条
    `TestThePlaintextCredentialsAreNotInTheRepository`。
- **`script/mutate-credential-guard.py`**：这条守卫的自证（7 条变异：
  4 条必须变红 —— 两个服务仓各一条、底座仓一条、私钥块一条；3 条必须仍绿
  —— commit SHA 形状 / 非凭据键 / 运行时拼接）。⚠️ 与版本守卫一样用
  **整仓副本**（守卫运行时扫源码树 ⇒ overlay 看不见）。

### 修复

- **管理面的脱敏规则本身长得像凭据**：`biz/handler/redact.go` 的 PEM
  替换模板、`redact_test.go` 的 PEM/JWT 夹具 —— 它们**必须**长得一模一样
  才能匹配 ⇒ 逐行加了 `jms:allow-credential` 豁免标记（并写清为什么）。

## [0.1.5] - 2026-11-04

### 变更

- ⚠️ **`CheckBinariesAreOutermost` 的允许集合补上「`cmd/` 根上那个包」**：
  一个叫 `cmd` 的包（文件直接放在 `cmd/` 里）的包路径是
  `<module>/cmd`（**无尾斜杠**）⇒ 旧判据（按 `/cmd/` 前缀比）不认它是
  入口层 ⇒ 它 import `cmd/<子命令>` 时会**误报**。
  ⇒ 判据改成「仓根 / `<module>/cmd` / `<module>/cmd/**` 三处都算入口层」。
  ⚠️ 今天两个服务仓都没有这种文件 ⇒ **零实际影响**，但那是个**静默**的
  不对称 ⇒ 现在说清楚。

### 新增

- **`script/mutate-entry-layer.py`**：入口层的两条守卫（最外层 / 一个仓一个
  二进制）自证会红的变异脚本（4 条，含 1 条边界）。
  ⚠️ 它用**整仓副本**而不是 overlay —— 那两条守卫是**运行时扫源码树**的，
  overlay 只影响编译器、看不见运行时的读盘 ⇒ 用 overlay 注入的源码树变异
  根本不会落地 ⇒ 每一条都会「仍绿」⇒ 报告会说「守卫全是假的」而真相是
  「它压根没扫到变异」。

### 修复

- **文档里的旧路径**：AGENTS.md 里 `biz/<面>/…` 那个模板在两个服务仓
  去掉服务名前缀之后整体失效（`biz/handler/`、`internal/service/`、
  `internal/service/policy/`、`biz/model/<包名>/`）⇒ 改成真实路径。
  ⚠️ 底座的 AGENTS.md 是**跨仓的「代码放哪」地图** ⇒ 它指错的地方，两个
  服务仓照着就会写错。

## [0.1.4] - 2026-11-04

### 变更

- ⚠️ **入口层从 `cmd/<binary>/` 搬到仓根**（两个服务仓跟着搬）⇒
  「最外层」的判据变了：`pkg/arch` 的 `CheckBinariesAreOutermost`
  原来判的是「`cmd/` 谁都不许 import」，现在判的是「**仓根与 `cmd/`** 两处
  都只许向里叫」⇒ 仓根那个 `package main` 也进了这条守卫。
- `CheckBinariesAreOutermost` 的判据改按 **module path** 说（仓根包 =
  module path 本身，`cmd/` = module path + `/cmd/`），不再靠「`cmd/` 这个
  目录名」⇒ 目录名与 module path 不必一致。
- `pkg/contractscan` 的守卫体注释跟着改：服务仓的契约守卫根从
  `biz/jumpserver` 变成 `biz`。

### 新增

- **`pkg/arch` 的 `CheckTheEntryLayerIsOneBinaryAtTheRoot`**：仓里
  **只有一个** `package main`，而且它在**仓根**；`cmd/` 下**没有**
  `package main`（子命令是入口层 import 的普通包，不是各自的二进制）
  ⇒ 「一个仓一个二进制」从约定变成机械守卫。
- **`pkg/arch` 的 `PackageNameOf`**：读一个 Go 文件的包子句。

### 修复

- ⚠️ **`CheckBinariesAreOutermost` 漏掉了仓根本身**：入口层搬到仓根
  之后，只判 `cmd/` 的话，仓根那个 `package main` 就是「最外层」却没进
  守卫。⚠️ Go 本来就不许 import 一个 main 包 ⇒ 编译器已经拦了一道，
  但**守卫里那一格是空的** —— 而空着的守卫会让人以为它还在管这件事。

## [0.1.3] - 2026-11-04

### 修复

- ⚠️ **`v0.1.2` 的 Release 没发出来**：release workflow 少了
  `go mod download` ⇒ 依赖没在 module cache 里解包 ⇒
  `TestTheDependenciesArePinned` 卡住发版（实测：golang.org/x/crypto、
  oekit/core、oekit/network 三个没解包）。
  ⇒ 加上那一步。
  ⚠️ **模块内容本身没问题** —— `v0.1.2` 作为 Go 模块是能用的
  （`go get`/`go build` 都正常），坏的只是那次 Release。

## [0.1.2] - 2026-11-04

### 新增

- **GitHub Release**（`.github/workflows/release.yml`）：tag 触发 ⇒ 先跑
  vet + 测试（含跨仓守卫，缺兄弟仓即失败），**红了就不发**；然后发一条
  带变更清单的 Release。
  ⚠️ 本仓**没有二进制、没有产物附件** —— 它是 Go 模块，`go get` 即可。

### 变更

- **AGENTS.md 落一份「拆仓带来的已知偏差」清单**：四条偏差各写清
  **方向**（更强还是更弱）与**可复现的证据** ——
  ① 契约词汇同名检查按仓分开查了（更弱）；
  ② `pkg/arch` 被显式排除在「底座必须被两个服务都用」之外（**更强**）；
  ③ ⚠️ 共用词汇的契约守卫**比它声称的更弱**（实测：底座自己的
  `pkg/audit`/`pkg/reg`/`pkg/render`/`pkg/arch` 提到了全部 9 个共享类型
  ⇒ 把执行面换成空仓，那道守卫仍然绿）；
  ④ 委派密钥缺失的报错文案变了（见 0.1.1）。
  ⇒ 「大概弱了一点」这种话，下一个人没法据此判断要不要修。

- README 的 `go get` 改用 `@latest`；ARCHITECTURE 的 `go.work` 示例
  抬到 v0.1.1，并写明「`replace` 的版本号要与 `go.mod` 的 `require` 一致
  —— 只写 `use` 不够，Go 仍会去取 `require` 那个版本的 `go.mod`」。

## [0.1.1] - 2026-11-04

### 修复

- ⚠️ **三条底座守卫其实从未执行过**（`pkg/arch/version.go`）：
  `protocolLayerFile` 拿**带 `.go` 后缀**的文件名去比 `ImportPathOf`
  （后者给的是**不带后缀**的导入路径）⇒ **永不相等** ⇒
  「状态词汇」「能力监视名单」「发行版词汇」这三条检查**一条都没跑过**，
  而守卫**仍然报绿** —— 改掉 `pkg/jmsapi` 里的状态词都不会有人听见。
  ⇒ 改成 `strings.TrimSuffix(name, ".go")`。
  ⇒ 并且：**协议层在、却找不到那个文件**时，现在**报错**（而不是在日志里
  写一句没人看的话）—— 守卫自己坏了就该红。
  ⇒ 回归用三组变异（状态词改名 / 监视名单塞假名 / 发行版词改名）验证**全红**。

### 变更

- ⚠️ **委派密钥缺失时的报错文案变了**（`pkg/jmsapi/delegation.go`）：
  原来只有 `"no delegation secret configured"`；现在额外说出**去哪找**
  （`JMS_DELEGATION_SECRET` 环境变量，或 `~/.config/jumpserver-mgmt/delegation.key`
  等几个文件、权限 0600）。
  ⇒ **这条文案在拆分前的仓里从未存在过** ⇒ 它是一次**独立的行为变化**，
  不是改名，所以在这里声明。

### 修复（开发工具）

- ⚠️ **`script/mutate-version-guard.py` 拆仓后彻底失效**：它按旧结构找
  `internal/arch/version_test.go`，拆仓后那个文件不存在 ⇒ 脚本在**第一个变异
  之前**就退出，**canary 根本没机会跑**。
  ⇒ 改成按底座的 `pkg/arch/version.go` 定位，支持「守卫源码走 overlay +
  调用点走落盘」的混合改法，并按仓选择测试运行位置。
  ⇒ 修掉一个致命 bug：脚本曾在**真仓**跑测试、变异落在**副本** ⇒
  7 条变异**全假绿**。
  ⇒ 现在：canary 变红、7/7 变异被测试杀掉、登记的边界仍绿、真仓逐字节未变。

## [0.1.0] - 2026-11-04

首个发布。

### 新增

- **JumpServer 协议层**（`pkg/jmsapi`）：传输、端点表、认证头、连接令牌体、响应形状、
  委派凭据、版本协商、重试与限流、边界守卫。
  ⚠️ **端点表只有一份**：`jmsapi.ResPermissions` 这样的常量**就是**堡垒机的 URL，
  工具层只说「我要权限列表」，不说「GET /perms/asset-permissions/」。
- **工具注册与门禁**（`pkg/reg`）：唯一的注册入口（`reg.Add`）、confirm 规则、
  风险侧、留痕挂钩；以及 SDK 在链前拒掉调用时的补记（`pkg/reg/rejected.go`）。
- **结果整形与输出契约**（`pkg/render`）：从 Go 类型派生 JSON Schema，返回前校验；
  `OutcomeOf` 按约定名读答复里的 `Blocked`/`Error`/`Delivery`/`DryRun`/`WouldExecute`。
- **工具调用留痕**（`pkg/audit`）：每次调用一行 JSONL（调了什么、参数是什么、
  门禁每一段的判定与理由、放行与否、耗时、出参字节数、投递状态）、轮转与读回、体检。
- **凭据脱敏**（`pkg/redact`）：**唯一一份**凭据词表 —— 留痕与各面答复共用它。
- **命令风险分类**（`pkg/risk`）：真 shell AST 解析 + 只读命令表。
- **失败分类**（`pkg/errs`）：把失败归成「调用方能据此做决定」的几种。
- **共用词汇**（`model/jms`）：诊断结论、列表信封、工具声明、资产；
  以及契约字段的指针助手（`Opt`/`OptBool`/`OptInt32`/`OptInt64`/`OptFloat64`）。
- **契约守卫的机械**（`pkg/contractscan`）：三道守卫（底座 + 两个服务）共用一个守卫身。
- **架构守卫的机械**（`pkg/arch`）：扫源码树、读 import、把文件路径翻译成导入路径；
  跨仓守卫的「兄弟仓在哪」的约定（`JMS_SIBLING_ROOTS` / `JMS_REQUIRE_SIBLINGS`）。
- **辅助包**：截断（`pkg/textx`，rune 边界）、`~` 展开与路径处理（`pkg/fspath`）、
  测试底座（`pkg/testsupport`）。
- **跨三个仓共用的开发工具**（`script/`）：变异脚本（`mutate-audit.py`、
  `mutate-version-guard.py`）、多仓工作集定义（`workset.py`）、
  独立审阅的提示词模板（`review-prompt.md`）、`gen-idl.sh`、`restore-go-modcache.sh`。

### 变更

- ⚠️ **留痕目录与凭据文件目录改名**：从 `~/.local/state/jms-mcp/audit` 改为
  `~/.local/state/jumpserver-mgmt/audit`；凭据文件目录从 `~/.config/jms-mcp/` 改为
  `~/.config/jumpserver-mgmt/`（口令文件、委派 secret）。
  ⇒ **升级时要把旧目录里的东西挪过去**（或设 `JMS_AUDIT_DIR` 指回旧路径），
  否则留痕会从零开始、旧记录查不到。

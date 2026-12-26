package integrations

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// UsageError marks invalid command-line input (exit code 2, vs 1 for runtime failures).
type UsageError struct{ Msg string }

func (e *UsageError) Error() string { return e.Msg }

func usagef(format string, a ...any) error {
	return &UsageError{Msg: fmt.Sprintf(format, a...)}
}

// InstallOptions configures Install. Zero-valued environment fields fall back
// to the process environment so tests can run hermetically.
type InstallOptions struct {
	Manifest        *Manifest
	Root            string // repository root (integrations/, skills/)
	Clients         []string
	ConfigPath      string
	Scope           string // project (default) | user | local (codebuddy only)
	Transport       string // stdio (default) | http
	URL             string
	HTTPURL         string
	TokenEnv        string
	HTTPTokenEnv    string
	Binary          string
	Env             []string
	Write           bool
	MimoSkillsRoot  string
	MimoExtensions  string
	MimoRuntimeRoot string

	Home      string
	Cwd       string
	LookupEnv func(string) string
	Stdout    io.Writer
}

type clientSpec struct {
	path      func(o *InstallOptions) string
	container []string
}

var clientOrder = []string{"zcode", "minimax", "codebuddy", "qoder", "mimo"}

func clientTable(o *InstallOptions) map[string]clientSpec {
	return map[string]clientSpec{
		"zcode": {
			path:      func(o *InstallOptions) string { return filepath.Join(o.Home, ".zcode", "cli", "config.json") },
			container: []string{"mcp", "servers"},
		},
		"minimax": {
			path:      func(o *InstallOptions) string { return filepath.Join(o.Home, ".minimax", "mcp.json") },
			container: []string{"mcpServers"},
		},
		"codebuddy": {
			path:      func(o *InstallOptions) string { return filepath.Join(o.Cwd, ".mcp.json") },
			container: []string{"mcpServers"},
		},
		"qoder": {
			path:      func(o *InstallOptions) string { return filepath.Join(o.Home, ".qoder", "settings.json") },
			container: []string{"mcpServers"},
		},
		"mimo": {
			path:      func(o *InstallOptions) string { return filepath.Join(o.Home, ".config", "mimocode", "mimocode.jsonc") },
			container: []string{"mcp"},
		},
	}
}

func (o *InstallOptions) setDefaults() error {
	if o.Manifest == nil {
		return errors.New("integrations: nil manifest")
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
	if o.Scope == "" {
		o.Scope = "project"
	}
	if o.Transport == "" {
		o.Transport = "stdio"
	}
	if o.HTTPURL == "" {
		o.HTTPURL = "http://127.0.0.1:8732/mcp"
	}
	if o.TokenEnv == "" {
		o.TokenEnv = o.Manifest.TokenEnv
	}
	if o.HTTPTokenEnv == "" {
		o.HTTPTokenEnv = "JMS_HTTP_TOKEN"
	}
	if o.Binary == "" {
		o.Binary = filepath.Join(o.Root, "bin", o.Manifest.BinaryName)
	}
	if o.MimoSkillsRoot == "" {
		o.MimoSkillsRoot = filepath.Join(o.Home, ".config", "mimocode", "skills")
	}
	if o.MimoExtensions == "" {
		o.MimoExtensions = filepath.Join(o.Home, "Library", "Application Support", "Xiaomi MiMo", "extensions.json")
	}
	if o.MimoRuntimeRoot == "" {
		o.MimoRuntimeRoot = filepath.Join(o.Home, ".local", o.Manifest.BinaryName+"-mimo-runtime")
	}
	return nil
}

// Install merges this service's MCP entry into the selected AI clients.
// Without Write it only prints a dry-run plan (secrets redacted).
func Install(opts InstallOptions) error {
	o := &opts
	if err := o.setDefaults(); err != nil {
		return err
	}
	table := clientTable(o)
	if len(o.Clients) == 0 {
		fmt.Fprintf(o.Stdout, "server: %s（%s）\n", o.Manifest.ServerName, o.Manifest.DisplayName)
		for _, name := range clientOrder {
			fmt.Fprintf(o.Stdout, "  %-10s %s\n", name, table[name].path(o))
		}
		fmt.Fprintln(o.Stdout, "用 --client <名字> 生成条目；默认 dry-run。")
		return nil
	}
	if o.ConfigPath != "" && len(o.Clients) != 1 {
		return usagef("--config 只能配一个 --client")
	}
	if o.Scope != "project" {
		if o.ConfigPath != "" {
			return usagef("--scope user/local 不接受 --config")
		}
		for _, c := range o.Clients {
			if c != "codebuddy" {
				return usagef("--scope user/local 只对 codebuddy 有意义")
			}
		}
	}
	if o.Transport != "stdio" && o.Transport != "http" {
		return usagef("--transport 只支持 stdio / http，收到 %q", o.Transport)
	}

	binary, err := filepath.Abs(o.Binary)
	if err != nil {
		return fmt.Errorf("resolve binary path: %w", err)
	}
	if o.Transport == "stdio" {
		if o.URL == "" {
			return usagef("stdio 需要 --url（堡垒机地址）")
		}
		if st, err := os.Stat(binary); err != nil || st.IsDir() {
			return fmt.Errorf("找不到二进制：%s（先跑 ./script/build.sh，或改 --binary）", binary)
		}
		// 时间戳目录是钉版；要跟随发版得传稳定指针 —— 说出来，但不替人改。
		if hint := PinnedHint(binary); hint != "" {
			fmt.Fprintln(o.Stdout, hint)
		}
	}

	for _, name := range o.Clients {
		spec, ok := table[name]
		if !ok {
			return usagef("未知客户端 %q（可选：%s）", name, strings.Join(clientOrder, ", "))
		}
		container := slices.Clone(spec.container)
		path := spec.path(o)
		if o.Scope != "project" {
			base := o.LookupEnv("CODEBUDDY_CONFIG_DIR")
			if base == "" {
				base = o.Home
			}
			path = filepath.Join(base, ".codebuddy.json")
			if o.Scope == "user" {
				container = []string{"mcpServers"}
			} else {
				cwdAbs, err := filepath.Abs(o.Cwd)
				if err != nil {
					return fmt.Errorf("resolve cwd: %w", err)
				}
				container = []string{"projects", cwdAbs, "mcpServers"}
			}
		} else if o.ConfigPath != "" {
			path = o.ConfigPath
		}

		entryName := o.Manifest.ServerName
		targetBinary := binary
		if name == "mimo" {
			plugin, mcpID := o.mimoIDs()
			entryName = plugin + ":" + mcpID
			targetBinary, err = o.mimoRuntimeBinary(binary)
			if err != nil {
				return err
			}
		}
		entry, err := o.buildEntry(name, targetBinary)
		if err != nil {
			return err
		}
		if err := o.apply(path, container, entryName, entry); err != nil {
			return err
		}
		if name == "mimo" {
			skillDirs, engineNames, err := o.mimoInstallSkills()
			if err != nil {
				return err
			}
			if o.MimoExtensions != "" {
				if err := o.mimoRegisterExtension(skillDirs, engineNames); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (o *InstallOptions) mimoIDs() (string, string) {
	plugin := o.Manifest.Mimo.PluginID
	if plugin == "" {
		plugin = o.Manifest.BinaryName
	}
	mcpID := o.Manifest.Mimo.McpID
	if mcpID == "" {
		mcpID = "mcp"
	}
	return plugin, mcpID
}

func (o *InstallOptions) mimoRuntimeBinary(binary string) (string, error) {
	version := "unknown"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, binary, "version").CombinedOutput(); err == nil || len(out) > 0 {
		fields := strings.Fields(string(out))
		if len(fields) > 0 {
			version = strings.TrimLeft(fields[len(fields)-1], "v")
		}
	}
	dest := filepath.Join(o.MimoRuntimeRoot, filepath.Base(binary), version, filepath.Base(binary))
	if srcBytes, err := os.ReadFile(dest); err == nil {
		srcInfo, statErr := os.Stat(binary)
		if statErr != nil {
			return "", fmt.Errorf("stat binary: %w", statErr)
		}
		if int64(len(srcBytes)) == srcInfo.Size() {
			newBytes, readErr := os.ReadFile(binary)
			if readErr != nil {
				return "", fmt.Errorf("read binary: %w", readErr)
			}
			if bytes.Equal(srcBytes, newBytes) {
				fmt.Fprintf(o.Stdout, "运行目录已是同版本同内容：%s\n", dest)
				return dest, nil
			}
		}
		return "", fmt.Errorf("%s 已存在但内容不同（同版本不同构建？）；删掉该目录或改版本后再装", dest)
	}
	action := "将复制 "
	if o.Write {
		action = "已复制 "
	}
	fmt.Fprintf(o.Stdout, "%s二进制 → %s\n", action, dest)
	if !o.Write {
		return dest, nil
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return "", fmt.Errorf("create runtime dir: %w", err)
	}
	tmp := dest + ".tmp"
	if err := copyFile(binary, tmp, 0o700); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return "", fmt.Errorf("install runtime binary: %w", err)
	}
	return dest, nil
}

func (o *InstallOptions) mimoInstallSkills() ([]string, []string, error) {
	plugin, _ := o.mimoIDs()
	var dirs, names []string
	for _, skill := range o.Manifest.Skills {
		src := filepath.Join(o.Root, "skills", skill)
		if st, err := os.Stat(src); err != nil || !st.IsDir() {
			return nil, nil, fmt.Errorf("skills/%s 不存在；先改 integrations/server.json 或补技能", skill)
		}
		target := filepath.Join(o.MimoSkillsRoot, plugin, skill)
		dirs = append(dirs, plugin+"/"+skill)
		name, err := skillFrontmatterName(filepath.Join(src, "SKILL.md"), skill)
		if err != nil {
			return nil, nil, err
		}
		names = append(names, name)
		if o.Write {
			if err := os.RemoveAll(target); err != nil {
				return nil, nil, fmt.Errorf("clean old skill %s: %w", target, err)
			}
		}
		action := "将安装 "
		if o.Write {
			action = "已安装 "
		}
		fmt.Fprintf(o.Stdout, "%s技能 → %s\n", action, target)
		if o.Write {
			if err := copyTree(src, target, true); err != nil {
				return nil, nil, err
			}
		}
	}
	return dirs, names, nil
}

func (o *InstallOptions) mimoRegisterExtension(skillDirs, engineNames []string) error {
	plugin, mcpID := o.mimoIDs()
	if _, err := os.Stat(o.MimoExtensions); err != nil {
		fmt.Fprintf(o.Stdout, "跳过插件登记：找不到 %s（非 macOS 或 MiMo 未初始化）；技能与 MCP 配置不受影响\n", o.MimoExtensions)
		return nil
	}
	doc, _, err := loadJSONDoc(o.MimoExtensions)
	if err != nil {
		return fmt.Errorf("%s 不是合法 JSON（%w）；拒绝改写", o.MimoExtensions, err)
	}
	rawList, ok := doc["extensions"].([]any)
	if !ok {
		return fmt.Errorf("%s 形状不对（缺 extensions 数组）；拒绝改写", o.MimoExtensions)
	}
	metaPath := filepath.Join(o.Root, "integrations", "mimo", "plugin", "mimo-plugin.json")
	version := "1.0.0"
	if raw, err := os.ReadFile(metaPath); err == nil {
		var meta struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(raw, &meta) == nil && meta.Version != "" {
			version = meta.Version
		}
	}
	stateKeys := []string{"plugin:" + plugin}
	for _, d := range skillDirs {
		stateKeys = append(stateKeys, "skill:"+d)
	}
	if engineNames == nil {
		engineNames = []string{}
	}
	entry := map[string]any{
		"id":       plugin,
		"kind":     "plugin",
		"origin":   "local",
		"version":  version,
		"enabled":  true,
		"authKeys": []any{},
		"placements": map[string]any{
			"skillDirs":        toAnySlice(skillDirs),
			"mcpKeys":          []any{plugin + ":" + mcpID},
			"secretKeys":       []any{},
			"stateKeys":        toAnySlice(stateKeys),
			"engineSkillNames": toAnySlice(engineNames),
		},
		"installedAt": time.Now().UnixMilli(),
	}
	kept := make([]any, 0, len(rawList)+1)
	for _, item := range rawList {
		if m, ok := item.(map[string]any); ok && m["id"] == plugin {
			continue
		}
		kept = append(kept, item)
	}
	doc["extensions"] = append(kept, entry)
	switch g := doc["generation"].(type) {
	case json.Number:
		if v, err := g.Int64(); err == nil {
			doc["generation"] = v + 1
		} else if f, err := g.Float64(); err == nil {
			doc["generation"] = int64(f) + 1
		} else {
			doc["generation"] = int64(1)
		}
	default:
		doc["generation"] = int64(1)
	}
	action := "将登记 "
	if o.Write {
		action = "已登记 "
	}
	fmt.Fprintf(o.Stdout, "%s插件 → %s（id=%s）\n", action, o.MimoExtensions, plugin)
	if !o.Write {
		return nil
	}
	_, err = writeAtomicWithBackup(o.MimoExtensions, doc, o.Stdout)
	return err
}

func (o *InstallOptions) buildEntry(client string, binary string) (map[string]any, error) {
	extra, err := envPairs(o.Env)
	if err != nil {
		return nil, err
	}
	if o.Transport == "http" {
		if len(o.Env) > 0 {
			return nil, usagef("--env 只用于 stdio 条目；HTTP 模式请用 --http-token-env")
		}
		token := o.LookupEnv(o.HTTPTokenEnv)
		if token == "" {
			return nil, usagef("环境变量 %s 为空；用 --token-env / --http-token-env 指定，或通过 --env %s=... 提供", o.HTTPTokenEnv, o.HTTPTokenEnv)
		}
		headers := map[string]any{"Authorization": "Bearer " + token}
		switch client {
		case "mimo":
			return map[string]any{"type": "remote", "url": o.HTTPURL, "headers": headers, "enabled": true}, nil
		case "codebuddy":
			return map[string]any{"type": "streamable-http", "url": o.HTTPURL, "headers": headers}, nil
		}
		entry := map[string]any{"type": "http", "url": o.HTTPURL, "headers": headers}
		if client == "zcode" {
			entry["enabled"] = true
		}
		if client == "minimax" {
			entry["enabled"] = true
			entry["configured"] = true
			entry["builtin"] = false
			entry["description"] = o.Manifest.Description
		}
		return entry, nil
	}

	token := extra[o.TokenEnv]
	if token == "" {
		token = o.LookupEnv(o.TokenEnv)
	}
	if token == "" {
		return nil, usagef("环境变量 %s 为空；用 --token-env / --http-token-env 指定，或通过 --env %s=... 提供", o.TokenEnv, o.TokenEnv)
	}
	env := map[string]any{
		"JUMPSERVER_URL":    o.URL,
		o.Manifest.TokenKey: token,
	}
	for k, v := range extra {
		env[k] = v
	}
	if client == "mimo" {
		return map[string]any{"type": "local", "command": []any{binary}, "environment": env, "enabled": true}, nil
	}
	base := map[string]any{"command": binary, "args": []any{}, "env": env}
	switch client {
	case "minimax":
		return map[string]any{
			"type": "stdio", "enabled": true, "configured": true, "builtin": false,
			"description": o.Manifest.Description,
			"command":     binary, "args": []any{}, "env": env,
		}, nil
	case "codebuddy":
		return map[string]any{"type": "stdio", "command": binary, "args": []any{}, "env": env}, nil
	case "qoder":
		return map[string]any{"type": "stdio", "command": binary, "args": []any{}, "env": env}, nil
	default:
		return base, nil
	}
}

func envPairs(pairs []string) (map[string]string, error) {
	out := map[string]string{}
	for _, pair := range pairs {
		k, v, ok := strings.Cut(pair, "=")
		if !ok || k == "" {
			return nil, usagef("--env 要 KEY=VALUE，收到 %q", pair)
		}
		out[k] = v
	}
	return out, nil
}

var (
	jsoncLineComment  = regexp.MustCompile(`(?m)^[[:space:]]*//.*$`)
	jsoncBlockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
)

// ⚠️ 登记在案的边界：这两条正则不认字符串 —— 值里带 `/* … */` 的会被当成注释
// 剥掉。它只在**读**（展示、取 env）时用；带注释的文件本来就拒绝写回
// （hadComments），所以不会把文件改坏。凭据值里出现这两个形状的情形没有见过；
// 真遇上了，先把连接文件里的注释去掉。

func loadJSONDoc(path string) (map[string]any, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	var doc map[string]any
	if err := decodeJSON(raw, &doc); err == nil {
		return doc, false, nil
	}
	stripped := jsoncBlockComment.ReplaceAllString(string(raw), "")
	stripped = jsoncLineComment.ReplaceAllString(stripped, "")
	if err := decodeJSON([]byte(stripped), &doc); err != nil {
		return nil, false, err
	}
	return doc, true, nil
}

func decodeJSON(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func containerMap(doc map[string]any, path []string) (map[string]any, error) {
	node := doc
	for _, key := range path[:len(path)-1] {
		nxt, exists := node[key]
		if !exists || nxt == nil {
			m := map[string]any{}
			node[key] = m
			node = m
			continue
		}
		m, ok := nxt.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("配置里 %s 不是对象，拒绝改写", key)
		}
		node = m
	}
	leafKey := path[len(path)-1]
	leaf, exists := node[leafKey]
	if !exists {
		m := map[string]any{}
		node[leafKey] = m
		return m, nil
	}
	m, ok := leaf.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("配置里 %s 不是对象，拒绝改写", strings.Join(path, "."))
	}
	return m, nil
}

func (o *InstallOptions) apply(path string, container []string, name string, entry map[string]any) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve config path: %w", err)
	}
	// 符号链接：写目标，保留链接本身。
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	hadComments := false
	var doc map[string]any
	_, statErr := os.Stat(abs)
	exists := statErr == nil
	if exists {
		doc, hadComments, err = loadJSONDoc(abs)
		if err != nil {
			return fmt.Errorf("%s 不是合法 JSON（%w）；先修好再装，拒绝覆盖", abs, err)
		}
	} else {
		doc = map[string]any{}
		if !o.Write {
			fmt.Fprintf(o.Stdout, "[dry-run] %s 不存在；--write 会新建（0600）\n", abs)
		}
	}
	servers, err := containerMap(doc, container)
	if err != nil {
		return err
	}
	merged := mergeEntry(servers[name], entry)
	if old, ok := servers[name]; ok && jsonEqual(old, merged) {
		fmt.Fprintf(o.Stdout, "%s: %s.%s 已是目标形状，无变化\n", abs, strings.Join(container, "."), name)
		return nil
	}
	fmt.Fprintf(o.Stdout, "目标：%s → %s.%s\n", abs, strings.Join(container, "."), name)
	pretty, err := marshalIndent(redacted(merged))
	if err != nil {
		return err
	}
	fmt.Fprintln(o.Stdout, pretty)
	if !o.Write {
		fmt.Fprintln(o.Stdout, "[dry-run] 未写入；加 --write 落盘")
		return nil
	}
	if hadComments {
		return fmt.Errorf("%s 含注释；写回会丢注释 —— 请把上面这段手工合并进 %s.%s，或先去掉注释再 --write", abs, strings.Join(container, "."), name)
	}
	servers[name] = merged
	_, err = writeAtomicWithBackup(abs, doc, o.Stdout)
	return err
}

func writeAtomicWithBackup(path string, doc map[string]any, out io.Writer) (string, error) {
	backup := ""
	if _, err := os.Stat(path); err == nil {
		backup = backupPath(path)
		if err := copyFile(path, backup, 0o600); err != nil {
			return "", err
		}
		if err := os.Chmod(backup, 0o600); err != nil {
			return "", fmt.Errorf("chmod backup: %w", err)
		}
		fmt.Fprintf(out, "备份：%s\n", backup)
	}
	data, err := marshalIndent(doc)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", fmt.Errorf("create config dir: %w", err)
	}
	tmp := filepath.Join(filepath.Dir(path), filepath.Base(path)+".tmp")
	if err := os.WriteFile(tmp, append([]byte(data), '\n'), 0o600); err != nil {
		return "", fmt.Errorf("write temp config: %w", err)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return "", fmt.Errorf("chmod temp config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", fmt.Errorf("replace config: %w", err)
	}
	return backup, nil
}

func backupPath(path string) string {
	stamp := time.Now().UTC().Format("20060102-150405.000000")
	return fmt.Sprintf("%s.bak-%s", path, stamp)
}

func entryKind(entry map[string]any) string {
	if raw, ok := entry["type"].(string); ok {
		switch strings.ToLower(raw) {
		case "streamable-http", "streamablehttp", "streamable_http", "remote":
			return "http"
		default:
			return strings.ToLower(raw)
		}
	}
	if _, ok := entry["command"]; ok {
		return "stdio"
	}
	if _, ok := entry["url"]; ok {
		return "http"
	}
	return ""
}

func mergeEntry(old any, newEntry map[string]any) map[string]any {
	oldMap, ok := old.(map[string]any)
	if !ok || entryKind(oldMap) != entryKind(newEntry) {
		return newEntry
	}
	merged := make(map[string]any, len(oldMap)+len(newEntry))
	for k, v := range oldMap {
		merged[k] = v
	}
	for k, v := range newEntry {
		if k == "env" || k == "headers" || k == "environment" {
			if newSub, ok := v.(map[string]any); ok {
				if oldSub, ok := oldMap[k].(map[string]any); ok {
					combined := make(map[string]any, len(oldSub)+len(newSub))
					for sk, sv := range oldSub {
						combined[sk] = sv
					}
					for sk, sv := range newSub {
						combined[sk] = sv
					}
					merged[k] = combined
					continue
				}
			}
		}
		merged[k] = v
	}
	for _, k := range []string{"enabled", "configured"} {
		if v, ok := oldMap[k]; ok {
			merged[k] = v
		}
	}
	return merged
}

func redacted(entry map[string]any) map[string]any {
	raw, _ := json.Marshal(entry)
	var shown map[string]any
	_ = json.Unmarshal(raw, &shown)
	for _, container := range []string{"env", "environment"} {
		if m, ok := shown[container].(map[string]any); ok {
			for k := range m {
				if containsSecretWord(strings.ToUpper(k)) {
					m[k] = "***"
				}
			}
		}
	}
	if h, ok := shown["headers"].(map[string]any); ok {
		if _, ok := h["Authorization"]; ok {
			h["Authorization"] = "Bearer ***"
		}
	}
	return shown
}

func containsSecretWord(upper string) bool {
	for _, w := range []string{"TOKEN", "PASSWORD", "SECRET", "KEY", "AUTH", "CREDENTIAL"} {
		if strings.Contains(upper, w) {
			return true
		}
	}
	return false
}

func jsonEqual(a, b any) bool {
	ba, err1 := json.Marshal(a)
	bb, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(ba, bb)
}

func marshalIndent(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return "", fmt.Errorf("encode JSON: %w", err)
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

func copyFile(src, dst string, mode fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return fmt.Errorf("create parent of %s: %w", dst, err)
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", dst, err)
	}
	_, cpErr := io.Copy(out, in)
	clErr := out.Close()
	if cpErr != nil {
		return fmt.Errorf("copy %s → %s: %w", src, dst, cpErr)
	}
	if clErr != nil {
		return fmt.Errorf("close %s: %w", dst, clErr)
	}
	return os.Chmod(dst, mode)
}

func copyTree(src, dst string, followSymlinks bool) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Name() == "__pycache__" || d.Name() == ".DS_Store" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.Type()&fs.ModeSymlink != 0 {
			if !followSymlinks {
				return fmt.Errorf("拒绝符号链接：%s", path)
			}
			resolved, err := filepath.EvalSymlinks(path)
			if err != nil {
				return fmt.Errorf("resolve symlink %s: %w", path, err)
			}
			st, err := os.Stat(resolved)
			if err != nil {
				return fmt.Errorf("stat symlink target %s: %w", resolved, err)
			}
			if st.IsDir() {
				return copyTree(resolved, target, true)
			}
			return copyFile(resolved, target, 0o644)
		}
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode().Perm()
		if mode == 0 {
			mode = 0o644
		}
		return copyFile(path, target, mode)
	})
}

func skillFrontmatterName(skillMD, fallback string) (string, error) {
	raw, err := os.ReadFile(skillMD)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", skillMD, err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "name:") {
			if _, v, ok := strings.Cut(line, ":"); ok {
				return strings.TrimSpace(v), nil
			}
		}
	}
	return fallback, nil
}

func toAnySlice(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

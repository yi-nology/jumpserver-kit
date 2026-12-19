package integrations

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testManifest() *Manifest {
	return &Manifest{
		ServerName:  "jms-exec",
		BinaryName:  "jumpserver-exec",
		DisplayName: "JumpServer 执行面",
		Description: "经堡垒机执行命令",
		Skills:      []string{"jms-exec-ops"},
		TokenEnv:    "JUMPSERVER_EXEC_TOKEN",
		TokenKey:    "JUMPSERVER_EXEC_TOKEN",
		Mimo:        MimoIDs{PluginID: "jumpserver-exec", McpID: "mcp"},
	}
}

func fakeBinary(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "jumpserver-exec")
	if err := os.WriteFile(p, []byte("#!/bin/sh\necho 0.0.0-test\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func envMap(kv ...string) func(string) string {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return func(k string) string { return m[k] }
}

func readJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return m
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func installBase(t *testing.T, root, cfg, bin string, lookup func(string) string, write bool, extra ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := Install(InstallOptions{
		Manifest:   testManifest(),
		Root:       root,
		Clients:    []string{"zcode"},
		ConfigPath: cfg,
		URL:        "https://jms.example.com",
		Binary:     bin,
		Write:      write,
		Env:        extra,
		LookupEnv:  lookup,
		Stdout:     &out,
	})
	return out.String(), err
}

func TestInstallDryRunDoesNotWriteOrLeakToken(t *testing.T) {
	tmp := t.TempDir()
	cfg := filepath.Join(tmp, "config.json")
	writeFile(t, cfg, "{\"mcp\":{\"servers\":{\"keep\":{\"x\":1}}},\"other\":\"untouched\"}")
	before, _ := os.ReadFile(cfg)
	out, err := installBase(t, tmp, cfg, fakeBinary(t, tmp), envMap("JUMPSERVER_EXEC_TOKEN", "test-token"), false)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(cfg)
	if !bytes.Equal(before, after) {
		t.Fatal("dry-run modified the config file")
	}
	if !strings.Contains(out, "dry-run") || strings.Contains(out, "test-token") {
		t.Fatalf("unexpected dry-run output: %s", out)
	}
}

func TestInstallMergeBacksUpAndIsIdempotent(t *testing.T) {
	tmp := t.TempDir()
	cfg := filepath.Join(tmp, "config.json")
	writeFile(t, cfg, "{\"mcp\":{\"servers\":{\"keep\":{\"x\":1}}},\"other\":\"untouched\"}")
	bin := fakeBinary(t, tmp)
	lookup := envMap("JUMPSERVER_EXEC_TOKEN", "test-token")
	if _, err := installBase(t, tmp, cfg, bin, lookup, true); err != nil {
		t.Fatal(err)
	}
	doc := readJSON(t, cfg)
	servers := doc["mcp"].(map[string]any)["servers"].(map[string]any)
	if servers["keep"].(map[string]any)["x"].(float64) != 1 || doc["other"] != "untouched" {
		t.Fatalf("existing keys lost: %v", doc)
	}
	entry := servers["jms-exec"].(map[string]any)
	absBin, _ := filepath.Abs(bin)
	if entry["command"] != absBin || entry["env"].(map[string]any)["JUMPSERVER_EXEC_TOKEN"] != "test-token" {
		t.Fatalf("unexpected entry: %v", entry)
	}
	backups, _ := filepath.Glob(cfg + ".bak-*")
	if len(backups) != 1 {
		t.Fatalf("want 1 backup, got %v", backups)
	}
	if st, _ := os.Stat(backups[0]); st.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode = %v, want 0600", st.Mode().Perm())
	}
	out, err := installBase(t, tmp, cfg, bin, lookup, true)
	if err != nil || !strings.Contains(out, "无变化") {
		t.Fatalf("second install should be a no-op, out=%s err=%v", out, err)
	}
	backups2, _ := filepath.Glob(cfg + ".bak-*")
	if len(backups2) != 1 {
		t.Fatal("idempotent install created another backup")
	}
}

func TestInstallRefusesInvalidJSONAndNullContainer(t *testing.T) {
	tmp := t.TempDir()
	bin := fakeBinary(t, tmp)
	lookup := envMap("JUMPSERVER_EXEC_TOKEN", "test-token")
	for _, tc := range []struct{ name, body, wantErr string }{
		{"invalid json", "{not json", "不是合法 JSON"},
		{"null container", "{\"mcp\":{\"servers\":null}}", "不是对象"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := filepath.Join(tmp, strings.ReplaceAll(tc.name, " ", "_")+".json")
			writeFile(t, cfg, tc.body)
			_, err := installBase(t, tmp, cfg, bin, lookup, true)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			got, _ := os.ReadFile(cfg)
			if string(got) != tc.body {
				t.Fatal("refused install modified the file")
			}
		})
	}
}

func TestInstallHTTPAndRedaction(t *testing.T) {
	tmp := t.TempDir()
	cfg := filepath.Join(tmp, "settings.json")
	writeFile(t, cfg, "{}\n")
	var out bytes.Buffer
	err := Install(InstallOptions{
		Manifest: testManifest(), Root: tmp, Clients: []string{"qoder"}, ConfigPath: cfg,
		Transport: "http", HTTPTokenEnv: "JMS_HTTP_TOKEN", Write: true,
		LookupEnv: envMap("JMS_HTTP_TOKEN", "secret-bearer"), Stdout: &out,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "secret-bearer") {
		t.Fatal("stdout leaked bearer token")
	}
	entry := readJSON(t, cfg)["mcpServers"].(map[string]any)["jms-exec"].(map[string]any)
	if entry["type"] != "http" || entry["headers"].(map[string]any)["Authorization"] != "Bearer secret-bearer" {
		t.Fatalf("unexpected http entry: %v", entry)
	}

	// HTTP rejects --env.
	err = Install(InstallOptions{
		Manifest: testManifest(), Root: tmp, Clients: []string{"qoder"}, ConfigPath: cfg,
		Transport: "http", Env: []string{"A=B"}, LookupEnv: envMap("JMS_HTTP_TOKEN", "x"),
	})
	if err == nil || !strings.Contains(err.Error(), "--env 只用于 stdio") {
		t.Fatalf("expected --env rejection, got %v", err)
	}
}

func TestInstallMissingTokenAndMissingBinary(t *testing.T) {
	tmp := t.TempDir()
	_, err := installBase(t, tmp, filepath.Join(tmp, "c.json"), fakeBinary(t, tmp), envMap(), false)
	if err == nil || !strings.Contains(err.Error(), "为空") {
		t.Fatalf("expected empty token error, got %v", err)
	}
	_, err = installBase(t, tmp, filepath.Join(tmp, "c.json"), "/nonexistent/jumpserver", envMap("JUMPSERVER_EXEC_TOKEN", "x"), false)
	if err == nil || !strings.Contains(err.Error(), "找不到二进制") {
		t.Fatalf("expected missing binary error, got %v", err)
	}
}

func TestInstallMinimaxPreservesExtraEnvAndPerms(t *testing.T) {
	tmp := t.TempDir()
	cfg := filepath.Join(tmp, "mcp.json")
	writeFile(t, cfg, "{\"mcpServers\":{\"jms-exec\":{\"type\":\"stdio\",\"command\":\"/old\",\"args\":[],\"env\":{\"EXTRA\":\"1\",\"JUMPSERVER_EXEC_TOKEN\":\"old\"},\"cwd\":\"/tmp\",\"enabled\":false}}}")
	var out bytes.Buffer
	err := Install(InstallOptions{
		Manifest: testManifest(), Root: tmp, Clients: []string{"minimax"}, ConfigPath: cfg,
		URL: "https://jms.example.com", Binary: fakeBinary(t, tmp), Write: true,
		LookupEnv: envMap("JUMPSERVER_EXEC_TOKEN", "test-token"), Stdout: &out,
	})
	if err != nil {
		t.Fatal(err)
	}
	entry := readJSON(t, cfg)["mcpServers"].(map[string]any)["jms-exec"].(map[string]any)
	if entry["env"].(map[string]any)["EXTRA"] != "1" || entry["cwd"] != "/tmp" || entry["enabled"] != false || entry["builtin"] != false {
		t.Fatalf("merge lost fields: %v", entry)
	}
	if st, _ := os.Stat(cfg); st.Mode().Perm() != 0o600 {
		t.Fatalf("config mode = %v, want 0600", st.Mode().Perm())
	}
}

func TestInstallSymlinkAndTransportAliasMerge(t *testing.T) {
	tmp := t.TempDir()
	target := filepath.Join(tmp, "real.json")
	writeFile(t, target, "{}\n")
	link := filepath.Join(tmp, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := installBase(t, tmp, link, fakeBinary(t, tmp), envMap("JUMPSERVER_EXEC_TOKEN", "test-token"), true); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Lstat(link); st.Mode()&fs.ModeSymlink == 0 {
		t.Fatal("symlink was replaced by a regular file")
	}

	// Transport alias merge: http -> streamable-http keeps X-Extra.
	cfg2 := filepath.Join(tmp, "cb.json")
	writeFile(t, cfg2, "{\"mcpServers\":{\"jms-exec\":{\"type\":\"http\",\"url\":\"http://old/mcp\",\"headers\":{\"X-Extra\":\"1\",\"Authorization\":\"Bearer old\"}}}}")
	err := Install(InstallOptions{
		Manifest: testManifest(), Root: tmp, Clients: []string{"codebuddy"}, ConfigPath: cfg2,
		Transport: "http", HTTPTokenEnv: "JMS_HTTP_TOKEN", Write: true,
		LookupEnv: envMap("JMS_HTTP_TOKEN", "new-token"), Stdout: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	entry := readJSON(t, cfg2)["mcpServers"].(map[string]any)["jms-exec"].(map[string]any)
	if entry["type"] != "streamable-http" || entry["headers"].(map[string]any)["X-Extra"] != "1" || entry["headers"].(map[string]any)["Authorization"] != "Bearer new-token" {
		t.Fatalf("alias merge failed: %v", entry)
	}
}

func TestInstallEnvTokenAndUsageErrors(t *testing.T) {
	tmp := t.TempDir()
	cfg := filepath.Join(tmp, "mcp.json")
	var out bytes.Buffer
	err := Install(InstallOptions{
		Manifest: testManifest(), Root: tmp, Clients: []string{"minimax"}, ConfigPath: cfg,
		URL: "https://jms.example.com", Binary: fakeBinary(t, tmp), Write: true,
		Env:       []string{"JUMPSERVER_EXEC_TOKEN=from-flag", "API_KEY=sk-live-123"},
		LookupEnv: envMap(), Stdout: &out,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "from-flag") || strings.Contains(out.String(), "sk-live-123") {
		t.Fatal("stdout leaked flag secrets")
	}
	if readJSON(t, cfg)["mcpServers"].(map[string]any)["jms-exec"].(map[string]any)["env"].(map[string]any)["JUMPSERVER_EXEC_TOKEN"] != "from-flag" {
		t.Fatal("--env token did not reach config")
	}

	err = Install(InstallOptions{
		Manifest: testManifest(), Clients: []string{"zcode", "minimax"}, ConfigPath: cfg,
	})
	if err == nil || !strings.Contains(err.Error(), "只能配一个") {
		t.Fatalf("expected multi-client --config rejection, got %v", err)
	}
}

func TestCodebuddyScopes(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	project := filepath.Join(tmp, "project")
	conf := filepath.Join(tmp, "cbconf")
	for _, d := range []string{home, project, conf} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	bin := fakeBinary(t, tmp)
	for _, tc := range []struct {
		scope, cbDir, wantFile string
		wantLocal              bool
	}{
		{"user", "", filepath.Join(home, ".codebuddy.json"), false},
		{"local", "", filepath.Join(home, ".codebuddy.json"), true},
		{"user", conf, filepath.Join(conf, ".codebuddy.json"), false},
	} {
		lookup := func(k string) string {
			if k == "JUMPSERVER_EXEC_TOKEN" {
				return "test-token"
			}
			if k == "CODEBUDDY_CONFIG_DIR" {
				return tc.cbDir
			}
			return ""
		}
		err := Install(InstallOptions{
			Manifest: testManifest(), Root: tmp, Clients: []string{"codebuddy"}, Scope: tc.scope,
			URL: "https://jms.example.com", Binary: bin, Write: true,
			Home: home, Cwd: project, LookupEnv: lookup, Stdout: io.Discard,
		})
		if err != nil {
			t.Fatal(err)
		}
		doc := readJSON(t, tc.wantFile)
		if tc.wantLocal {
			absProj, _ := filepath.Abs(project)
			if _, ok := doc["projects"].(map[string]any)[absProj]; !ok {
				t.Fatalf("local scope missing project key: %v", doc)
			}
		} else if _, ok := doc["mcpServers"].(map[string]any)["jms-exec"]; !ok {
			t.Fatalf("user scope missing mcpServers: %v", doc)
		}
	}
}

func TestMimoInstallUsesMcpKeyAndSplitRuntime(t *testing.T) {
	tmp := t.TempDir()
	root := setupRepoFixture(t, tmp, false)
	bin := fakeBinary(t, tmp)
	cfg := filepath.Join(tmp, "mimocode.jsonc")
	writeFile(t, cfg, "{}")
	ext := filepath.Join(tmp, "extensions.json")
	writeFile(t, ext, "{\"schema\":1,\"generation\":7,\"extensions\":[]}")
	runtimeRoot := filepath.Join(tmp, "runtime")
	err := Install(InstallOptions{
		Manifest: testManifest(), Root: root, Clients: []string{"mimo"}, ConfigPath: cfg,
		URL: "https://jms.example.com", Binary: bin, Write: true,
		MimoSkillsRoot: filepath.Join(tmp, "skills"), MimoExtensions: ext, MimoRuntimeRoot: runtimeRoot,
		LookupEnv: envMap("JUMPSERVER_EXEC_TOKEN", "test-token"), Stdout: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	doc := readJSON(t, cfg)
	if _, ok := doc["mcp"].(map[string]any)["jumpserver-exec:mcp"]; !ok {
		t.Fatalf("missing jumpserver-exec:mcp key: %v", doc)
	}
	reg := readJSON(t, ext)
	if reg["generation"].(float64) != 8 {
		t.Fatalf("generation not incremented: %v", reg["generation"])
	}
	entry := reg["extensions"].([]any)[0].(map[string]any)
	keys := entry["placements"].(map[string]any)["mcpKeys"].([]any)
	if len(keys) != 1 || keys[0] != "jumpserver-exec:mcp" {
		t.Fatalf("unexpected mcpKeys: %v", keys)
	}
	if _, err := os.Stat(filepath.Join(runtimeRoot, "jumpserver-exec", "0.0.0-test", "jumpserver-exec")); err != nil {
		t.Fatalf("versioned runtime binary missing: %v", err)
	}
}

func TestMimoRefusesSameVersionDifferentContent(t *testing.T) {
	tmp := t.TempDir()
	root := setupRepoFixture(t, tmp, false)
	runtimeRoot := filepath.Join(tmp, "runtime")
	opts := InstallOptions{
		Manifest: testManifest(), Root: root, Clients: []string{"mimo"},
		ConfigPath: filepath.Join(tmp, "mimo.jsonc"), URL: "https://jms.example.com",
		Write: true, MimoSkillsRoot: filepath.Join(tmp, "skills"), MimoExtensions: "",
		MimoRuntimeRoot: runtimeRoot, LookupEnv: envMap("JUMPSERVER_EXEC_TOKEN", "tok"), Stdout: io.Discard,
	}
	opts.Binary = fakeBinary(t, filepath.Join(tmp, "a"))
	if err := Install(opts); err != nil {
		t.Fatal(err)
	}
	opts.Binary = fakeBinary(t, filepath.Join(tmp, "b"))
	if err := os.WriteFile(opts.Binary, []byte("#!/bin/sh\necho 0.0.0-test\n# changed\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Install(opts); err == nil || !strings.Contains(err.Error(), "内容不同") {
		t.Fatalf("expected same-version conflict, got %v", err)
	}
}

func TestCommentedJSONCRefusesWrite(t *testing.T) {
	tmp := t.TempDir()
	cfg := filepath.Join(tmp, "mimocode.jsonc")
	writeFile(t, cfg, "{\n  // user comment\n  \"mcp\": {}\n}\n")
	err := Install(InstallOptions{
		Manifest: testManifest(), Root: tmp, Clients: []string{"mimo"}, ConfigPath: cfg,
		URL: "https://jms.example.com", Binary: fakeBinary(t, tmp), Write: true,
		MimoExtensions: "", LookupEnv: envMap("JUMPSERVER_EXEC_TOKEN", "tok"), Stdout: io.Discard,
	})
	if err == nil || !strings.Contains(err.Error(), "含注释") {
		t.Fatalf("expected comment refusal, got %v", err)
	}
}

func TestBuildOutputsAndForeignDirGuard(t *testing.T) {
	tmp := t.TempDir()
	root := setupRepoFixture(t, tmp, false)
	bin := fakeBinary(t, tmp)
	out := filepath.Join(tmp, "dist")
	if err := Build(BuildOptions{Manifest: testManifest(), Root: root, Binary: bin, Out: out, Stdout: io.Discard}); err != nil {
		t.Fatal(err)
	}
	manifest := readJSON(t, filepath.Join(out, "manifest.json"))
	artifacts := manifest["artifacts"].([]any)
	if len(artifacts) == 0 {
		t.Fatal("no artifacts produced")
	}
	for _, a := range artifacts {
		m := a.(map[string]any)
		raw, err := os.ReadFile(filepath.Join(out, m["path"].(string)))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != m["sha256"] {
			t.Fatalf("sha256 mismatch for %s", m["path"])
		}
	}
	localMimo := readJSON(t, filepath.Join(out, "mimo", "jumpserver-exec", "mimo-plugin.json"))
	absBin, _ := filepath.Abs(bin)
	if !strings.Contains(string(mustJSON(t, localMimo)), absBin) {
		t.Fatal("local mimo-plugin.json was not stamped with the binary path")
	}
	shelfRaw, err := os.ReadFile(filepath.Join(out, "mimo-shelf", "plugins", "jumpserver-exec", "manifest.json"))
	if err != nil || !bytes.Contains(shelfRaw, []byte("__BINARY__")) {
		t.Fatalf("shelf manifest.json must keep __BINARY__ placeholder: %v", err)
	}
	for zipPath, wantEntry := range map[string]string{
		"workbuddy/jms-exec-ops.zip":                                   "jms-exec-ops/SKILL.md",
		"doubao-work/jms-exec-ops.zip":                                 "jms-exec-ops/SKILL.md",
		"mimo-shelf/plugins/jumpserver-exec/jumpserver-exec-1.0.0.zip": "skills/jms-exec-ops/SKILL.md",
	} {
		zr, err := zip.OpenReader(filepath.Join(out, zipPath))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range zr.File {
			if f.Name == wantEntry {
				found = true
			}
		}
		zr.Close()
		if !found {
			t.Fatalf("%s missing %s", zipPath, wantEntry)
		}
	}

	// Foreign dir is refused and left untouched.
	foreign := filepath.Join(tmp, "foreign")
	writeFile(t, filepath.Join(foreign, "keep.txt"), "keep")
	writeFile(t, filepath.Join(foreign, "manifest.json"), "{\"server\":\"other\"}")
	if err := Build(BuildOptions{Manifest: testManifest(), Root: root, Binary: bin, Out: foreign}); err == nil {
		t.Fatal("expected foreign dir refusal")
	}
	if _, err := os.Stat(filepath.Join(foreign, "keep.txt")); err != nil {
		t.Fatal("foreign dir was clobbered")
	}
}

func TestOctopBuildSkillOnlyAndExpert(t *testing.T) {
	tmp := t.TempDir()
	for _, withExpert := range []bool{false, true} {
		root := setupRepoFixture(t, tmp, withExpert)
		out := filepath.Join(tmp, map[bool]string{false: "octop-exec", true: "octop-mgmt"}[withExpert])
		if err := BuildOctop(OctopOptions{Root: root, Out: out, DownloadOrigin: "http://dl.internal:9001", Stdout: io.Discard}); err != nil {
			t.Fatalf("withExpert=%v: %v", withExpert, err)
		}
		stageName := "jumpserver-ops"
		if withExpert {
			stageName = "plugin-jumpserver-ops"
		}
		if _, err := os.Stat(filepath.Join(out, "stage", stageName, "skills", "jms-exec-ops", "SKILL.md")); err != nil {
			t.Fatal(err)
		}
		cat := readJSON(t, filepath.Join(out, "api", "market", "plugins"))
		if cat["success"] != true || len(cat["data"].(map[string]any)["items"].([]any)) != 1 {
			t.Fatalf("bad catalog: %v", cat)
		}
		if withExpert {
			if _, err := os.Stat(filepath.Join(out, "api", "market", "experts")); err != nil {
				t.Fatal("missing expert catalog")
			}
		}
	}

	// Symlink inside skills/ must be refused.
	root := setupRepoFixture(t, tmp, false)
	if err := os.Symlink("/etc/hosts", filepath.Join(root, "skills", "evil-link")); err != nil {
		t.Fatal(err)
	}
	if err := BuildOctop(OctopOptions{Root: root, Out: filepath.Join(tmp, "octop-sym"), Stdout: io.Discard}); err == nil || !strings.Contains(err.Error(), "符号链接") {
		t.Fatalf("expected symlink refusal, got %v", err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// setupRepoFixture builds a minimal repo tree with one skill and Octop templates.
func setupRepoFixture(t *testing.T, base string, withExpert bool) string {
	t.Helper()
	root := filepath.Join(base, map[bool]string{false: "repo-exec", true: "repo-mgmt"}[withExpert])
	writeFile(t, filepath.Join(root, "skills", "jms-exec-ops", "SKILL.md"), "---\nname: jms-exec-ops\n---\n# ops\n")
	pluginDir := filepath.Join(root, "integrations", "octop", "plugin")
	writeFile(t, filepath.Join(pluginDir, "plugin.yaml"), "id: jumpserver-ops\nversion: 1.0.0\nkind: skill\nentry: main.py\nname: 堡垒机运维\n")
	writeFile(t, filepath.Join(pluginDir, "main.py"), "def setup(ctx):\n    pass\n")
	writeFile(t, filepath.Join(root, "integrations", "mimo", "plugin", "mimo-plugin.json"), "{\"id\":\"jumpserver-exec\",\"version\":\"1.0.0\",\"command\":[\"__BINARY__\"]}")
	for _, p := range []string{
		"integrations/zcode/plugin/.zcode-plugin/plugin.json",
		"integrations/zcode/plugin/.claude-plugin/plugin.json",
		"integrations/codebuddy/plugin/.codebuddy-plugin/plugin.json",
	} {
		writeFile(t, filepath.Join(root, p), "{\"name\":\"jms-exec-ops\"}")
	}
	writeFile(t, filepath.Join(root, "integrations/zcode/plugin/.mcp.json"), "{\"mcpServers\":{\"jms-exec\":{\"command\":\"__BINARY__\"}}}")
	writeFile(t, filepath.Join(root, "integrations/codebuddy/plugin/mcp.json"), "{\"mcpServers\":{\"jms-exec\":{\"command\":\"__BINARY__\"}}}")
	if withExpert {
		expertDir := filepath.Join(root, "integrations", "octop", "expert")
		writeFile(t, filepath.Join(expertDir, "manifest.json"), "{\"id\":\"jumpserver-ops\",\"version\":\"1.0.0\",\"label\":{\"zh\":\"堡垒机运维\",\"en\":\"Ops\"},\"description\":{\"zh\":\"运维\",\"en\":\"ops\"}}")
		for _, f := range []string{"SOUL.md", "IDENTITY.md", "USER.md"} {
			writeFile(t, filepath.Join(expertDir, f), "# "+f+"\n")
		}
	}
	return root
}

package integrations

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// BuildOptions configures Build (the port of integrations/build.py).
type BuildOptions struct {
	Manifest *Manifest
	Root     string
	Binary   string
	Out      string
	Stdout   io.Writer
}

type artifactEntry struct {
	Client string `json:"client"`
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

var zipEpoch = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)

// Build assembles the ZCode / CodeBuddy / MiniMax / WorkBuddy / Doubao bundles.
func Build(opts BuildOptions) error {
	if opts.Manifest == nil {
		return fmt.Errorf("integrations: nil manifest")
	}
	if opts.Stdout == nil {
		opts.Stdout = io.Discard
	}
	binary, err := filepath.Abs(opts.Binary)
	if err != nil {
		return fmt.Errorf("resolve binary: %w", err)
	}
	if st, err := os.Stat(binary); err != nil || st.IsDir() {
		return fmt.Errorf("找不到二进制：%s（先跑 ./script/build.sh）", binary)
	}
	// 插件清单里烘的是这个路径：时间戳目录 = 钉版。说出来，但不替人改。
	if hint := PinnedHint(binary); hint != "" {
		fmt.Fprintln(opts.Stdout, hint)
	}
	rawOut := opts.Out
	if rawOut == "" {
		rawOut = filepath.Join(opts.Root, "integrations", "dist")
	}
	if st, err := os.Lstat(rawOut); err == nil && st.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s 是符号链接；换一个 --out", rawOut)
	}
	out, err := filepath.Abs(rawOut)
	if err != nil {
		return fmt.Errorf("resolve out: %w", err)
	}
	if entries, err := os.ReadDir(out); err == nil && len(entries) > 0 {
		ours := false
		if raw, err := os.ReadFile(filepath.Join(out, "manifest.json")); err == nil {
			var m struct {
				Server string `json:"server"`
			}
			if json.Unmarshal(raw, &m) == nil && m.Server == opts.Manifest.ServerName {
				ours = true
			}
		}
		if !ours {
			return fmt.Errorf("%s 非空且不是本服务上次的产物；拒绝清空，换一个 --out", out)
		}
		if err := os.RemoveAll(out); err != nil {
			return fmt.Errorf("clean out dir: %w", err)
		}
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return fmt.Errorf("create out dir: %w", err)
	}

	plugin := opts.Manifest.ServerName + "-ops"
	var artifacts []artifactEntry
	addDir := func(dir, client, kind string) error {
		return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(out, path)
			if err != nil {
				return err
			}
			sum, size, err := fileSHA256(path)
			if err != nil {
				return err
			}
			artifacts = append(artifacts, artifactEntry{
				Client: client, Kind: kind, Path: filepath.ToSlash(rel), SHA256: sum, Bytes: size,
			})
			return nil
		})
	}

	zcodeMarket, err := buildZCodeMarket(out, opts.Root, binary, plugin, opts.Manifest)
	if err != nil {
		return err
	}
	if err := addDir(zcodeMarket, "zcode", "plugin"); err != nil {
		return err
	}
	cbMarket, err := buildCodebuddyMarket(out, opts.Root, binary, plugin, opts.Manifest)
	if err != nil {
		return err
	}
	if err := addDir(cbMarket, "codebuddy", "plugin"); err != nil {
		return err
	}
	minimaxDir := filepath.Join(out, "minimax", "skills")
	if err := copyManifestSkills(opts.Root, opts.Manifest.Skills, minimaxDir); err != nil {
		return err
	}
	if err := addDir(minimaxDir, "minimax", "skills"); err != nil {
		return err
	}
	mimoDir, err := buildMimo(out, opts.Root, binary, opts.Manifest)
	if err != nil {
		return err
	}
	if err := addDir(mimoDir, "mimo", "plugin"); err != nil {
		return err
	}
	shelfDir, err := buildMimoShelf(out, opts.Root, opts.Manifest)
	if err != nil {
		return err
	}
	if err := addDir(shelfDir, "mimo-shelf", "plugin-submit"); err != nil {
		return err
	}
	for _, client := range []string{"workbuddy", "doubao-work"} {
		for _, skill := range opts.Manifest.Skills {
			zipPath := filepath.Join(out, client, skill+".zip")
			if err := zipSingleSkill(filepath.Join(opts.Root, "skills", skill), skill, zipPath); err != nil {
				return err
			}
			sum, size, err := fileSHA256(zipPath)
			if err != nil {
				return err
			}
			artifacts = append(artifacts, artifactEntry{
				Client: client, Kind: "skill-zip", Path: client + "/" + skill + ".zip", SHA256: sum, Bytes: size,
			})
		}
	}

	manifest := map[string]any{
		"server":    opts.Manifest.ServerName,
		"plugin":    plugin,
		"binary":    binary,
		"artifacts": artifacts,
	}
	if err := writeJSONFile(filepath.Join(out, "manifest.json"), manifest); err != nil {
		return err
	}
	fmt.Fprintf(opts.Stdout, "产物：%s（%d 个文件）\n", out, len(artifacts))
	for _, a := range artifacts {
		if a.Kind != "skills" {
			fmt.Fprintf(opts.Stdout, "  %-12s %s\n", a.Client, a.Path)
		}
	}
	return nil
}

func copyManifestSkills(root string, skills []string, dest string) error {
	for _, skill := range skills {
		src := filepath.Join(root, "skills", skill)
		if st, err := os.Stat(src); err != nil || !st.IsDir() {
			return fmt.Errorf("skills/%s 不存在；先改 integrations/server.json 或补技能", skill)
		}
		if err := copyTree(src, filepath.Join(dest, skill), false); err != nil {
			return err
		}
	}
	return nil
}

func stampBinaryPlaceholder(path, binary string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if !bytes.Contains(raw, []byte("__BINARY__")) {
		return fmt.Errorf("%s 里没有 __BINARY__ 占位符", path)
	}
	out := bytes.ReplaceAll(raw, []byte("__BINARY__"), []byte(binary))
	if err := os.WriteFile(path, out, 0o644); err != nil {
		return fmt.Errorf("stamp %s: %w", path, err)
	}
	return nil
}

func writeJSONFile(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("mkdir for %s: %w", path, err)
	}
	data, err := marshalIndent(v)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, append([]byte(data), '\n'), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func buildZCodeMarket(out, root, binary, plugin string, m *Manifest) (string, error) {
	market := filepath.Join(out, "zcode", "marketplace")
	dest := filepath.Join(market, "plugins", plugin)
	if err := copyTree(filepath.Join(root, "integrations", "zcode", "plugin"), dest, false); err != nil {
		return "", err
	}
	if err := copyManifestSkills(root, m.Skills, filepath.Join(dest, "skills")); err != nil {
		return "", err
	}
	if err := stampBinaryPlaceholder(filepath.Join(dest, ".mcp.json"), binary); err != nil {
		return "", err
	}
	manifest := map[string]any{
		"name": m.ServerName + "-local",
		"plugins": []any{map[string]any{
			"name": plugin, "source": "./plugins/" + plugin,
			"description": m.Description, "version": "1.0.0",
		}},
	}
	for _, rel := range []string{"marketplace.json", ".claude-plugin/marketplace.json"} {
		if err := writeJSONFile(filepath.Join(market, rel), manifest); err != nil {
			return "", err
		}
	}
	return market, nil
}

func buildCodebuddyMarket(out, root, binary, plugin string, m *Manifest) (string, error) {
	market := filepath.Join(out, "codebuddy", "marketplace")
	dest := filepath.Join(market, "plugins", plugin)
	if err := copyTree(filepath.Join(root, "integrations", "codebuddy", "plugin"), dest, false); err != nil {
		return "", err
	}
	if err := copyManifestSkills(root, m.Skills, filepath.Join(dest, "skills")); err != nil {
		return "", err
	}
	if err := stampBinaryPlaceholder(filepath.Join(dest, "mcp.json"), binary); err != nil {
		return "", err
	}
	manifest := map[string]any{
		"name":  m.ServerName + "-local",
		"owner": map[string]any{"name": "yi-nology"},
		"plugins": []any{map[string]any{
			"name": plugin, "source": "./plugins/" + plugin,
			"description": m.Description, "version": "1.0.0",
		}},
	}
	if err := writeJSONFile(filepath.Join(market, ".codebuddy-plugin", "marketplace.json"), manifest); err != nil {
		return "", err
	}
	return market, nil
}

func mimoPluginID(m *Manifest) string {
	if m.Mimo.PluginID != "" {
		return m.Mimo.PluginID
	}
	return m.BinaryName
}

// buildMimo assembles the local MiMo Desktop plugin (binary path stamped in).
func buildMimo(out, root, binary string, m *Manifest) (string, error) {
	dest := filepath.Join(out, "mimo", mimoPluginID(m))
	if err := copyTree(filepath.Join(root, "integrations", "mimo", "plugin"), dest, false); err != nil {
		return "", err
	}
	if err := copyManifestSkills(root, m.Skills, filepath.Join(dest, "skills")); err != nil {
		return "", err
	}
	if err := stampBinaryPlaceholder(filepath.Join(dest, "mimo-plugin.json"), binary); err != nil {
		return "", err
	}
	return dest, nil
}

// buildMimoShelf assembles the official MiMo shelf submission material:
// unstamped manifest.json + deterministic skill zip (no local paths injected).
func buildMimoShelf(out, root string, m *Manifest) (string, error) {
	id := mimoPluginID(m)
	shelfRoot := filepath.Join(out, "mimo-shelf")
	dest := filepath.Join(shelfRoot, "plugins", id)
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return "", fmt.Errorf("mkdir mimo-shelf: %w", err)
	}
	templatePath := filepath.Join(root, "integrations", "mimo", "plugin", "mimo-plugin.json")
	raw, err := os.ReadFile(templatePath)
	if err != nil {
		return "", fmt.Errorf("read mimo-plugin.json: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dest, "manifest.json"), raw, 0o644); err != nil {
		return "", fmt.Errorf("write shelf manifest.json: %w", err)
	}
	var meta struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil || meta.Version == "" {
		return "", fmt.Errorf("mimo-plugin.json 缺 version")
	}
	stage := filepath.Join(shelfRoot, ".stage", id)
	if err := copyTree(filepath.Join(root, "integrations", "mimo", "plugin"), stage, false); err != nil {
		return "", err
	}
	if err := copyManifestSkills(root, m.Skills, filepath.Join(stage, "skills")); err != nil {
		return "", err
	}
	zipPath := filepath.Join(dest, fmt.Sprintf("%s-%s.zip", id, meta.Version))
	if err := zipDirDeterministic(stage, "", zipPath); err != nil {
		return "", err
	}
	if err := os.RemoveAll(filepath.Join(shelfRoot, ".stage")); err != nil {
		return "", fmt.Errorf("clean shelf stage: %w", err)
	}
	return shelfRoot, nil
}

func zipSingleSkill(srcDir, skill, zipPath string) error {
	return zipDirDeterministic(srcDir, skill, zipPath)
}

func zipDirDeterministic(srcDir, prefix, zipPath string) error {
	var files []string
	err := filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("拒绝符号链接：%s", path)
		}
		if !d.IsDir() {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(files)
	if err := os.MkdirAll(filepath.Dir(zipPath), 0o755); err != nil {
		return fmt.Errorf("mkdir for zip: %w", err)
	}
	zf, err := os.Create(zipPath)
	if err != nil {
		return fmt.Errorf("create zip %s: %w", zipPath, err)
	}
	defer zf.Close()
	zw := zip.NewWriter(zf)
	for _, path := range files {
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		arc := filepath.ToSlash(rel)
		if prefix != "" {
			arc = prefix + "/" + arc
		}
		if err := writeZipEntry(zw, path, arc, zipEpoch); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return fmt.Errorf("close zip %s: %w", zipPath, err)
	}
	return nil
}

func writeZipEntry(zw *zip.Writer, path, arcName string, modTime time.Time) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	hdr := &zip.FileHeader{
		Name:     arcName,
		Method:   zip.Deflate,
		Modified: modTime,
	}
	hdr.SetMode(0o644)
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		return fmt.Errorf("create zip entry %s: %w", arcName, err)
	}
	if _, err := w.Write(raw); err != nil {
		return fmt.Errorf("write zip entry %s: %w", arcName, err)
	}
	return nil
}

func fileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, fmt.Errorf("hash %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

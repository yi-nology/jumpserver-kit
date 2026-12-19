package integrations

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// OctopOptions configures BuildOctop (the port of integrations/octop/build.py).
type OctopOptions struct {
	Root           string
	DownloadOrigin string
	Out            string
	ExecSkills     string
	NoExecSkills   bool
	Stdout         io.Writer
}

const (
	octopMaxEntries      = 2000
	octopMaxUncompressed = 64 * 1024 * 1024
	octopMaxMember       = 64 * 1024 * 1024
	octopMaxZip          = 32 * 1024 * 1024
	octopMaxRatio        = 100
)

// BuildOctop stages the Octop skill plugin (and, when integrations/octop/expert
// exists, the expert pack too) plus the private market catalog responses.
func BuildOctop(opts OctopOptions) error {
	if opts.Stdout == nil {
		opts.Stdout = io.Discard
	}
	if opts.DownloadOrigin == "" {
		opts.DownloadOrigin = "http://127.0.0.1:9000"
	}
	if opts.Out == "" {
		opts.Out = filepath.Join(opts.Root, "bin", "octop-market")
	}
	integ := filepath.Join(opts.Root, "integrations", "octop")
	pluginSrc := filepath.Join(integ, "plugin")
	expertSrc := filepath.Join(integ, "expert")
	skillsRoot := filepath.Join(opts.Root, "skills")
	_, hasExpert := statOK(filepath.Join(expertSrc, "manifest.json"))

	manifest, err := parseFlatYAML(filepath.Join(pluginSrc, "plugin.yaml"))
	if err != nil {
		return err
	}
	if err := validateOctopPlugin(manifest, pluginSrc); err != nil {
		return err
	}
	if err := assertNoSymlinks(pluginSrc); err != nil {
		return err
	}

	pluginStage := filepath.Join(opts.Out, "stage", manifest["id"])
	enName, enDesc, icon := "JumpServer exec ops", "Skill plugin: operating machines through the JumpServer bastion", "🖥️"
	if hasExpert {
		pluginStage = filepath.Join(opts.Out, "stage", "plugin-"+manifest["id"])
		enName, enDesc, icon = "JumpServer bastion ops", "Skill plugin: operating the JumpServer bastion", "🛡️"
	}
	if err := os.RemoveAll(pluginStage); err != nil {
		return fmt.Errorf("clean stage dir: %w", err)
	}
	if err := os.MkdirAll(pluginStage, 0o755); err != nil {
		return fmt.Errorf("create stage dir: %w", err)
	}
	if err := copyFile(filepath.Join(pluginSrc, "plugin.yaml"), filepath.Join(pluginStage, "plugin.yaml"), 0o644); err != nil {
		return err
	}
	entry := manifest["entry"]
	if entry == "" {
		entry = "main.py"
	}
	if err := copyFile(filepath.Join(pluginSrc, entry), filepath.Join(pluginStage, entry), 0o644); err != nil {
		return err
	}
	pluginSkills, err := copyOctopSkills(opts.Stdout, skillsRoot, filepath.Join(pluginStage, "skills"), "")
	if err != nil {
		return err
	}
	if len(pluginSkills) == 0 {
		return fmt.Errorf("skills/ 下没有任何 <name>/SKILL.md")
	}

	slug, version := manifest["id"], manifest["version"]
	pluginZip := filepath.Join(opts.Out, "octop", "market", "plugins", slug, version, fmt.Sprintf("%s-%s.zip", slug, version))
	entries, total, err := makeOctopZip(pluginStage, pluginZip)
	if err != nil {
		return err
	}
	pluginURL := fmt.Sprintf("%s/octop/market/plugins/%s/%s/%s-%s.zip",
		strings.TrimRight(opts.DownloadOrigin, "/"), slug, version, slug, version)
	pluginItem := map[string]any{
		"id": slug, "version": version,
		"name":        map[string]any{"zh": orDefault(manifest["name"], slug), "en": enName},
		"description": map[string]any{"zh": manifest["description"], "en": enDesc},
		"kind":        "skill", "icon": orDefault(manifest["icon"], icon), "group": "ops",
		"requires": []any{}, "download_url": pluginURL, "updated_at": nowUTC(),
	}
	pluginCatalog := filepath.Join(opts.Out, "api", "market", "plugins")
	if err := mergeCatalogItem(pluginCatalog, pluginItem, "id"); err != nil {
		return err
	}
	fmt.Fprintf(opts.Stdout, "插件：%s %s（kind=skill）\n技能：%s\nCLI 目录：%s\n插件 ZIP：%s\n目录响应：%s（%d 个成员，解压 %d 字节）\n",
		slug, version, strings.Join(pluginSkills, ", "), pluginStage, pluginZip, pluginCatalog, entries, total)

	if !hasExpert {
		fmt.Fprintf(opts.Stdout, "CLI：octop plugin install %s\n     然后 octop plugin reload\n控制台：插件管理 → 从本地 ZIP 安装 → 选上面的 zip\n", pluginStage)
		return nil
	}

	// Management plane also ships the expert pack.
	if err := assertNoSymlinks(expertSrc); err != nil {
		return err
	}
	rawExpert, err := os.ReadFile(filepath.Join(expertSrc, "manifest.json"))
	if err != nil {
		return fmt.Errorf("read expert manifest: %w", err)
	}
	var expert map[string]any
	if err := decodeJSON(rawExpert, &expert); err != nil {
		return fmt.Errorf("parse expert manifest: %w", err)
	}
	for _, k := range []string{"id", "version", "label", "description"} {
		// id/version 为非空字符串；label/description 为 {"zh": ..., "en": ...} 双语对象。
		if v, ok := expert[k]; !ok || v == nil || v == "" {
			return fmt.Errorf("expert/manifest.json 缺 %s", k)
		}
	}
	expertStage := filepath.Join(opts.Out, "stage", "expert-"+slug)
	if err := os.RemoveAll(expertStage); err != nil {
		return fmt.Errorf("clean expert stage: %w", err)
	}
	if err := os.MkdirAll(expertStage, 0o755); err != nil {
		return fmt.Errorf("create expert stage: %w", err)
	}
	for _, name := range []string{"manifest.json", "SOUL.md", "IDENTITY.md", "USER.md"} {
		if _, err := os.Stat(filepath.Join(expertSrc, name)); err != nil {
			return fmt.Errorf("专家包缺 %s", name)
		}
		if err := copyFile(filepath.Join(expertSrc, name), filepath.Join(expertStage, name), 0o644); err != nil {
			return err
		}
	}
	if prompts, ok := expert["prompt_files"].([]any); ok {
		for _, p := range prompts {
			rel, _ := p.(string)
			if _, err := os.Stat(filepath.Join(expertStage, rel)); err != nil {
				return fmt.Errorf("prompt_files 里的 %s 不存在", rel)
			}
		}
	}
	execSkills := opts.ExecSkills
	if !opts.NoExecSkills && execSkills == "" {
		execSkills = filepath.Join(filepath.Dir(opts.Root), "jumpserver-exec", "skills")
	}
	if opts.NoExecSkills {
		execSkills = ""
	}
	expertSkills, err := copyOctopSkills(opts.Stdout, skillsRoot, filepath.Join(expertStage, "skills"), execSkills)
	if err != nil {
		return err
	}
	soulBytes, err := os.ReadFile(filepath.Join(expertStage, "SOUL.md"))
	if err != nil {
		return fmt.Errorf("read SOUL.md: %w", err)
	}
	soul := string(soulBytes)
	expertZip := filepath.Join(opts.Out, "octop", "market", "experts", slug, version, fmt.Sprintf("%s-%s.zip", slug, version))
	if _, _, err := makeOctopZip(expertStage, expertZip); err != nil {
		return err
	}
	expertURL := fmt.Sprintf("%s/octop/market/experts/%s/%s/%s-%s.zip",
		strings.TrimRight(opts.DownloadOrigin, "/"), slug, version, slug, version)
	expertItem := map[string]any{
		"id": slug, "slug": slug,
		"label":           expert["label"],
		"description":     expert["description"],
		"welcome_message": orAny(expert["welcome_message"], map[string]any{}),
		"scene":           orAny(expert["scene"], "tech"),
		"sub_scene":       "",
		"icon_name":       orAny(expert["icon_name"], "server"),
		"color":           orAny(expert["color"], "#1f6feb"),
		"skill_slugs":     toAnySlice(expertSkills),
		"skill_count":     len(expertSkills),
		"content":         map[string]any{"zh": soul, "en": soul},
		"quick_prompts":   orAny(expert["quick_prompts"], []any{}),
		"task_examples":   orAny(expert["task_examples"], map[string]any{}),
		"download_url":    expertURL,
		"updated_at":      nowUTC(),
	}
	expertCatalog := filepath.Join(opts.Out, "api", "market", "experts")
	if err := mergeCatalogItem(expertCatalog, expertItem, "slug"); err != nil {
		return err
	}
	fmt.Fprintf(opts.Stdout, "专家：%s %s\n技能：%s\n专家 ZIP：%s\n目录响应：%s\n\nCLI 装插件：octop plugin install %s\n            octop plugin reload\n控制台装插件：插件管理 → 从本地 ZIP 安装 → %s\n私市专家包：%s（放进专家市场目录，目录响应见 api/market/experts）\n",
		slug, version, strings.Join(expertSkills, ", "), expertZip, expertCatalog, pluginStage, pluginZip, expertZip)
	return nil
}

func parseFlatYAML(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), "\"'")
	}
	return out, nil
}

func validateOctopPlugin(manifest map[string]string, dir string) error {
	for _, k := range []string{"id", "version"} {
		if manifest[k] == "" {
			return fmt.Errorf("plugin.yaml 缺 %s", k)
		}
	}
	if manifest["kind"] != "skill" {
		return fmt.Errorf("plugin.yaml 的 kind 必须是 skill")
	}
	entry := orDefault(manifest["entry"], "main.py")
	if _, err := os.Stat(filepath.Join(dir, entry)); err != nil {
		return fmt.Errorf("plugin.yaml 的 entry 不存在：%s", entry)
	}
	return nil
}

func assertNoSymlinks(root string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("拒绝符号链接：%s", path)
		}
		return nil
	})
}

func copyOctopSkills(out io.Writer, skillsRoot, dest, execSkills string) ([]string, error) {
	if err := assertNoSymlinks(skillsRoot); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return nil, fmt.Errorf("create skills dir: %w", err)
	}
	var names []string
	entries, err := os.ReadDir(skillsRoot)
	if err != nil {
		return nil, fmt.Errorf("read skills dir: %w", err)
	}
	for _, e := range entries {
		src := filepath.Join(skillsRoot, e.Name())
		if _, err := os.Stat(filepath.Join(src, "SKILL.md")); err != nil {
			continue
		}
		if err := copyTree(src, filepath.Join(dest, e.Name()), false); err != nil {
			return nil, err
		}
		names = append(names, e.Name())
	}
	if execSkills != "" {
		src := filepath.Join(execSkills, "jms-exec-ops")
		if _, err := os.Stat(filepath.Join(src, "SKILL.md")); err == nil {
			if err := copyTree(src, filepath.Join(dest, "jms-exec-ops"), false); err != nil {
				return nil, err
			}
			names = append(names, "jms-exec-ops")
		} else {
			fmt.Fprintf(out, "⚠️ 没找到 %s，专家包里不含执行面技能\n", filepath.Join(src, "SKILL.md"))
		}
	}
	sort.Strings(names)
	return names, nil
}

func makeOctopZip(stageDir, zipPath string) (int, int64, error) {
	var files []string
	if err := assertNoSymlinks(stageDir); err != nil {
		return 0, 0, err
	}
	var total int64
	err := filepath.WalkDir(stageDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > octopMaxMember {
			return fmt.Errorf("成员超过 64 MiB：%s", path)
		}
		total += info.Size()
		files = append(files, path)
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	if len(files) > octopMaxEntries {
		return 0, 0, fmt.Errorf("成员数 %d 超过 %d", len(files), octopMaxEntries)
	}
	if total > octopMaxUncompressed {
		return 0, 0, fmt.Errorf("解压后 %d 字节超过 64 MiB", total)
	}
	sort.Strings(files)
	if err := os.MkdirAll(filepath.Dir(zipPath), 0o755); err != nil {
		return 0, 0, fmt.Errorf("mkdir for zip: %w", err)
	}
	f, err := os.Create(zipPath)
	if err != nil {
		return 0, 0, fmt.Errorf("create zip: %w", err)
	}
	zw := zip.NewWriter(f)
	for _, path := range files {
		rel, err := filepath.Rel(stageDir, path)
		if err != nil {
			f.Close()
			return 0, 0, err
		}
		info, err := os.Stat(path)
		if err != nil {
			f.Close()
			return 0, 0, err
		}
		if err := writeZipEntry(zw, path, filepath.ToSlash(rel), info.ModTime()); err != nil {
			f.Close()
			return 0, 0, err
		}
	}
	if err := zw.Close(); err != nil {
		f.Close()
		return 0, 0, fmt.Errorf("close zip writer: %w", err)
	}
	if err := f.Close(); err != nil {
		return 0, 0, fmt.Errorf("close zip file: %w", err)
	}
	st, err := os.Stat(zipPath)
	if err != nil {
		return 0, 0, err
	}
	if st.Size() > octopMaxZip {
		return 0, 0, fmt.Errorf("压缩包超过 32 MiB")
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return 0, 0, fmt.Errorf("reopen zip: %w", err)
	}
	defer zr.Close()
	for _, zf := range zr.File {
		if zf.UncompressedSize64 > 1024*1024 && zf.CompressedSize64 > 0 {
			if zf.UncompressedSize64/zf.CompressedSize64 > octopMaxRatio {
				return 0, 0, fmt.Errorf("压缩比超过 %d：%s", octopMaxRatio, zf.Name)
			}
		}
	}
	return len(files), total, nil
}

func mergeCatalogItem(path string, item map[string]any, key string) error {
	var items []any
	if raw, err := os.ReadFile(path); err == nil {
		var existing struct {
			Data struct {
				Items []map[string]any `json:"items"`
			} `json:"data"`
		}
		if json.Unmarshal(raw, &existing) == nil {
			for _, it := range existing.Data.Items {
				if it[key] != item[key] {
					items = append(items, it)
				}
			}
		}
	}
	items = append(items, item)
	if items == nil {
		items = []any{}
	}
	return writeJSONFile(path, map[string]any{
		"success": true,
		"data":    map[string]any{"items": items},
	})
}

func nowUTC() string { return time.Now().UTC().Format("2006-01-02T15:04:05Z") }

func orDefault(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func orAny(v, fallback any) any {
	if v == nil {
		return fallback
	}
	return v
}

func statOK(path string) (fs.FileInfo, bool) {
	st, err := os.Stat(path)
	return st, err == nil
}

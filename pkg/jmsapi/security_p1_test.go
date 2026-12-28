package jmsapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// #62：资源网关与传输层不得接受会逃逸出 /api/v1 的路径（.. 段、内嵌
// ?/#、控制字符、空段穿越）。所有拒绝都必须发生在发请求之前。
func TestGatewayAndTransportRejectPathTraversal(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"count":0,"results":[]}`))
	}))
	defer srv.Close()
	c := New(Options{BaseURL: srv.URL, Token: "t", HTTPClient: srv.Client()})
	ctx := context.Background()

	badValues := []string{
		"../../admin", "id/../../admin", "..", ".", "id?x=1", "id#frag",
		"id\r\nX", `id\evil`, "a//b", "%2e%2e",
	}
	for _, bad := range badValues {
		var out map[string]any
		calls := []struct {
			name string
			run  func() error
		}{
			{"Get id", func() error { return c.Get(ctx, ResAssets, bad, &out) }},
			{"Patch id", func() error { return c.Patch(ctx, ResAssets, bad, map[string]string{"a": "b"}, &out) }},
			{"Delete id", func() error { return c.Delete(ctx, ResAssets, bad) }},
			{"Sub id", func() error { return c.Sub(ctx, ResAssets, bad, "accounts", &out) }},
			{"Sub sub", func() error { return c.Sub(ctx, ResAssets, "id-1", bad, &out) }},
			{"PostSub id", func() error { return c.PostSub(ctx, ResAssets, bad, "accounts", map[string]string{"a": "b"}, &out) }},
			{"PostSub sub", func() error { return c.PostSub(ctx, ResAssets, "id-1", bad, map[string]string{"a": "b"}, &out) }},
			{"Put id", func() error { return c.Put(ctx, ResAssets, bad, "accounts", map[string]string{"a": "b"}, &out) }},
			{"Put sub", func() error { return c.Put(ctx, ResAssets, "id-1", bad, map[string]string{"a": "b"}, &out) }},
			{"ListSub id", func() error { _, err := c.ListSub(ctx, ResAssets, bad, "accounts"); return err }},
			{"ListSub sub", func() error { _, err := c.ListSub(ctx, ResAssets, "id-1", bad); return err }},
			{"ListSubQuery sub", func() error { _, err := c.ListSubQuery(ctx, ResAssets, "id-1", bad, nil); return err }},
			{"ListSubInto sub", func() error {
				var rows []map[string]any
				return c.ListSubInto(ctx, ResAssets, "id-1", bad, &rows)
			}},
		}
		for _, call := range calls {
			if err := call.run(); err == nil {
				t.Errorf("%s(%q) = nil, want a validation error", call.name, bad)
			}
		}
	}
	if hits != 0 {
		t.Errorf("the bastion saw %d request(s), want 0: invalid values must be rejected before the wire", hits)
	}

	// 直接走传输层 / 委派签名的路径同样必须被拒绝。
	var out map[string]any
	for _, bad := range []string{
		"/../../admin", "/assets/../users/", "/assets//assets/", "/../?x=1",
		"/assets/#frag", "/assets/?x=1#frag", "/%2e%2e/admin", "/assets/\r\nX",
	} {
		if err := c.Do(ctx, "GET", bad, nil, nil, &out); err == nil {
			t.Errorf("Do(%q) = nil, want an error", bad)
		}
	}
	if _, err := c.GetBinary(ctx, "/api/v1/../../admin"); err == nil {
		t.Error("GetBinary(/api/v1/../../admin) = nil, want an error")
	}
	if _, _, err := c.raw(ctx, "GET", "/api/v1/../../admin", "", nil, nil, 0); err == nil {
		t.Error("raw(/api/v1/../../admin) = nil, want an error")
	}
	cfg := NewDelegationConfig([]byte("secret"), "user-ai", "org-default")
	if _, err := c.MintDelegation(*cfg, DelegationCall{
		Method: "GET", Path: "/../../admin", OperationID: "assets.view_asset",
	}); err == nil {
		t.Error("MintDelegation(/../../admin) = nil, want an error")
	}
	if hits != 0 {
		t.Errorf("the bastion saw %d request(s), want 0 after direct transport calls", hits)
	}

	// 合法路径（含多段 sub 与已有 /api/v1 前缀）保持可用。
	if err := c.Sub(ctx, ResAssets, "id-1", "permissions/tree", &out); err != nil {
		t.Errorf("a valid multi-segment sub was rejected: %v", err)
	}
	if err := c.Do(ctx, "GET", "/api/v1/assets/assets/", nil, nil, &out); err != nil {
		t.Errorf("a valid absolute api path was rejected: %v", err)
	}
	if hits != 2 {
		t.Errorf("the bastion saw %d request(s), want 2 for the two valid calls", hits)
	}
}

// ValidateAPIPath 是新增的公开校验器：只接受留在 /api/v1 命名空间内的路径。
func TestValidateAPIPathTable(t *testing.T) {
	bad := []string{
		"", "/../../admin", "assets/../users/", "/assets/./a/", "/assets//assets/",
		"/assets/?x=1", "/assets/#f", "/assets/\r\nX", "/assets/%2e%2e/admin", `/a\b`,
	}
	for _, p := range bad {
		if err := ValidateAPIPath(p); err == nil {
			t.Errorf("ValidateAPIPath(%q) = nil, want an error", p)
		}
	}
	good := []string{"/", "/assets/assets/", "/api/v1/assets/assets/", "assets/assets/", "/api/v1"}
	for _, p := range good {
		if err := ValidateAPIPath(p); err != nil {
			t.Errorf("ValidateAPIPath(%q) = %v, want nil", p, err)
		}
	}
}

// #62 回归：查询串（adhoc gather 报告的 ?asset_id=）必须保留——apiURL 只校验
// 路径段：? 之前不得穿越，? 之后是数据（list.go 的「路径自带查询」约定同源）。
func TestGatewayKeepsQueryOnAPath(t *testing.T) {
	var gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery = r.URL.Path, r.URL.RawQuery
		if strings.HasSuffix(r.URL.Path, "/adhoc/") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("report-body"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"count":0,"results":[]}`))
	}))
	defer srv.Close()
	c := New(Options{BaseURL: srv.URL, Token: "t", HTTPClient: srv.Client()})
	ctx := context.Background()

	body, err := c.GetBinary(ctx, string(ResGatherAdhoc)+"?asset_id=asset-1")
	if err != nil {
		t.Fatalf("GetBinary with a query on the path was rejected: %v", err)
	}
	if string(body) != "report-body" {
		t.Errorf("body = %q, want report-body", body)
	}
	if gotPath != "/api/v1/accounts/gather-account-executions/adhoc/" || gotQuery != "asset_id=asset-1" {
		t.Errorf("bastion saw path=%q query=%q, want /api/v1/accounts/gather-account-executions/adhoc/ + asset_id=asset-1", gotPath, gotQuery)
	}

	var out map[string]any
	if err := c.Do(ctx, "GET", "/assets/assets/?asset_id=id-1", nil, nil, &out); err != nil {
		t.Errorf("Do with a query on the path was rejected: %v", err)
	}
	for _, bad := range []string{"/../?asset_id=1", "/assets/?x=1#frag", "/assets/?x=\r\nX", "?asset_id=1"} {
		if err := c.Do(ctx, "GET", bad, nil, nil, &out); err == nil {
			t.Errorf("Do(%q) = nil, want an error", bad)
		}
	}
}

// #60：lookupIdentity 不能因为服务端返回了其它用户（admin / 模糊匹配的
// ai-bot）就把委派凭据错签给那个人。
func TestLookupIdentityRequiresAnExactUsernameMatch(t *testing.T) {
	t.Run("wrong user returned", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/v1/users/users/":
				_, _ = w.Write([]byte(`{"count":1,"results":[{"id":"uuid-admin","username":"admin"}]}`))
			default:
				_, _ = w.Write([]byte(`{"count":1,"results":[{"id":"org-default","name":"DEFAULT"}]}`))
			}
		}))
		defer srv.Close()
		c := New(Options{BaseURL: srv.URL, Token: "t", HTTPClient: srv.Client()})
		cfg := NewDelegationConfig([]byte("secret"), "", "")
		err := c.EnsureDelegationIdentityAs(context.Background(), cfg, "ai")
		if err == nil {
			t.Fatal("a non-matching username row must be refused, not signed as admin")
		}
		if userID, _, ok := cfg.Identity(); ok || userID != "" {
			t.Errorf("identity was remembered as %q (ok=%v), want nothing", userID, ok)
		}
	})

	t.Run("exact match wins among near matches", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/v1/users/users/":
				_, _ = w.Write([]byte(`{"count":3,"results":[
					{"id":"uuid-ai-bot","username":"ai-bot"},
					{"id":"uuid-admin","username":"admin"},
					{"id":"uuid-ai","username":"AI"}]}`))
			default:
				_, _ = w.Write([]byte(`{"count":1,"results":[{"id":"org-default","name":"DEFAULT"}]}`))
			}
		}))
		defer srv.Close()
		c := New(Options{BaseURL: srv.URL, Token: "t", HTTPClient: srv.Client()})
		cfg := NewDelegationConfig([]byte("secret"), "", "")
		if err := c.EnsureDelegationIdentityAs(context.Background(), cfg, "ai"); err != nil {
			t.Fatalf("exact (case-insensitive) match should resolve: %v", err)
		}
		if userID, _, _ := cfg.Identity(); userID != "uuid-ai" {
			t.Errorf("resolved user id = %q, want uuid-ai", userID)
		}
	})
}

// #64：密码 / TOTP / 委派密钥文件权限过宽（组或其他用户可读）时必须拒绝
// 加载并明确要求 chmod 600，而不是照常读出。
func TestSecretFilesMustNotBeGroupOrWorldReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permission bits are not meaningful on Windows")
	}
	t.Setenv("JUMPSERVER_PASSWORD", "")
	t.Setenv("JUMPSERVER_OTP", "")
	t.Setenv("JMS_DELEGATION_SECRET", "")

	cases := []struct {
		name    string
		relPath string
		secret  string
		load    func() (string, error)
	}{
		{
			name: "password", relPath: filepath.Join(".config", "jumpserver-mgmt", "password"),
			secret: "s3cret",
			load: func() (string, error) {
				v, err := LoadPassword()
				return v, err
			},
		},
		{
			name: "otp", relPath: filepath.Join(".config", "jumpserver-mgmt", "otp"),
			secret: "JBSWY3DPEHPK3PXP",
			load: func() (string, error) {
				v, err := LoadOTPSecret()
				return v, err
			},
		},
		{
			name: "delegation", relPath: filepath.Join(".config", "jumpserver-mgmt", "delegation.key"),
			secret: "topsecret",
			load: func() (string, error) {
				b, err := LoadDelegationSecret()
				return string(b), err
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			p := filepath.Join(home, tc.relPath)
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(tc.secret+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, 0o644); err != nil {
				t.Fatal(err)
			}
			if v, err := tc.load(); err == nil {
				t.Errorf("load succeeded with mode 0644 (value %q); want a permission error", v)
			} else if !strings.Contains(err.Error(), "chmod 600") {
				t.Errorf("error %q does not tell the operator to chmod 600", err)
			}

			if err := os.Chmod(p, 0o600); err != nil {
				t.Fatal(err)
			}
			v, err := tc.load()
			if err != nil {
				t.Fatalf("load failed with mode 0600: %v", err)
			}
			if v != tc.secret {
				t.Errorf("loaded %q, want %q", v, tc.secret)
			}
		})
	}
}

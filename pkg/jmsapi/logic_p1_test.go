package jmsapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// #61：ListAll / ListAllQuery 也必须在服务端夹断页大小时依据 count 继续翻页，
// 不能只看「短页」就当作结束而静默丢掉后面的数据。
func TestListAllAndListAllQueryWalkClampedPages(t *testing.T) {
	const total, clamp = 250, 100
	all := make([]map[string]any, total)
	for i := range all {
		all[i] = map[string]any{"id": "id-" + strconv.Itoa(i), "n": i}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 || limit > clamp {
			limit = clamp
		}
		end := offset + limit
		if end > total {
			end = total
		}
		var page []map[string]any
		if offset < total {
			page = all[offset:end]
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"count": total, "results": page})
	}))
	defer srv.Close()
	c := New(Options{BaseURL: srv.URL, Token: "t", HTTPClient: srv.Client()})
	ctx := context.Background()

	calls := []struct {
		name string
		run  func() ([]map[string]any, error)
	}{
		{"ListAll", func() ([]map[string]any, error) {
			return c.ListAll(ctx, "/clamped/")
		}},
		{"ListAllQuery", func() ([]map[string]any, error) {
			return c.ListAllQuery(ctx, "/clamped/", url.Values{"k": {"v"}})
		}},
	}
	for _, call := range calls {
		rows, err := call.run()
		if err != nil {
			t.Fatalf("%s: %v", call.name, err)
		}
		if len(rows) != total {
			t.Errorf("%s returned %d rows, want %d (clamped page mistaken for the end)", call.name, len(rows), total)
			continue
		}
		if got := rows[total-1]["id"]; got != "id-249" {
			t.Errorf("%s last row = %v, want id-249", call.name, got)
		}
	}
}

// #63：写请求遇到过期 Bearer 返回 401 时必须清掉缓存令牌，下一次写请求
// 重新登录而不是继续拿同一枚死令牌反复 401；这一次写本身仍不重试。
func TestWriteOn401InvalidatesTheCachedBearer(t *testing.T) {
	var mu sync.Mutex
	logins := 0
	valid := ""
	var headers []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/authentication/auth/" {
			logins++
			tok := fmt.Sprintf("tok-%d", logins)
			// 第一枚令牌被服务端提前作废（无 date_expired ⇒ 客户端不会按时间刷新）。
			if logins == 1 {
				valid = ""
			} else {
				valid = tok
			}
			_, _ = w.Write([]byte(`{"token":"` + tok + `","keyword":"Bearer"}`))
			return
		}
		h := r.Header.Get("Authorization")
		headers = append(headers, h)
		if valid == "" || h != "Bearer "+valid {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"token expired"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	c := New(Options{
		BaseURL:    srv.URL,
		Credential: Credential{Username: "alice", Password: "s3cret"},
		HTTPClient: srv.Client(),
	})
	ctx := context.Background()

	err := c.Post(ctx, ResUsers, map[string]string{"username": "x"}, &map[string]any{})
	if err == nil {
		t.Fatal("the first write must report its 401")
	}
	mu.Lock()
	firstHeaders := append([]string(nil), headers...)
	firstLogins := logins
	mu.Unlock()
	if firstLogins != 1 || len(firstHeaders) != 1 {
		t.Fatalf("first write: logins=%d headers=%d, want 1/1 (a write is not repeated)", firstLogins, len(firstHeaders))
	}
	if !strings.Contains(err.Error(), "invalidated") {
		t.Errorf("the 401 error %q does not say the cached credential was invalidated", err)
	}

	if err := c.Post(ctx, ResUsers, map[string]string{"username": "y"}, &map[string]any{}); err != nil {
		t.Fatalf("second write after invalidation: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if logins != 2 {
		t.Errorf("logins = %d, want 2: the second write must log in again", logins)
	}
	if len(headers) != 2 {
		t.Fatalf("headers = %v, want 2 requests", headers)
	}
	if headers[0] == headers[1] {
		t.Errorf("both writes carried %q; the stale token was never invalidated", headers[0])
	}
	if headers[1] != "Bearer tok-2" {
		t.Errorf("second write carried %q, want Bearer tok-2", headers[1])
	}
}

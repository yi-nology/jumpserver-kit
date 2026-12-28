package httpapi

import (
	"io"
	"testing"
	"time"

	"github.com/yi-nology/jumpserver-kit/pkg/reg"
)

// #66：Start 构造的 http.Server 必须带 ReadHeaderTimeout（防慢速请求头）
// 与 IdleTimeout。
func TestStartSetsServerTimeouts(t *testing.T) {
	var records []reg.Record
	_, r := testServer(t, &records)
	srv, _, err := Start(r, ServeOptions{Options: Options{Token: "sekrit"}, Addr: "127.0.0.1:0", Stderr: io.Discard})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()
	if srv.ReadHeaderTimeout <= 0 {
		t.Errorf("ReadHeaderTimeout = %v, want a positive timeout", srv.ReadHeaderTimeout)
	}
	if srv.IdleTimeout <= 0 {
		t.Errorf("IdleTimeout = %v, want a positive timeout", srv.IdleTimeout)
	}
	if srv.ReadHeaderTimeout != 10*time.Second {
		t.Logf("ReadHeaderTimeout = %v (non-zero)", srv.ReadHeaderTimeout)
	}
}

// #66：带前导空白/换行的合法 JSON 对象必须被接受，不能被 body[0] != '{' 误拒。
func TestInvokeAcceptsLeadingWhitespaceJSONObject(t *testing.T) {
	records := []reg.Record{}
	s, _ := testServer(t, &records)
	for _, body := range []string{
		" {\"message\":\"hi\"}",
		"\n\t{\"message\":\"hi\"}\n",
	} {
		w := do(t, s, "POST", "/api/v1/tools/echo/invoke", "sekrit", body)
		if w.Code != 200 {
			t.Errorf("body %q = HTTP %d, want 200: %s", body, w.Code, w.Body.String())
		}
	}
}

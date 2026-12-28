package rpcapi

import (
	"context"
	"testing"

	"github.com/yi-nology/jumpserver-kit/kitex_gen/jmsrpc"
)

// #65：nil ToolCall 必须作为普通错误返回，不能在读取 call.Token 时 panic。
func TestInvokeNilCallIsRejectedWithoutPanic(t *testing.T) {
	e := &execFace{token: "sekrit"}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Invoke(nil) panicked: %v", r)
		}
	}()
	res, err := e.Invoke(context.Background(), (*jmsrpc.ToolCall)(nil))
	if err == nil {
		t.Fatal("Invoke(nil) returned no error")
	}
	if res != nil {
		t.Fatalf("Invoke(nil) returned result %+v, want nil", res)
	}
}

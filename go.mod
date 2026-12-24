// jumpserver-kit —— JumpServer MCP 的共用底座。
//
// 这是**库**，不是可执行程序：协议层（pkg/jmsapi）、工具注册与门禁
// （pkg/reg）、结果整形与输出契约（pkg/render）、工具调用留痕（pkg/audit）、
// 凭据脱敏（pkg/redact）、命令风险分类（pkg/risk）、失败分类（pkg/errs）、
// 契约守卫的机械（pkg/contractscan），以及两个服务共用的词汇（model/jms）。
//
// 它**不认识任何一个服务**：底座一旦伸手进某个服务，就不再是共用的，
// 而是那个服务披着共用名字的私有代码（另一个服务迟早也会伸手进去，
// 两个服务就这么耦上了，而没有人决定过）。
//
// 发版节奏：**只在底座的公开 API 变了才发版**。两个服务仓各自 require 一个
// 版本；改动底座 ⇒ 先发 kit 的 tag ⇒ 再更新两个服务的 require ⇒ 再发服务。
// 底座的版本是**承诺**：语义化版本，破坏性改动走 major。
//
// ⚠️ 不写 replace（依赖按普通方式解析，go.sum 钉住内容）：
// 指向本机路径的 replace 会让 go.mod 与机器绑定，go list -m 报的是路径
// 而不是版本，require 里的版本号变成一句空话。

module github.com/yi-nology/jumpserver-kit

go 1.27.0

require (
	github.com/cloudwego/gopkg v0.2.1
	github.com/cloudwego/kitex v0.16.4
	github.com/google/jsonschema-go v0.4.4
	github.com/modelcontextprotocol/go-sdk v1.9.1
	github.com/oagentkit/guardx v0.34.0
	github.com/oagentkit/tools v0.21.0
	github.com/oekit/bootstrap v0.9.2
	github.com/oekit/concurrency v0.55.0
	github.com/oekit/core v0.25.0
	github.com/oekit/kitex v0.14.0
	github.com/oekit/logx v0.19.0
	github.com/oekit/pkg v0.90.0
	github.com/pquerna/otp v1.5.0
	golang.org/x/time v0.16.0
	gopkg.in/yaml.v3 v3.0.1
	mvdan.cc/sh/v3 v3.15.0
)

require (
	github.com/boombuler/barcode v1.2.0 // indirect
	github.com/bytedance/gopkg v0.1.4 // indirect
	github.com/bytedance/sonic v1.16.0 // indirect
	github.com/bytedance/sonic/loader v0.5.3 // indirect
	github.com/cloudwego/base64x v0.1.7 // indirect
	github.com/cloudwego/configmanager v0.2.3 // indirect
	github.com/cloudwego/dynamicgo v0.9.3 // indirect
	github.com/cloudwego/fastpb v0.0.6 // indirect
	github.com/cloudwego/frugal v0.3.1 // indirect
	github.com/cloudwego/localsession v0.2.2 // indirect
	github.com/cloudwego/netpoll v0.7.5 // indirect
	github.com/cloudwego/runtimex v0.1.2 // indirect
	github.com/cloudwego/thriftgo v0.4.5 // indirect
	github.com/fatih/structtag v1.2.0 // indirect
	github.com/golang/protobuf v1.5.4 // indirect
	github.com/google/pprof v0.0.0-20261213200306-ca7c90aa472b // indirect
	github.com/iancoleman/strcase v0.3.0 // indirect
	github.com/jhump/protoreflect v1.19.0 // indirect
	github.com/jhump/protoreflect/v2 v2.0.1 // indirect
	github.com/json-iterator/go v1.1.12 // indirect
	github.com/kitex-contrib/resolver-dns v0.1.0 // indirect
	github.com/klauspost/cpuid/v2 v2.4.2 // indirect
	github.com/modern-go/concurrent v0.0.0-20180306012644-bacd9c7ef1dd // indirect
	github.com/modern-go/reflect2 v1.0.2 // indirect
	github.com/petermattis/goid v0.0.0-20261217195242-a75ce129392c // indirect
	github.com/segmentio/asm v1.2.1 // indirect
	github.com/segmentio/encoding v0.5.4 // indirect
	github.com/stretchr/testify v1.12.1 // indirect
	github.com/tidwall/gjson v1.21.3 // indirect
	github.com/tidwall/match v1.2.0 // indirect
	github.com/tidwall/pretty v1.3.1 // indirect
	github.com/twitchyliquid64/golang-asm v0.15.1 // indirect
	github.com/yosida95/uritemplate/v3 v3.0.2 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/arch v0.34.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/oauth2 v0.38.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto v0.0.0-20240227224415-6ceb2ff114de // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261214173527-5f09e1c32006 // indirect
	google.golang.org/grpc v1.86.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

# GO-NETCORE 认证与授权

[![Go Reference](https://pkg.go.dev/badge/github.com/go-netcore/security.svg)](https://pkg.go.dev/github.com/go-netcore/security)
[![Go 1.21+](https://img.shields.io/badge/Go-1.21%2B-00ADD8?logo=go&style=flat-square)](https://go.dev/dl/)
[![Apache-2.0 License](https://img.shields.io/badge/license-Apache--2.0-blue.svg?style=flat-square)](LICENSE)
[![Latest Tag](https://img.shields.io/github/v/tag/go-netcore/security.svg?style=flat-square)](https://github.com/go-netcore/security/tags)

<div align="left">

中文 | [English](README_EN.md)

</div>

`security` 为 GO-NETCORE HTTP 应用提供认证、授权和 JWT Bearer 认证。模块注册认证 Scheme、从请求中解析并验证 JWT、把身份结果发布到请求上下文，并在授权中间件中按端点元数据执行匿名、默认、命名策略或角色检查。

本模块不监听端口、不创建端点、不提供用户数据库、登录页面或 OIDC 服务，也不负责 TLS。令牌签发、密钥管理和组织内身份系统中的用户校验仍由应用负责。当前 JWT 实现仅支持 HS256。

## 使用要求

- Go 1.21 或更高版本。
- `github.com/go-netcore/abs v1.0.2` 或兼容版本。
- `github.com/go-netcore/core v1.0.2` 或兼容版本。
- `github.com/go-netcore/ginject v1.0.1` 或兼容版本。
- `github.com/go-netcore/http v1.0.1` 或兼容版本。
- `github.com/go-netcore/logging v1.0.1` 或兼容版本。
- `github.com/go-netcore/options v1.0.1` 或兼容版本。
- `github.com/go-netcore/routing v1.0.1` 或兼容版本。
- 宿主必须提供完整的 HTTP 管线和路由端点；JWT 密钥至少 32 字节并来自安全配置源。

## 安装

```bash
go get github.com/go-netcore/security@latest
```

## 快速开始

下面的程序注册 JWT Bearer 认证和 `admin` 授权策略，然后构建包含认证、授权中间件的管线；它不会启动服务器：

```go
package main

import (
	"fmt"
	"os"
	"time"

	abshttp "github.com/go-netcore/abs/http"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/logging"
	"github.com/go-netcore/ginject"
	netcorehttp "github.com/go-netcore/http"
	"github.com/go-netcore/security"
	"github.com/go-netcore/security/authentication"
	"github.com/go-netcore/security/authorization"
	"github.com/go-netcore/security/jwt"
)

func main() {
	signingKey := os.Getenv("JWT_SIGNING_KEY")
	if len(signingKey) < jwt.MinHmacSha256KeyLength {
		panic("JWT_SIGNING_KEY must contain at least 32 bytes")
	}

	services := core.New[*ginject.ServiceCollection]()
	ginject.AddSingleton[abshttp.IMiddlewareFactory, *abshttp.MiddlewareFactory](services)
	ginject.AddSingleton[logging.ILogger, *logging.Logger](services)

	security.AddAuthentication(func(options *authentication.Options) {
		options.DefaultScheme = jwt.DefaultAuthenticationScheme
		options.DefaultAuthenticateScheme = jwt.DefaultAuthenticationScheme
		options.DefaultChallengeScheme = jwt.DefaultAuthenticationScheme
		options.DefaultForbidScheme = jwt.DefaultAuthenticationScheme
	}, services).AddJwtBearer(func(options *jwt.BearerOptions) {
		options.TokenValidationParameters = &jwt.TokenValidationParameters{
			ValidateIssuer:           "https://issuer.example",
			ValidIssuer:              true,
			ValidateAudience:         "go-netcore-app",
			ValidAudience:            true,
			ValidateIssuerSigningKey: true,
			IssuerSigningKey:         signingKey,
			ValidateLifetime:         true,
			ClockSkew:                30 * time.Second,
		}
	})

	security.AddAuthorization(func(options *authorization.Options) {
		options.AddPolicy("admin", func(policy authorization.IAuthorizationPolicyBuilder) {
			policy.RequireAuthenticatedUser()
			policy.RequireRoleClaim("admin")
		})
	}, services)

	provider := services.BuildServiceProvider(nil)
	app := core.New[*netcorehttp.ApplicationBuilder](provider)
	security.UseAuthentication(app)
	security.UseAuthorization(app)

	fmt.Printf("security pipeline ready: %t\n", app.Build() != nil)
}
```

运行：

```bash
JWT_SIGNING_KEY='replace-with-at-least-32-random-bytes' go run .
```

输出：

```text
security pipeline ready: true
```

示例只验证服务注册和管线构建。真实应用还要由宿主的 routing/MVC 层为受保护端点附加授权元数据。

## 认证

`AddAuthentication` 注册认证服务、Scheme Provider 和 Handler Provider，替换 HTTP Context 工厂，并返回 `IAuthenticationBuilder`。调用 `AddJwtBearer` 后注册 `Bearer` Scheme、Bearer Handler 和命名配置。

- 必须设置 `DefaultScheme`、`DefaultAuthenticateScheme` 和 `DefaultChallengeScheme`，否则未限定 Scheme 的请求无法完成默认认证。
- 设置 `DefaultForbidScheme` 可确保授权失败使用 Bearer 的禁止响应。
- `UseAuthentication` 认证默认 Scheme，并把认证结果和 Principal 发布到请求上下文。
- 没有令牌、令牌损坏或校验失败时，请求保持未认证；端点是否返回 401 由授权中间件决定。
- `BearerEvents` 支持 `OnMessageReceived`、`OnTokenValidated`、`OnAuthenticationFailed`、`OnChallenge` 和 `OnForbidden`。
- `OnMessageReceived` 可在 WebSocket 等场景中从查询参数或其他位置提取令牌；不得绕过令牌校验。

## 授权

`AddAuthorization` 注册策略 Provider 和授权服务。`UseAuthorization` 必须位于 `UseAuthentication` 之后。

- 端点授权类型包括 `AllowAnonymous`、`Default`、`Policy` 和 `Roles`。
- `AuthorizationPolicyBuilder` 支持 `RequireAuthenticatedUser`、`RequireClaim`、`RequireRoleClaim`、`RequireUserName` 和自定义 `AddRequirement`。
- 默认策略要求已认证用户；匿名策略允许未认证访问。
- 没有授权元数据的端点按匿名处理，因此受保护端点必须由 routing/MVC 绑定元数据。
- 未认证请求产生 Challenge，通常返回 401；已认证但策略或角色不满足时产生 Forbid，通常返回 403。
- 认证或授权任务失败、panic 或返回 nil 时按失败关闭处理，不会放行端点。

## JWT 校验

Bearer Handler 默认从 `Authorization: Bearer <token>` 读取令牌。验证参数中：

- `ValidateIssuer` 和 `ValidateAudience` 保存期望值。
- `ValidIssuer` 和 `ValidAudience` 是启用对应校验的布尔开关，只填写期望值不会自动启用校验。
- `ValidateIssuerSigningKey` 对 HS256 不得关闭。
- `IssuerSigningKey` 至少 32 字节。
- `ValidateLifetime` 要求 `exp`；`ClockSkew` 不能为负，默认配置为 5 分钟。
- `MapInboundClaims` 默认把常见 JWT/OIDC claim 映射为规范 Claim 类型；`PreserveRawClaims` 默认保留原始 claim。

令牌总长度和 payload 均限制为 1 MiB，claim 数量最多 1024，claim 名称或值最大 64 KiB。`SecurityTokenHandler.GenerateWithError` 可以签发 HS256 令牌，但本模块不是 OIDC 授权服务器。

## 安全

- 始终通过 HTTPS 传输 Bearer 令牌，避免把令牌写入访问日志、错误日志或响应。
- 签名密钥从 Secret Manager、Kubernetes Secret 或其他受控配置源注入，不得硬编码在仓库中。
- 启用 issuer、audience、签名密钥和生命周期校验，使用较短令牌寿命并限制时钟偏差。
- 生产环境应评估是否将 `IncludeErrorDetails` 设为 `false`，避免 Challenge 暴露过多校验信息。
- 登录成功后由身份系统签发新令牌；本模块不提供令牌吊销、重放检测或会话绑定。
- 多实例部署需要外部密钥管理和一致的 JWT 校验配置，授权策略本身保存在进程中。

## 并发与生命周期

服务和选项应在 `BuildServiceProvider` 和管线启动前完成配置，之后按只读使用。认证 Principal、Handler、Feature 和事件上下文属于单个请求，不得跨请求共享。事件回调和自定义 Handler 必须尊重取消令牌，且不得并发修改共享策略或配置。

授权策略保存在内存中；当前没有外部策略源、分布式缓存或热更新机制。策略注册和替换应在启动阶段完成。

## 当前限制

- 仅实现 HS256；ES256 常量和接口占位存在，但签发和校验未实现。
- 不支持 RSA/ECDSA、JWKS、`kid`、多密钥轮换、令牌吊销、重放检测或会话绑定。
- issuer 和 audience 当前各只支持一个期望值；受众数组能解析，但只匹配单个期望值。
- 生命周期校验使用 `time.Now()`，没有可注入 Clock。
- 授权策略仅保存在内存，没有外部策略源或分布式缓存。
- 受保护端点依赖 routing/MVC 提供授权元数据；缺少元数据的端点按匿名处理。
- 根包集成入口使用 `go:linkname` 桥接，可能受未来 Go 工具链或链接器行为变化影响。
- 不提供用户存储、登录流程、OIDC Discovery、令牌端点或密钥管理服务。

## 文档

- [API 参考](https://pkg.go.dev/github.com/go-netcore/security)
- [指南](https://doc.go-netcore.net/cn/security)
- [源码仓库](https://github.com/go-netcore/security)

## 许可证

本项目使用 [Apache License 2.0](LICENSE)。

package auth

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/zitadel/oidc/v3/pkg/client"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"
)

// jwksCacheTTL 是 JWKS 远程密钥缓存的有效期（复查应修项 R3）。
// 官方 NewRemoteKeySet 默认（ttl<=0）缓存永不过期：IdP 撤销/泄露后移除的
// 签名密钥只要 kid 匹配仍被无限期接受。设 1h 上限后，到期下一次核验即
// 重新拉取，被移除的密钥停止被接受（拉取失败时官方库保留旧缓存并 10s 退避）。
// 变量而非常量：测试临时调短以核验刷新机制，生产值不变。
var jwksCacheTTL = time.Hour

// nonceKey 用于把本次登录流程的期望 nonce 传入 ID Token 核验器
// （rp.WithVerifierOpts(rp.WithNonce(...)) 的回调从 ctx 取值）。
type nonceKey struct{}

func nonceFromContext(ctx context.Context) string {
	v, _ := ctx.Value(nonceKey{}).(string)
	return v
}

// provider 封装 zitadel/oidc 官方 RP 客户端：discovery、授权请求与回调 code 交换。
// 协议细节（JWKS 签名、issuer/audience/有效期/nonce/at_hash 核验）由官方库完成，
// 本包只负责流程状态（state 一次性、PKCE verifier、nonce）的服务端管理。
type provider struct {
	rp    rp.RelyingParty
	flows *flowStore
}

// newProvider 运行 OIDC discovery 并构建 RP。discovery 失败返回错误（启动失败）。
// ID Token 核验默认允许 RS256/ES256/PS256（oidc.CheckSignature 官方默认），
// issuer/audience 按配置核验，nonce 从 ctx 取期望值，时钟偏移容差 1s（库默认）。
func newProvider(ctx context.Context, cfg Config, httpClient *http.Client) (*provider, error) {
	r, err := rp.NewRelyingPartyOIDC(ctx, cfg.Issuer, cfg.ClientID, cfg.ClientSecret,
		cfg.RedirectURL, cfg.Scopes,
		rp.WithHTTPClient(httpClient),
		rp.WithVerifierOpts(rp.WithNonce(nonceFromContext)),
	)
	if err != nil {
		return nil, fmt.Errorf("auth: OIDC discovery 失败: %w", err)
	}
	// R3：官方构造的默认 KeySet 缓存永不过期（rp/jwks.go CacheTTL 文档），
	// 以带 CacheTTL 的远程密钥集替换。RelyingParty 接口未暴露 JWKS 端点，
	// 经官方 client.Discover 再取一次（issuer 精确相等校验与构造时一致）。
	disc, err := client.Discover(ctx, cfg.Issuer, httpClient)
	if err != nil {
		return nil, fmt.Errorf("auth: OIDC discovery 失败: %w", err)
	}
	r.IDTokenVerifier().KeySet = rp.NewRemoteKeySet(httpClient, disc.JwksURI, rp.CacheTTL(jwksCacheTTL))
	return &provider{rp: r, flows: newFlowStore(cfg.LoginFlowTTL)}, nil
}

// loginURL 生成授权请求 URL：随机 state（服务端保存、一次性、带过期）、
// PKCE S256 challenge 与随机 nonce。
func (p *provider) loginURL() (string, error) {
	state, err := randomToken(32)
	if err != nil {
		return "", err
	}
	verifier, err := randomToken(32)
	if err != nil {
		return "", err
	}
	nonce, err := randomToken(32)
	if err != nil {
		return "", err
	}
	if err := p.flows.save(loginFlow{
		State:        state,
		PKCEVerifier: verifier,
		Nonce:        nonce,
		ExpiresAt:    time.Now().Add(p.flows.ttl),
	}); err != nil {
		return "", err
	}
	return rp.AuthURL(state, p.rp,
		rp.WithCodeChallenge(pkceChallengeS256(verifier)),
		func() []oauth2.AuthCodeOption {
			return []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("nonce", nonce)}
		},
	), nil
}

// exchange 消费 state（一次性）并以绑定的 PKCE verifier 交换 code。
// 返回的 ID Token 已完成签名、issuer、audience、有效期、nonce 与 at_hash 核验
// （rp.CodeExchange → VerifyTokens，官方库）。
func (p *provider) exchange(ctx context.Context, state, code string) (*oidc.Tokens[*oidc.IDTokenClaims], error) {
	flow, err := p.flows.consume(state)
	if err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, nonceKey{}, flow.Nonce)
	tokens, err := rp.CodeExchange[*oidc.IDTokenClaims](ctx, code, p.rp,
		rp.WithCodeVerifier(flow.PKCEVerifier))
	if err != nil {
		return nil, fmt.Errorf("auth: code 交换或 ID Token 核验失败: %w", err)
	}
	return tokens, nil
}

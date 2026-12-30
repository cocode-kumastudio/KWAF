package main

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

type ClusterPeer struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Token  string `json:"token,omitempty"`
	Enable bool   `json:"enable"`
}

type AdvancedConfig struct {
	// 灰度发布与自动熔断回滚
	RolloutDisabled      bool    `json:"rollout_disabled"`       // 默认 false 即开启快照与自动熔断
	RolloutMonitorSec    int     `json:"rollout_monitor_sec"`    // 监控窗口秒数
	RolloutErrorRatePct  float64 `json:"rollout_error_rate_pct"` // 上游 5xx 触发回滚阈值百分比
	RolloutCanaryPercent int     `json:"rollout_canary_percent"` // 实验性拦截策略生效的灰度流量百分比（1-100）

	// 文件上传深度检测
	UploadScanEnabled bool `json:"upload_scan_enabled"`
	UploadScanBlock   bool `json:"upload_scan_block"` // false 仅观察记录

	// 响应防泄漏 / 敏感信息脱敏
	ResponseGuardEnabled bool `json:"response_guard_enabled"`
	ResponseGuardBlock   bool `json:"response_guard_block"` // false 默认脱敏(mask)，true 直接拦截

	// API 参数画像自学习
	ParamProfileEnabled         bool `json:"param_profile_enabled"`
	ParamProfileBlock           bool `json:"param_profile_block"` // false 观察学习
	ParamProfileMinSamples      int  `json:"param_profile_min_samples"`
	ParamProfileWarmupSec       int  `json:"param_profile_warmup_sec"`
	ParamProfileStrictNewParams bool `json:"param_profile_strict_new_params"`

	// 动态蜜饵与蜜罐凭证诱捕
	HoneypotEnabled bool `json:"honeypot_enabled"`
	HoneypotBanSec  int  `json:"honeypot_ban_sec"`
	HoneypotTarpit  bool `json:"honeypot_tarpit"`

	// TLS 指纹与 PoW 反爬挑战
	BotGuardEnabled     bool   `json:"bot_guard_enabled"`
	BotGuardMode        string `json:"bot_guard_mode"` // challenge / observe
	BotGuardDifficulty  int    `json:"bot_guard_difficulty"`
	BotGuardBlockBadTLS bool   `json:"bot_guard_block_bad_tls"` // UA 声称现代浏览器但无 GREASE/低密码套件直接拦截
	BotGuardCCThreshold int    `json:"bot_guard_cc_threshold"`  // CC 达到该百分比阈值后触发 PoW（默认 60）

	// Cloudflare 源站防漏
	CFOnlyEdge bool `json:"cf_only_edge"` // 仅放行 CF 回源段（按 TCP 直连 IP 判定，防 XFF 伪造）
	CFAutoSync bool `json:"cf_auto_sync"` // 后台每 24h 自动同步 CF 官方 IP 段

	// 多服务器集群联防
	ClusterEnabled  bool          `json:"cluster_enabled"`
	ClusterListen   string        `json:"cluster_listen"` // 默认 127.0.0.1:18888；跨机使用时改为内网/公网监听并在安全组限制来源
	ClusterToken    string        `json:"cluster_token"`  // 集群共享密钥，用于 HMAC-SHA256 请求签名
	ClusterNodeName string        `json:"cluster_node_name"`
	ClusterSyncSec  int           `json:"cluster_sync_sec"`
	ClusterPeers    []ClusterPeer `json:"cluster_peers"`

	// 规则包验签与历史加密包恢复（默认 KWPK2 纯签名；KWPK1 仅用于解开 v0.6.0 旧加密包）
	LicenseKey       string `json:"license_key,omitempty"` // 历史 KWPK1 加密包解密密钥（仅内存解密用，默认规则包不使用）
	PackVendorPubKey string `json:"pack_vendor_pubkey"`    // Ed25519 验签公钥（hex 或 base64）

	// 规则更新前正常流量回放预检（防规则库更新误伤正常业务）
	UpdatePrecheckDisabled bool    `json:"update_precheck_disabled"`   // false 默认开启回放预检
	UpdatePrecheckMaxFP    float64 `json:"update_precheck_max_fp_pct"` // 新增误报率超过该百分比拒绝切换（默认 2%）

	// 搜索引擎蜘蛛白名单（反向 DNS PTR + 正向 A 解析双向核验，防 UA 伪造）
	SpiderWhitelistDisabled bool `json:"spider_whitelist_disabled"` // false 默认开启（PoW 挑战与蜜饵拦截自动跳过已验证蜘蛛）
}

func (c *AdvancedConfig) Normalize() error {
	if c.RolloutMonitorSec < 15 {
		c.RolloutMonitorSec = 120
	}
	if c.RolloutMonitorSec > 3600 {
		c.RolloutMonitorSec = 3600
	}
	if c.RolloutErrorRatePct <= 0 || c.RolloutErrorRatePct > 100 {
		c.RolloutErrorRatePct = 15
	}
	if c.RolloutCanaryPercent < 1 || c.RolloutCanaryPercent > 100 {
		c.RolloutCanaryPercent = 100
	}
	if c.ParamProfileMinSamples < 20 {
		c.ParamProfileMinSamples = 100
	}
	if c.ParamProfileWarmupSec < 0 {
		c.ParamProfileWarmupSec = 0
	}
	if c.ParamProfileWarmupSec > 7*86400 {
		c.ParamProfileWarmupSec = 7 * 86400
	}
	if c.HoneypotBanSec < 60 {
		c.HoneypotBanSec = 3600
	}
	if c.BotGuardMode != "challenge" && c.BotGuardMode != "observe" {
		c.BotGuardMode = "challenge"
	}
	if c.BotGuardDifficulty < 2 || c.BotGuardDifficulty > 6 {
		c.BotGuardDifficulty = 4
	}
	if c.BotGuardCCThreshold < 10 || c.BotGuardCCThreshold > 100 {
		c.BotGuardCCThreshold = 60
	}
	if c.ClusterListen == "" {
		c.ClusterListen = "127.0.0.1:18888"
	}
	if _, _, err := net.SplitHostPort(c.ClusterListen); err != nil {
		return errors.New("集群监听地址格式无效（应为 host:port）: " + c.ClusterListen)
	}
	if c.ClusterSyncSec < 15 {
		c.ClusterSyncSec = 60
	}
	if len(c.ClusterPeers) > 100 {
		c.ClusterPeers = c.ClusterPeers[:100]
	}
	cleanPeers := make([]ClusterPeer, 0, len(c.ClusterPeers))
	seenURL := map[string]bool{}
	for _, p := range c.ClusterPeers {
		p.URL = strings.TrimRight(strings.TrimSpace(p.URL), "/")
		p.Name = strings.TrimSpace(p.Name)
		if p.URL == "" || seenURL[p.URL] {
			continue
		}
		if !strings.HasPrefix(p.URL, "http://") && !strings.HasPrefix(p.URL, "https://") {
			return fmt.Errorf("节点地址必须 http:// 或 https:// 开头: %s", p.URL)
		}
		seenURL[p.URL] = true
		if p.Name == "" {
			p.Name = p.URL
		}
		cleanPeers = append(cleanPeers, p)
	}
	c.ClusterPeers = cleanPeers
	if len(c.ClusterToken) > 256 {
		return errors.New("集群密钥过长")
	}
	if len(c.LicenseKey) > 256 || len(c.PackVendorPubKey) > 512 {
		return errors.New("密钥或公钥字段过长")
	}
	if c.UpdatePrecheckMaxFP <= 0 || c.UpdatePrecheckMaxFP > 50 {
		c.UpdatePrecheckMaxFP = 2
	}
	return nil
}

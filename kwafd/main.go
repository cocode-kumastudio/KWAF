package main

import (
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"os/signal"
)

type App struct {
	mu              sync.RWMutex
	cfg             *Config
	applyMu         sync.Mutex
	prefixMu        sync.RWMutex
	prefixes        []netip.Prefix
	blockPrefixes   []netip.Prefix
	trustedPrefixes []netip.Prefix

	engine  *EngineManager
	bans    *BanManager
	limiter *RateLimiter
	brute   *BruteTracker
	abTrack *BruteTracker
	geo     *GeoLocator
	events  *EventLog
	nginx   *NginxManager
	proxy   *ProxyManager

	conflicts     *ConflictManager
	conflictsOnce sync.Once

	advOnce   sync.Once
	adv       *AdvancedModules
	cripcOnce sync.Once
	cripc     *CRIPCManager
	reportOnce sync.Once
	report     *CRIPCReporter

	metricsOnce sync.Once
	metrics     *kwafMetrics

	startTime time.Time
}

func (a *App) getConfig() *Config {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.cfg
}

func main() {
	log.SetOutput(os.Stdout)
	log.SetFlags(log.LstdFlags | log.Lshortfile)

	for _, arg := range os.Args[1:] {
		if arg == "--version" || arg == "-version" || arg == "-v" {
			fmt.Println("kwafd version " + KWAFDVersion)
			return
		}
		if arg == "--emergency-restore" || arg == "emergency-restore" {
			os.Exit(runEmergencyRestoreCLI())
		}
	}

	if handled, code := RunPackCLI(os.Args[1:]); handled {
		os.Exit(code)
	}

	if runConflictMaintenanceCLI(os.Args[1:]) {
		return
	}

	for _, dir := range []string{CustomRulesDir, DataDir, LogDir, BackupDir} {
		if err := os.MkdirAll(dir, 0750); err != nil {
			log.Fatalf("无法创建目录 %s: %v", dir, err)
		}
	}

	cfg, err := loadConfig(DefaultConfigPath)
	if err != nil {
		log.Printf("[kwafd] 配置文件读取失败，使用默认配置: %v", err)
		cfg = DefaultConfig()
	}

	geo := NewGeoLocator(GeoMMDBPath)
	el := NewEventLog(LogDir, DataDir)
	el.SetGeo(geo)
	a := &App{
		cfg:       cfg,
		engine:    NewEngineManager(),
		bans:      NewBanManager(filepath.Join(DataDir, "bans.json")),
		limiter:   NewRateLimiter(),
		brute:     NewBruteTracker(),
		abTrack:   NewBruteTracker(),
		geo:       geo,
		events:    el,
		nginx:     NewNginxManager(),
		conflicts: globalConflictManager,
		startTime: time.Now(),
	}
	a.proxy = NewProxyManager(a)
	metricsBansProvider = func() []*BanEntry { return a.bans.List() }
	setClusterOwnerApp(a)
	adv := a.getAdv()
	adv.cluster.ApplyConfig(cfg)

	prefixes, err := compilePrefixes(cfg.Whitelist)
	if err != nil {
		log.Printf("[kwafd] 白名单解析警告: %v", err)
	}
	a.prefixes = prefixes
	if blockPrefixes, berr := compilePrefixes(cfg.BlockCIDRs); berr == nil {
		a.blockPrefixes = blockPrefixes
	}
	if trusted, terr := compilePrefixes(cfg.TrustedProxies); terr == nil {
		a.trustedPrefixes = trusted
	}

	if err := a.engine.Apply(cfg); err != nil {
		log.Printf("[kwafd] 初始规则编译失败，将尝试最小应急规则: %v", err)
		fallback := cfg.VirtualPatches
		cfg.VirtualPatches = nil
		if ferr := a.engine.Apply(cfg); ferr != nil {
			log.Printf("[kwafd] 最小规则也失败: %v", ferr)
		}
		cfg.VirtualPatches = fallback
	}
	if np, nr, perr := a.reloadRulePacks(); perr != nil {
		log.Printf("[kwafd] 启动加载规则包告警: %v", perr)
	} else if np > 0 {
		log.Printf("[kwafd] 已验签加载 %d 个开源签名规则包（共 %d 条公开规则）", np, nr)
	}

	if cfg.ProxyEnabled && cfg.NginxManaged {
		if _, err := a.nginx.Reconcile(cfg); err != nil {
			log.Printf("[kwafd] 启动时恢复 Nginx 端口接管失败: %v", err)
		}
	}
	if err := a.proxy.Apply(cfg); err != nil {
		log.Printf("[kwafd] 初始监听失败（管理接口仍可用）: %v", err)
	}
	if err := a.startAdminServer(); err != nil {
		log.Fatalf("[kwafd] 启动管理接口失败: %v", err)
	}
	a.getMetrics().Apply(cfg)
	go a.getCRIPC().Run(a)
	go a.getCRIPCReporter().Run(a)

	go a.clusterSyncLoop()
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		certTicker := time.NewTicker(60 * time.Second)
		defer certTicker.Stop()
		promoteTicker := time.NewTicker(30 * time.Minute)
		defer promoteTicker.Stop()
		stackTicker := time.NewTicker(5 * time.Minute)
		defer stackTicker.Stop()
		lastStackFPInit := false
		rolloutFastTicker := time.NewTicker(3 * time.Second)
		defer rolloutFastTicker.Stop()
		lastCFSync := time.Now()
		for {
			select {
			case <-rolloutFastTicker.C:
				adv.rollout.tick(a)
			case <-ticker.C:
				cfgNow := a.getConfig()
				if cfgNow.ProxyEnabled && cfgNow.NginxManaged {
					if _, err := a.nginx.Reconcile(cfgNow); err != nil {
						log.Printf("[kwafd] 后台端口巡检异常: %v", err)
					}
				}
				a.bans.ClearExpired()
				a.limiter.Cleanup()
				a.brute.Cleanup()
				a.abTrack.Cleanup()
				a.events.SaveStats()
				adv.prof.SaveIfDirty()
				adv.fps.Cleanup()
				a.getMetrics().tickTimeSeries(len(a.bans.List()), 0)
				if !lastStackFPInit {
					lastStackFPInit = true
					globalTechStacks.mu.Lock()
					globalTechStacks.lastPruneFP = techStackPruneFingerprint(cfgNow)
					globalTechStacks.mu.Unlock()
				}
				if cfgNow.Advanced.CFAutoSync && time.Since(lastCFSync) >= 24*time.Hour {
					lastCFSync = time.Now()
					go func() { _ = adv.cfip.Sync() }()
				}
			case <-certTicker.C:
				cfgNow := a.getConfig()
				if cfgNow.ProxyEnabled {
					a.proxy.mu.Lock()
					a.proxy.rebuildCerts(cfgNow)
					a.proxy.mu.Unlock()
				}
			case <-promoteTicker.C:
				a.tickShadowAutoPromote()
			}
		}
	}()

	log.Printf("[kwafd] KWAF 核心服务启动完成 version=%s config=%s", KWAFDVersion, DefaultConfigPath)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Printf("[kwafd] 收到退出信号，正在优雅关闭...")
	cfgNow := a.getConfig()
	if cfgNow.ProxyEnabled && cfgNow.NginxManaged {
		log.Printf("[kwafd] 服务退出前主动交还 Nginx 80/443 端口，保障网站连续访问")
		restoreCfg := cloneConfig(cfgNow)
		restoreCfg.ProxyEnabled = false
		restoreCfg.NginxManaged = false
		a.mu.Lock()
		a.cfg = restoreCfg
		a.mu.Unlock()
		_ = a.proxy.Apply(restoreCfg)
		if _, err := a.nginx.RestoreAll(); err != nil {
			log.Printf("[kwafd] 退出恢复 Nginx 警告: %v", err)
		}
	}
	adv.prof.SaveIfDirty()
	a.getMetrics().Apply(&Config{MetricsListen: ""})
	adv.cluster.ApplyConfig(&Config{Advanced: AdvancedConfig{ClusterEnabled: false}})
	a.events.Close()
	a.proxy.ShutdownAll()
	_ = os.Remove(SocketPath)
	time.Sleep(200 * time.Millisecond)
}

var _ http.Handler = (*App)(nil)

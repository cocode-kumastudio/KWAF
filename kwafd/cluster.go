package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ClusterManager struct {
	mu       sync.Mutex
	srv      *http.Server
	ln       net.Listener
	addr     string
	wantAddr string
	lastErr  string
	nodeName string
}

func newClusterManager() *ClusterManager { return &ClusterManager{} }

func (cm *ClusterManager) ApplyConfig(cfg *Config) {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	adv := cfg.Advanced
	if !adv.ClusterEnabled {
		if cm.srv != nil {
			_ = cm.srv.Shutdown(context.Background())
			cm.srv = nil
			cm.ln = nil
			cm.addr = ""
			cm.wantAddr = ""
		}
		return
	}
	want := adv.ClusterListen
	if cm.srv != nil && cm.wantAddr == want {
		return
	}
	if cm.srv != nil {
		_ = cm.srv.Shutdown(context.Background())
		cm.srv = nil
		cm.ln = nil
	}
	ln, err := net.Listen("tcp", want)
	if err != nil {
		cm.lastErr = "集群监听失败: " + err.Error()
		log.Printf("[kwafd] %s", cm.lastErr)
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/fed/ping", cm.handleFedPing)
	mux.HandleFunc("/fed/bans", cm.handleFedBans)
	mux.HandleFunc("/fed/receive", cm.handleFedReceive)
	mux.HandleFunc("/fed/policy", cm.handleFedPolicy)
	mux.HandleFunc("/fed/overview", cm.handleFedOverview)
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	cm.srv, cm.ln, cm.addr, cm.wantAddr, cm.lastErr = srv, ln, ln.Addr().String(), want, ""
	log.Printf("[kwafd] 集群联防通道已启动监听 %s", want)
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("[kwafd] 集群监听退出: %v", err)
		}
	}()
}

func (cm *ClusterManager) Status(cfg *Config) map[string]interface{} {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	return map[string]interface{}{
		"enabled":    cfg.Advanced.ClusterEnabled,
		"listen":     cm.addr,
		"configured": cfg.Advanced.ClusterListen,
		"running":    cm.srv != nil,
		"last_error": cm.lastErr,
		"node_name":  cfg.Advanced.ClusterNodeName,
	}
}

func clusterSign(secret, ts, path string, body []byte) string {
	bh := sha256.Sum256(body)
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts + "\n" + hex.EncodeToString(bh[:]) + "\n" + path))
	return hex.EncodeToString(m.Sum(nil))
}

func (cm *ClusterManager) readAuthedBody(r *http.Request, requirePost bool) ([]byte, int, string) {
	if requirePost && r.Method != http.MethodPost {
		return nil, 405, "method not allowed"
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8*1024*1024))
	r.Body = io.NopCloser(bytes.NewReader(body))
	cfg := cm.ownerApp().getConfig().Advanced
	secret := cfg.ClusterToken
	if len(secret) < 8 {
		return nil, 403, "集群未配置有效共享密钥（至少 8 位）"
	}
	ts := r.Header.Get("X-KWAF-TS")
	sig := r.Header.Get("X-KWAF-SIG")
	tsInt, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || tsInt < time.Now().Unix()-300 || tsInt > time.Now().Unix()+300 {
		return nil, 401, "请求时间戳无效或超出 5 分钟窗口"
	}
	want := clusterSign(secret, ts, r.URL.Path, body)
	if !hmac.Equal([]byte(want), []byte(sig)) {
		return nil, 401, "HMAC 签名验证失败"
	}
	return body, 200, ""
}

// 通过全局弱引用拿到所属 App（集群监听独立于 admin unix socket，通过包级注册指向当前 App）
var clusterAppRef struct {
	mu sync.RWMutex
	a  *App
}

func setClusterOwnerApp(a *App) {
	clusterAppRef.mu.Lock()
	clusterAppRef.a = a
	clusterAppRef.mu.Unlock()
}

func (cm *ClusterManager) ownerApp() *App {
	clusterAppRef.mu.RLock()
	defer clusterAppRef.mu.RUnlock()
	return clusterAppRef.a
}

func (cm *ClusterManager) handleFedPing(w http.ResponseWriter, r *http.Request) {
	a := cm.ownerApp()
	if a == nil {
		jsonResponse(w, 500, map[string]interface{}{"ok": false})
		return
	}
	_, code, msg := cm.readAuthedBody(r, false)
	if code != 200 {
		jsonResponse(w, code, map[string]interface{}{"ok": false, "error": msg})
		return
	}
	jsonResponse(w, 200, map[string]interface{}{
		"ok": true, "node": a.getConfig().Advanced.ClusterNodeName,
		"version": KWAFDVersion, "time": time.Now().Format(time.RFC3339),
	})
}

func (cm *ClusterManager) handleFedBans(w http.ResponseWriter, r *http.Request) {
	a := cm.ownerApp()
	if a == nil {
		jsonResponse(w, 500, map[string]interface{}{"ok": false})
		return
	}
	body, code, msg := cm.readAuthedBody(r, false)
	if code != 200 {
		jsonResponse(w, code, map[string]interface{}{"ok": false, "error": msg})
		return
	}
	switch r.Method {
	case http.MethodGet:
		type exportBan struct {
			IP        string `json:"ip"`
			ExpiresAt int64  `json:"expires_at"`
			Reason    string `json:"reason"`
		}
		now := time.Now().Unix()
		out := []exportBan{}
		for _, b := range a.bans.List() {
			if b.ExpiresAt > now {
				out = append(out, exportBan{IP: b.IP, ExpiresAt: b.ExpiresAt, Reason: b.Reason})
			}
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "node": a.getConfig().Advanced.ClusterNodeName, "bans": out})
	case http.MethodPost:
		var req struct {
			Bans []clusterBanItem `json:"bans"`
		}
		if json.Unmarshal(body, &req) != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "bad json"})
			return
		}
		n := cm.mergePeerBans(a, req.Bans)
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "imported": n})
	default:
		jsonResponse(w, 405, map[string]interface{}{"ok": false, "error": "method not allowed"})
	}
}

type clusterBanItem struct {
	IP        string `json:"ip"`
	ExpiresAt int64  `json:"expires_at"`
	Reason    string `json:"reason"`
}

func (cm *ClusterManager) mergePeerBans(a *App, items []clusterBanItem) int {
	now := time.Now().Unix()
	n := 0
	for _, it := range items {
		if net.ParseIP(strings.TrimSpace(it.IP)) == nil || it.ExpiresAt <= now || a.isWhitelisted(it.IP) {
			continue
		}
		dur := int(it.ExpiresAt - now)
		reason := strings.TrimPrefix(it.Reason, "[联防] ")
		a.bans.Add(it.IP, dur, "[联防] "+reason, "federation")
		n++
	}
	return n
}

func (cm *ClusterManager) handleFedReceive(w http.ResponseWriter, r *http.Request) {
	a := cm.ownerApp()
	if a == nil {
		jsonResponse(w, 500, map[string]interface{}{"ok": false})
		return
	}
	body, code, msg := cm.readAuthedBody(r, true)
	if code != 200 {
		jsonResponse(w, code, map[string]interface{}{"ok": false, "error": msg})
		return
	}
	var req struct {
		Type   string `json:"type"` // ban / unban / patch
		IP     string `json:"ip"`
		Sec    int    `json:"sec"`
		Reason string `json:"reason"`
		Name   string `json:"name"`
		Rule   string `json:"rule"`
	}
	if json.Unmarshal(body, &req) != nil {
		jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "bad json"})
		return
	}
	switch req.Type {
	case "ban":
		if net.ParseIP(strings.TrimSpace(req.IP)) == nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "IP 无效"})
			return
		}
		if req.Sec <= 0 {
			req.Sec = 3600
		}
		if a.isWhitelisted(req.IP) {
			jsonResponse(w, 200, map[string]interface{}{"ok": true, "msg": "白名单 IP 已跳过"})
			return
		}
		a.bans.Add(req.IP, req.Sec, "[联防推送] "+req.Reason, "federation")
		jsonResponse(w, 200, map[string]interface{}{"ok": true})
	case "unban":
		removed := a.bans.Remove(req.IP)
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "removed": removed})
	case "patch":
		if err := validateVirtualPatchRule(req.Rule); err != nil || strings.TrimSpace(req.Name) == "" {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "补丁内容校验失败"})
			return
		}
		next := cloneConfig(a.getConfig())
		exists := false
		for i := range next.VirtualPatches {
			if next.VirtualPatches[i].Name == req.Name {
				next.VirtualPatches[i].Rule = req.Rule
				next.VirtualPatches[i].Enabled = true
				exists = true
				break
			}
		}
		if !exists {
			var maxID int64 = 1
			for _, p := range next.VirtualPatches {
				if p.ID >= maxID {
					maxID = p.ID + 1
				}
			}
			next.VirtualPatches = append(next.VirtualPatches, VirtualPatch{
				ID: maxID, Name: req.Name, CMS: "federation", Severity: "high",
				Enabled: true, Action: "block", Rule: req.Rule, Note: "来自联防节点同步的虚拟补丁",
			})
		}
		if _, err := a.applyNewConfigWithRollout(next, "联防同步虚拟补丁: "+req.Name); err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true})
	default:
		jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "不支持的同步类型"})
	}
}

func (a *App) callClusterPeer(peerURL, token, method, path string, payload interface{}) (map[string]interface{}, error) {
	var body []byte
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = b
	}
	if token == "" {
		token = a.getConfig().Advanced.ClusterToken
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req, err := http.NewRequest(method, strings.TrimRight(peerURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-KWAF-TS", ts)
	req.Header.Set("X-KWAF-SIG", clusterSign(token, ts, path, body))

	tr := &http.Transport{Proxy: nil}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	var out map[string]interface{}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("节点响应非 JSON（HTTP %d）", resp.StatusCode)
	}
	if resp.StatusCode != 200 {
		msg, _ := out["error"].(string)
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}
	return out, nil
}

func (a *App) syncFromPeer(peer ClusterPeer) (int, error) {
	out, err := a.callClusterPeer(peer.URL, peer.Token, "GET", "/fed/bans", nil)
	if err != nil {
		return 0, err
	}
	rawBans, _ := json.Marshal(out["bans"])
	var items []clusterBanItem
	_ = json.Unmarshal(rawBans, &items)
	return a.getAdv().cluster.mergePeerBans(a, items), nil
}

func (a *App) clusterSyncLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	lastSync := time.Now()
	for range ticker.C {
		cfg := a.getConfig()
		if !cfg.Advanced.ClusterEnabled {
			continue
		}
		if time.Since(lastSync) < time.Duration(cfg.Advanced.ClusterSyncSec)*time.Second {
			continue
		}
		lastSync = time.Now()
		for _, p := range cfg.Advanced.ClusterPeers {
			if !p.Enable {
				continue
			}
			if _, err := a.syncFromPeer(p); err != nil {
				log.Printf("[kwafd] 拉取联防节点 %s 封禁列表失败: %v", p.URL, err)
			}
		}
	}
}

func (a *App) handleClusterAdmin(w http.ResponseWriter, r *http.Request) {
	cfg := a.getConfig()
	adv := a.getAdv()
	switch {
	case r.URL.Path == "/api/cluster/status" && r.Method == "GET":
		st := adv.cluster.Status(cfg)
		peers := make([]map[string]interface{}, 0, len(cfg.Advanced.ClusterPeers))
		for _, p := range cfg.Advanced.ClusterPeers {
			pm := map[string]interface{}{
				"name": p.Name, "url": p.URL, "enable": p.Enable, "has_token": p.Token != "",
			}
			peers = append(peers, pm)
		}
		st["peers"] = peers
		st["node_name"] = cfg.Advanced.ClusterNodeName
		st["token_set"] = cfg.Advanced.ClusterToken != ""
		st["node_url_hint"] = "http://<本机IP>:" + strings.Split(cfg.Advanced.ClusterListen, ":")[len(strings.Split(cfg.Advanced.ClusterListen, ":"))-1]
		fedCnt := 0
		for _, b := range a.bans.List() {
			if b.Type == "federation" {
				fedCnt++
			}
		}
		st["federation_bans"] = fedCnt
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "cluster": st})

	case r.URL.Path == "/api/cluster/settings" && r.Method == "POST":
		var req struct {
			Enabled  bool   `json:"enabled"`
			Listen   string `json:"listen"`
			Token    string `json:"token"`
			NodeName string `json:"node_name"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		next := cloneConfig(cfg)
		next.Advanced.ClusterEnabled = req.Enabled
		if req.Listen != "" {
			next.Advanced.ClusterListen = req.Listen
		}
		if req.Token != "" {
			next.Advanced.ClusterToken = req.Token
		}
		if req.Enabled && len(next.Advanced.ClusterToken) < 8 {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "开启集群联防需设置至少 8 位的共享密钥"})
			return
		}
		if req.NodeName != "" {
			next.Advanced.ClusterNodeName = req.NodeName
		}
		if _, err := a.applyNewConfigWithRollout(next, "更新集群联防设置"); err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "msg": "集群设置已保存"})

	case r.URL.Path == "/api/cluster/peers" && r.Method == "POST":
		var req struct {
			Action string      `json:"action"` // add / delete
			Peer   ClusterPeer `json:"peer"`
			URL    string      `json:"url"`
		}
		if err := readBodyJSON(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		next := cloneConfig(cfg)
		if req.Action == "delete" {
			target := strings.TrimRight(req.URL, "/")
			out := next.Advanced.ClusterPeers[:0]
			for _, p := range next.Advanced.ClusterPeers {
				if p.URL != target {
					out = append(out, p)
				}
			}
			next.Advanced.ClusterPeers = out
		} else {
			req.Peer.URL = strings.TrimRight(strings.TrimSpace(req.Peer.URL), "/")
			if req.Peer.URL == "" {
				jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": "节点地址不能为空"})
				return
			}
			if req.Peer.Token == "" {
				req.Peer.Token = next.Advanced.ClusterToken
			}
			if req.Peer.Enable == false && req.Action != "add_disabled" {
				// 前端默认传 enable=true；显式传 false 时尊重
			}
			updated := false
			for i := range next.Advanced.ClusterPeers {
				if next.Advanced.ClusterPeers[i].URL == req.Peer.URL {
					oldEnable := next.Advanced.ClusterPeers[i].Enable
					next.Advanced.ClusterPeers[i] = req.Peer
					_ = oldEnable
					updated = true
					break
				}
			}
			if !updated {
				next.Advanced.ClusterPeers = append(next.Advanced.ClusterPeers, req.Peer)
			}
		}
		if _, err := a.applyNewConfigWithRollout(next, "更新集群节点列表"); err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "msg": "节点列表已更新"})

	case r.URL.Path == "/api/cluster/ping" && r.Method == "POST":
		var req struct {
			URL   string `json:"url"`
			Token string `json:"token"`
		}
		if err := readBodyJSON(r, &req); err != nil || req.URL == "" {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "缺少节点 URL"})
			return
		}
		out, err := a.callClusterPeer(req.URL, req.Token, "GET", "/fed/ping", nil)
		if err != nil {
			jsonResponse(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "remote": out})

	case r.URL.Path == "/api/cluster/sync" && r.Method == "POST":
		results := []map[string]interface{}{}
		total := 0
		for _, p := range cfg.Advanced.ClusterPeers {
			if !p.Enable {
				continue
			}
			n, err := a.syncFromPeer(p)
			m := map[string]interface{}{"url": p.URL, "name": p.Name, "imported": n}
			if err != nil {
				m["error"] = err.Error()
				m["ok"] = false
			} else {
				m["ok"] = true
				total += n
			}
			results = append(results, m)
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "total_imported": total, "results": results})

	case r.URL.Path == "/api/cluster/broadcast" && r.Method == "POST":
		var req struct {
			Type   string `json:"type"` // ban / unban / patch
			IP     string `json:"ip"`
			Sec    int    `json:"sec"`
			Reason string `json:"reason"`
			Name   string `json:"name"`
			Rule   string `json:"rule"`
		}
		if err := readBodyJSON(r, &req); err != nil || req.Type == "" {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "缺少广播类型"})
			return
		}
		// 先在本机执行（通过本地回环请求逻辑等价处理）
		if req.Type == "ban" && net.ParseIP(req.IP) != nil && !a.isWhitelisted(req.IP) {
			sec := req.Sec
			if sec <= 0 {
				sec = 3600
			}
			a.bans.Add(req.IP, sec, "[母站下发] "+req.Reason, "federation")
		} else if req.Type == "unban" {
			a.bans.Remove(req.IP)
		}
		results := []map[string]interface{}{}
		for _, p := range cfg.Advanced.ClusterPeers {
			if !p.Enable {
				continue
			}
			if req.Type == "patch" {
				out, err := a.callClusterPeer(p.URL, p.Token, "POST", "/fed/receive", req)
				m := map[string]interface{}{"url": p.URL, "ok": err == nil}
				if err != nil {
					m["error"] = err.Error()
				} else if r, ok := out["error"].(string); ok && r != "" {
					m["error"] = r
				}
				results = append(results, m)
			} else {
				out, err := a.callClusterPeer(p.URL, p.Token, "POST", "/fed/receive", req)
				m := map[string]interface{}{"url": p.URL, "ok": err == nil}
				if err != nil {
					m["error"] = err.Error()
				} else if r, ok := out["error"].(string); ok && r != "" {
					m["error"] = r
				}
				results = append(results, m)
			}
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "results": results})
	default:
		jsonResponse(w, 404, map[string]interface{}{"ok": false, "error": "not found"})
	}
}

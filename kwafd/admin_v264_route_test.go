package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestV264AdminRoutingSingleJSON 回归验证 v26.4.0 新增接口经由 handleAdmin 全链路分发时：
// 1) 不落入默认 404 二次写入（响应体必须是单个合法 JSON 文档，json.Unmarshal 不容忍 Extra data）；
// 2) /api/cluster/overview 与 push_policy 不被旧 /api/cluster/ 前缀路由截走。
func TestV264AdminRoutingSingleJSON(t *testing.T) {
	a := newOpenPolicyTestApp(t)

	getCases := []struct {
		path   string
		wantOK bool
	}{
		{"/api/exceptions", true},
		{"/api/fp_samples", true},
		{"/api/shadow/status", true},
		{"/api/metrics/latency?hours=1", true},
		{"/api/mirror/report", true},
		{"/api/techstack", true},
		{"/api/cluster/overview", true},
	}
	for _, tc := range getCases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		a.handleAdmin(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, body=%s", tc.path, rec.Code, rec.Body.String())
		}
		var res map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatalf("GET %s returned non-single JSON (%v): %q", tc.path, err, rec.Body.String())
		}
		if tc.wantOK {
			if ok, _ := res["ok"].(bool); !ok {
				t.Fatalf("GET %s expected ok:true, got %s", tc.path, rec.Body.String())
			}
		}
	}

	// Prometheus 文本端点不得拼接错误 JSON
	pmRec := httptest.NewRecorder()
	a.handleAdmin(pmRec, httptest.NewRequest(http.MethodGet, "/api/metrics/prometheus", nil))
	if !strings.Contains(pmRec.Body.String(), "kwaf_requests_total") || strings.Contains(pmRec.Body.String(), "接口不存在") {
		t.Fatalf("prometheus endpoint polluted: %s", pmRec.Body.String())
	}

	// push_policy 必须到达 master 处理器而不是旧 cluster 404
	ppRec := httptest.NewRecorder()
	a.handleAdmin(ppRec, httptest.NewRequest(http.MethodPost, "/api/cluster/push_policy", bytes.NewReader([]byte(`{"push_exceptions":false}`))))
	if strings.Contains(ppRec.Body.String(), `"not found"`) || strings.Contains(ppRec.Body.String(), "接口不存在") {
		t.Fatalf("push_policy was swallowed by wrong route: status=%d body=%s", ppRec.Code, ppRec.Body.String())
	}
	var ppRes map[string]interface{}
	if err := json.Unmarshal(ppRec.Body.Bytes(), &ppRes); err != nil {
		t.Fatalf("push_policy returned invalid single JSON: %v body=%q", err, ppRec.Body.String())
	}
}

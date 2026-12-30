package main

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// 规则更新前正常流量回放预检：
// 在切换规则引擎之前，用近期真实放行的业务流量在候选规则盒与当前线上规则盒中对比回放，
// 若候选规则把大量原本正常访问的业务请求判为拦截（超过阈值比例），拒绝切换，避免一次规则更新误伤全站。

func (a *App) recordPrecheck(rep map[string]interface{}) {
	adv := a.getAdv()
	adv.precheckMu.Lock()
	adv.lastPrecheck = rep
	adv.precheckMu.Unlock()
}

func (a *App) getLastPrecheck() map[string]interface{} {
	adv := a.getAdv()
	adv.precheckMu.RLock()
	defer adv.precheckMu.RUnlock()
	if adv.lastPrecheck == nil {
		return map[string]interface{}{}
	}
	out := make(map[string]interface{}, len(adv.lastPrecheck))
	for k, v := range adv.lastPrecheck {
		out[k] = v
	}
	return out
}

// runNormalTrafficPrecheck 对候选规则盒执行回放预检并返回报告（不修改线上引擎）
func runNormalTrafficPrecheck(a *App, candBox *wafBox, thresholdPct float64, force bool) map[string]interface{} {
	if thresholdPct <= 0 || thresholdPct > 50 {
		thresholdPct = 2.0
	}
	report := map[string]interface{}{
		"time":            time.Now().Format("2006-01-02 15:04:05"),
		"passed":          true,
		"skipped":         false,
		"threshold_pct":   thresholdPct,
		"tested":          0,
		"false_positives": 0,
		"fp_rate_pct":     float64(0),
		"examples":        []string{},
		"message":         "",
	}

	if force || a.getConfig().Advanced.UpdatePrecheckDisabled {
		report["skipped"] = true
		if force {
			report["message"] = "管理员选择跳过回放预检，直接应用新规则"
		} else {
			report["message"] = "回放预检开关已关闭，本次跳过"
		}
		a.recordPrecheck(report)
		return report
	}

	samples := a.getAdv().ring.AllowedSamples()
	if len(samples) < 20 {
		report["skipped"] = true
		report["message"] = fmt.Sprintf("近期正常流量样本仅 %d 条（不足 20 条），无法可靠评估误报，本次预检放行（已生成配置快照兜底）", len(samples))
		a.recordPrecheck(report)
		return report
	}

	bodyLimit := a.getConfig().BodyLimitBytes
	if bodyLimit < 65536 {
		bodyLimit = 65536
	}
	replay := replayCandidateAgainstAllowed(candBox, a.engine.Box(), samples, bodyLimit)
	tested, _ := replay["tested"].(int)
	fpCnt, _ := replay["false_positives"].(int)
	fpRate, _ := replay["fp_rate_pct"].(float64)
	examples, _ := replay["examples"].([]string)
	if examples == nil {
		examples = []string{}
	}
	report["tested"] = tested
	report["false_positives"] = fpCnt
	report["fp_rate_pct"] = fpRate
	report["examples"] = examples

	if fpCnt > 0 && fpRate > thresholdPct {
		report["passed"] = false
		exTxt := ""
		if len(examples) > 0 {
			exTxt = "；被新规则误拦的样本示例：" + strings.Join(examples, " | ")
		}
		report["message"] = fmt.Sprintf(
			"回放预检未通过：用最近 %d 条正常业务流量测试新规则，会新增拦截 %d 条（新增误报率 %.2f%%，超过阈值 %.2f%%）%s。为保护网站正常访问已拒绝本次规则切换。",
			tested, fpCnt, fpRate, thresholdPct, exTxt)
	} else {
		report["message"] = fmt.Sprintf("回放预检通过：%d 条正常流量样本，新增误报 %d 条（%.2f%%，阈值 %.2f%%）", tested, fpCnt, fpRate, thresholdPct)
	}
	a.recordPrecheck(report)
	return report
}

// applyNewConfigPrecheck 供导入规则包/批量应用候选配置使用；force 为 true 时跳过回放预检但仍受快照保护
func (a *App) applyNewConfigPrecheck(next *Config, reason string, force bool) (map[string]interface{}, error) {
	if force {
		next.SkipPrecheckOnce = true
	}
	return a.applyNewConfigWithRollout(next, reason)
}

// runRulesReplayPrecheck 编译候选规则但不切换线上引擎，仅输出预检报告
func (a *App) runRulesReplayPrecheck(patch []VirtualPatch, hasPatch bool) map[string]interface{} {
	cfg := cloneConfig(a.getConfig())
	if hasPatch {
		cfg.VirtualPatches = patch
	}
	// CompileOnly 只编译返回新 box，不影响当前线上 Atomic box
	box, err := a.engine.CompileOnly(cfg, nil)
	if err != nil {
		rep := map[string]interface{}{
			"ok": false, "passed": false, "compile_ok": false,
			"error": "新规则编译失败，未执行回放（线上规则未受影响）：" + err.Error(),
		}
		a.recordPrecheck(rep)
		return rep
	}
	rep := runNormalTrafficPrecheck(a, box, a.getConfig().Advanced.UpdatePrecheckMaxFP, false)
	a.appendFPSampleRegression(rep, box, false)
	rep["ok"] = true
	rep["compile_ok"] = true
	return rep
}

func precheckErrorMessage(rep map[string]interface{}) error {
	msg, _ := rep["message"].(string)
	if msg == "" {
		return errors.New("规则回放预检未通过")
	}
	return errors.New(msg + " 如已人工核对确认可上线，请使用「强制应用（跳过回放预检）」或设置 skip_precheck_once=true（系统仍会自动创建配置快照保护回滚）。")
}

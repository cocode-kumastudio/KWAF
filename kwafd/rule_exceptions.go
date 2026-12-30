package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// 精准误报加白与技术栈裁剪 SecLang 生成器。
// 关键约束（已在 Coraza v3.3.0 实测验证）：
// 1) 一条规则只能包含一个 ctl 动作（同名动作按类型覆盖），因此每个规则 ID / Tag 单独一条规则；
// 2) chain 中非末级规则的 ctl 会在链节自身匹配时提前执行，必须把 ctl 放在最后一条链节上；
// 3) 带参数名的加白放在 phase:2（请求体参数解析完成后、且先于 CRS phase:2 规则执行）。

func hostMatchCondition(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return ""
	}
	if strings.HasPrefix(host, "*.") {
		suffix := strings.TrimPrefix(host, "*.")
		pat := `(?i)^([a-z0-9-]+\.)*` + regexp.QuoteMeta(suffix) + `(:[0-9]+)?$`
		return `SecRule REQUEST_HEADERS:Host "@rx ` + pat + `"`
	}
	pat := `(?i)^` + regexp.QuoteMeta(host) + `(:[0-9]+)?$`
	return `SecRule REQUEST_HEADERS:Host "@rx ` + pat + `"`
}

func buildExceptionSecLang(cfg *Config) string {
	if cfg == nil || len(cfg.RuleExceptions) == 0 {
		return ""
	}
	exs := make([]RuleException, 0, len(cfg.RuleExceptions))
	for _, ex := range cfg.RuleExceptions {
		if ex.RuleID > 0 && ex.RuleID < 1000000 {
			exs = append(exs, ex)
		}
	}
	sort.Slice(exs, func(i, j int) bool { return exs[i].ID < exs[j].ID })

	var sb strings.Builder
	sb.WriteString("\n# KWAF precise rule exceptions (Host/URI/Param scoped)\n")
	for i, ex := range exs {
		conds := []string{}
		phase := 1
		if hc := hostMatchCondition(ex.Host); hc != "" {
			conds = append(conds, hc)
		}
		if ex.URI != "" {
			conds = append(conds, `SecRule REQUEST_URI "@beginsWith `+ex.URI+`"`)
		}
		if ex.Param != "" {
			conds = append(conds, `SecRule ARGS_NAMES "@streq `+ex.Param+`"`)
			phase = 2
		}
		ruleID := 890000 + i
		ctl := fmt.Sprintf(`ctl:ruleRemoveById=%d`, ex.RuleID)
		if len(conds) == 0 {
			sb.WriteString(fmt.Sprintf("SecAction \"id:%d,phase:%d,pass,nolog,%s\"\n", ruleID, phase, ctl))
			continue
		}
		for idx, cond := range conds {
			if idx == len(conds)-1 {
				if len(conds) == 1 {
					sb.WriteString(fmt.Sprintf("%s \"id:%d,phase:%d,pass,nolog,%s\"\n", cond, ruleID, phase, ctl))
				} else {
					sb.WriteString(fmt.Sprintf("%s \"phase:%d,%s\"\n", cond, phase, ctl))
				}
			} else if idx == 0 {
				sb.WriteString(fmt.Sprintf("%s \"id:%d,phase:%d,pass,nolog,chain\"\n", cond, ruleID, phase))
			} else {
				sb.WriteString(fmt.Sprintf("%s \"phase:%d,chain\"\n", cond, phase))
			}
		}
	}
	return sb.String()
}

func buildShadowDisableSecLang(cfg *Config) string {
	if cfg == nil || !cfg.ShadowEnabled || len(cfg.ShadowRuleIDs) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("\n# KWAF shadow evaluation CRS rules (removed from blocking box, evaluated in shadow box)\n")
	for i, rid := range cfg.ShadowRuleIDs {
		if rid <= 0 || rid >= 1000000 {
			continue
		}
		sb.WriteString(fmt.Sprintf("SecAction \"id:%d,phase:1,pass,nolog,ctl:ruleRemoveById=%d\"\n", 892000+i, rid))
	}
	return sb.String()
}

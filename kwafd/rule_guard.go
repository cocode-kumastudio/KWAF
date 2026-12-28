package main

import (
	"errors"
	"strings"
)

func validateVirtualPatchRule(rule string) error {
	if len(rule) > 16384 {
		return errors.New("规则内容超过 16384 字节上限")
	}
	lines := strings.Split(rule, "\n")
	if len(lines) > 200 {
		return errors.New("规则行数超过 200 行上限")
	}
	allowed := 0
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		if !strings.HasPrefix(lower, "secrule ") && !strings.HasPrefix(lower, "secaction ") {
			fields := strings.Fields(line)
			cmd := "未知指令"
			if len(fields) > 0 {
				cmd = fields[0]
			}
			return errors.New("仅允许 SecRule 或 SecAction 指令，禁止 " + cmd)
		}
		allowed++
	}
	if allowed == 0 {
		return errors.New("规则内容为空")
	}
	return nil
}

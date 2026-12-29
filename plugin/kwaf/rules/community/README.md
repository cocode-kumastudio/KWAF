# KWAF 开源社区规则（国内 CMS 专杀补充包）

本目录规则 **Apache-2.0 完全开源、永久免费、内容 100% 明文公开**，任何人可审计、修改、分发。

- `KWAF-CN-CMS.conf`：补充 OWASP CRS 对国内常见生态覆盖不足的 10 条高精度拦截规则（规则 ID `1910001–1910010`，另含 1 条仅针对 `/xmlrpc.php` 开启原始正文采集的辅助规则 `1910011`，`nolog` 不产生告警）：
  - ThinkPHP 5.x `invokefunction`、`_method=__construct`、`Request/input`、模板文件写入 RCE
  - PHP `$GLOBALS` 数组参数覆盖（织梦 DedeCMS / PHPCMS 等）
  - WordPress `xmlrpc.php system.multicall` 暴力破解放大（含阶段 2 XML 正文核验，不误伤普通 pingback）
  - WordPress `wp-config.php` 备份文件泄露探测
  - 织梦 DedeCMS 非标准 `plupload` 上传 PHP 文件尝试（阶段 2 确认扩展名）
  - PHPUnit `eval-stdin.php` RCE（CVE-2017-9841）与数据库 SQL 导出文件泄露探测

安装插件时会自动复制到 `/www/server/kwaf/rules/custom/` 由 KWAF 引擎加载。

停用方式：把 `/www/server/kwaf/rules/custom/KWAF-CN-CMS.conf` 改名为 `.bak`（或在文件名后加 `.disabled` 并去掉 `.conf` 后缀），然后在终端执行 `kwaf restart` 或在面板任意保存一次配置触发热重载。也可以直接修改规则内容、追加自己的 SecLang `.conf` 文件到该目录。

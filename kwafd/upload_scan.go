package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"path/filepath"
	"strings"
)

type UploadVerdict struct {
	Danger bool   `json:"danger"`
	Rule   string `json:"rule"`
	Detail string `json:"detail"`
}

var dangerousUploadExts = map[string]bool{
	".php": true, ".phtml": true, ".php3": true, ".php4": true, ".php5": true, ".php7": true,
	".phar": true, ".pht": true, ".phps": true, ".shtml": true, ".asp": true, ".aspx": true,
	".asa": true, ".asax": true, ".cer": true, ".cdx": true, ".ashx": true, ".asmx": true,
	".jsp": true, ".jspx": true, ".jspf": true, ".war": true, ".cgi": true, ".pl": true,
	".py": true, ".sh": true, ".bash": true, ".exe": true, ".dll": true, ".bat": true, ".cmd": true, ".ps1": true,
}

var nonExecTextExts = map[string]bool{
	".txt": true, ".md": true, ".csv": true, ".log": true, ".ini": true, ".json": true,
}

func cleanUploadExt(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	return strings.ToLower(filepath.Ext(name))
}

func hasImageExt(ext string) bool {
	switch ext {
	case ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".ico", ".tif", ".tiff":
		return true
	}
	return false
}

func hasValidImageMagic(ext string, b []byte) bool {
	if len(b) < 4 {
		return false
	}
	switch ext {
	case ".jpg", ".jpeg":
		return b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF
	case ".png":
		return bytes.Equal(b[:8], []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A})
	case ".gif":
		return string(b[:6]) == "GIF87a" || string(b[:6]) == "GIF89a"
	case ".webp":
		return len(b) >= 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP"
	case ".bmp":
		return string(b[:2]) == "BM"
	}
	return true
}

func inspectSingleUploadFile(filename string, content []byte) *UploadVerdict {
	rawName := filename
	// 路径穿越文件名（如 ../../shell.php、..\\shell.php）
	if strings.Contains(rawName, "../") || strings.Contains(rawName, "..\\") || strings.HasPrefix(rawName, "/") {
		return &UploadVerdict{Danger: true, Rule: "upload_path_traversal", Detail: "上传文件名包含目录穿越路径: " + truncateStr(rawName, 120)}
	}
	// 去除浏览器可能的 C:\fakepath\ 前缀后做纯文件名检查
	name := strings.ReplaceAll(rawName, "\\", "/")
	name = name[strings.LastIndex(name, "/")+1:]
	lower := strings.ToLower(name)
	ext := cleanUploadExt(lower)

	if strings.Contains(lower, "\x00") || strings.Contains(lower, "%00") {
		return &UploadVerdict{Danger: true, Rule: "upload_null_byte", Detail: "上传文件名包含空字节截断符: " + truncateStr(name, 120)}
	}
	if strings.HasSuffix(name, ".") || strings.HasSuffix(lower, " ") {
		if dangerousUploadExts[ext] || strings.Contains(lower, ".php") {
			return &UploadVerdict{Danger: true, Rule: "upload_trailing_char", Detail: "可执行文件利用末尾点/空格绕过解析: " + truncateStr(name, 120)}
		}
	}

	// 双扩展与多层伪装扩展（取剥掉末尾扩展后的 inner 扩展）
	stem := strings.TrimSuffix(lower, ext)
	innerExt := filepath.Ext(stem)
	if dangerousUploadExts[ext] {
		return &UploadVerdict{Danger: true, Rule: "upload_script_ext", Detail: "禁止上传可执行脚本文件 " + ext + ": " + truncateStr(name, 120)}
	}
	if innerExt != "" && dangerousUploadExts[innerExt] {
		return &UploadVerdict{Danger: true, Rule: "upload_double_ext", Detail: "可疑双扩展名文件（含脚本后缀）: " + truncateStr(name, 120)}
	}

	// 图片扩展名：校验魔数与图片马（GIF/PNG/JPG 拼接 PHP）
	if hasImageExt(ext) {
		magicOK := hasValidImageMagic(ext, content)
		hasPHP := bytes.Contains(content, []byte("<?php")) || bytes.Contains(content, []byte("<?=")) || bytes.Contains(bytes.ToLower(content), []byte("<script language=\"php\""))
		if !magicOK {
			return &UploadVerdict{Danger: true, Rule: "upload_fake_image_magic", Detail: fmt.Sprintf("文件扩展名为 %s 但文件头魔数不符（疑似改名脚本/可执行文件）", ext)}
		}
		if hasPHP {
			return &UploadVerdict{Danger: true, Rule: "upload_polyglot_webshell", Detail: "图片文件中嵌入 PHP 代码（疑似图片马/多语言 Polyglot 文件）"}
		}
		return nil
	}

	// 非纯文本扩展中包含 PHP webshell 特征或常见后门函数组合
	if !nonExecTextExts[ext] {
		lb := bytes.ToLower(content)
		if bytes.Contains(lb, []byte("<?php")) || bytes.Contains(lb, []byte("<?=")) {
			return &UploadVerdict{Danger: true, Rule: "upload_webshell_signature", Detail: "非图片文件中检测到 PHP 代码标记（疑似脚本木马）"}
		}
		if (bytes.Contains(lb, []byte("eval(")) || bytes.Contains(lb, []byte("assert("))) &&
			(bytes.Contains(lb, []byte("$_post")) || bytes.Contains(lb, []byte("$_get")) || bytes.Contains(lb, []byte("$_request"))) {
			return &UploadVerdict{Danger: true, Rule: "upload_eval_backdoor", Detail: "检测到 eval/assert 动态执行请求参数的 Webshell 特征"}
		}
	}

	// ZIP 压缩炸弹检测（声明解压比、总解压体积）
	if ext == ".zip" || (len(content) > 4 && content[0] == 'P' && content[1] == 'K' && content[2] == 3 && content[3] == 4) {
		if zr, err := zip.NewReader(bytes.NewReader(content), int64(len(content))); err == nil {
			var totalUncomp, totalComp uint64
			for _, f := range zr.File {
				totalUncomp += f.UncompressedSize64
				totalComp += f.CompressedSize64
			}
			if totalUncomp > 512*1024*1024 {
				return &UploadVerdict{Danger: true, Rule: "zip_bomb_size", Detail: fmt.Sprintf("压缩包声明解压后总体积异常庞大（%.1f MB）", float64(totalUncomp)/1048576)}
			}
			if totalUncomp > 50*1024*1024 && totalComp > 0 && totalUncomp/totalComp > 100 {
				return &UploadVerdict{Danger: true, Rule: "zip_bomb_ratio", Detail: fmt.Sprintf("压缩包压缩比异常（%d:1，疑似 Zip Bomb）", totalUncomp/totalComp)}
			}
		}
	}
	return nil
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// ScanUploadRequest 对上传请求做深度检测；读取请求体后会完整恢复 r.Body，不影响后续 CRS 检测与回源转发
func ScanUploadRequest(r *http.Request, bodyLimit int64) *UploadVerdict {
	if r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch {
		return nil
	}
	ct := r.Header.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil {
		return nil
	}
	if mediaType != "multipart/form-data" {
		return nil
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil
	}
	limit := bodyLimit
	if limit < 16*1024*1024 {
		limit = 16 * 1024 * 1024
	}
	if r.Body == nil {
		return nil
	}
	var buf []byte
	var readErr error
	if getRequestBodyCache(r) != nil {
		buf, _, readErr = ensureBodyPrefix(r, limit)
	} else {
		origBody := r.Body
		buf, readErr = io.ReadAll(io.LimitReader(origBody, limit))
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(buf), origBody))
	}
	if readErr != nil || len(buf) == 0 {
		return nil
	}

	mr := multipart.NewReader(bytes.NewReader(buf), boundary)
	for i := 0; i < 200; i++ {
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		fn := part.FileName()
		if fn == "" {
			part.Close()
			continue
		}
		// 文件内容上限 32MB 采样（防内存膨胀）
		content, err := io.ReadAll(io.LimitReader(part, 32*1024*1024))
		part.Close()
		if err != nil {
			continue
		}
		if v := inspectSingleUploadFile(fn, content); v != nil {
			return v
		}
	}
	return nil
}

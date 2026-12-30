package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync"
)

// requestBodyCache 通过 TeeReader 保证：bc.buf 永远等于原始请求流前 len(bc.buf) 个字节。
// 多个模块（上传扫描、CRS、参数画像、流量环）共享前缀缓存，避免重复从网络流读取与多次大内存分配。
type requestBodyCache struct {
	mu  sync.Mutex
	buf []byte
	src io.Reader // TeeReader(origBody, bc)，任何从 src 读出的字节都会自动追加进 buf
	eof bool
}

type cacheBufWriter struct{ bc *requestBodyCache }

func (w cacheBufWriter) Write(p []byte) (int, error) {
	w.bc.buf = append(w.bc.buf, p...)
	return len(p), nil
}

type bodyCacheCtxKey struct{}

func withRequestBodyCache(r *http.Request) *http.Request {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return r
	}
	if v, ok := r.Context().Value(bodyCacheCtxKey{}).(*requestBodyCache); ok && v != nil {
		return r
	}
	bc := &requestBodyCache{}
	bc.src = io.TeeReader(r.Body, cacheBufWriter{bc})
	return r.WithContext(context.WithValue(r.Context(), bodyCacheCtxKey{}, bc))
}

func getRequestBodyCache(r *http.Request) *requestBodyCache {
	if r == nil {
		return nil
	}
	bc, _ := r.Context().Value(bodyCacheCtxKey{}).(*requestBodyCache)
	return bc
}

// ensureBodyPrefix 确保已从原始流读取至少 max 字节（或 EOF），返回最多 max 字节的前缀与是否已到流末尾（完整）。
func ensureBodyPrefix(r *http.Request, max int64) ([]byte, bool, error) {
	if max <= 0 {
		max = 1048576
	}
	bc := getRequestBodyCache(r)
	if bc == nil {
		if r.Body == nil || r.Body == http.NoBody {
			return nil, true, nil
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, max+1))
		truncated := int64(len(b)) > max
		if truncated {
			b = b[:max]
		}
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(b), r.Body))
		return b, !truncated, err
	}

	bc.mu.Lock()
	defer bc.mu.Unlock()
	// 多探 1 字节判断截断；对 ContentLength 已知的请求无需多探
	target := max
	if r.ContentLength < 0 {
		target = max + 1
	}
	chunk := make([]byte, 32*1024)
	for !bc.eof && int64(len(bc.buf)) < target {
		rem := target - int64(len(bc.buf))
		if rem > int64(len(chunk)) {
			rem = int64(len(chunk))
		}
		n, err := bc.src.Read(chunk[:rem])
		if n > 0 {
			// 注意：bc.src 是 TeeReader，读取时已自动把字节写入 bc.buf
		}
		if err == io.EOF {
			bc.eof = true
			break
		}
		if err != nil {
			return bc.buf[:minInt64(int64(len(bc.buf)), max)], false, err
		}
		if n == 0 {
			break
		}
	}
	outLen := int64(len(bc.buf))
	if outLen > max {
		outLen = max
	}
	// bc.buf 已落盘的前缀永不修改，后续 append 只写 len 之后的位置，可直接只读引用避免一次拷贝
	out := bc.buf[:outLen]
	complete := bc.eof || (r.ContentLength >= 0 && int64(len(bc.buf)) >= r.ContentLength)
	return out, complete, nil
}

// resetBodyFromCache 在检测完成、即将回源前调用，把 r.Body 恢复为完整未消费的流（前缀缓存 + 剩余原始流）。
func resetBodyFromCache(r *http.Request) {
	bc := getRequestBodyCache(r)
	if bc == nil {
		return
	}
	bc.mu.Lock()
	defer bc.mu.Unlock()
	prefixLen := len(bc.buf)
	rest := bc.src
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(bc.buf[:prefixLen]), &bodyTailReader{bc: bc, rest: rest}))
}

type bodyTailReader struct {
	bc   *requestBodyCache
	rest io.Reader
}

func (t *bodyTailReader) Read(p []byte) (int, error) {
	t.bc.mu.Lock()
	defer t.bc.mu.Unlock()
	return t.rest.Read(p)
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

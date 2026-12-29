package main

import (
	"strings"
	"testing"
)

func TestRewriteVhostContent(t *testing.T) {
	in := `server {
    listen 80 default_server;
    listen [::]:80;
    server_name example.com www.example.com;
    root /www/wwwroot/example;
}
server {
    listen 443 ssl http2;
    listen 80;
    server_name secure.example.com;
    ssl_certificate /www/server/panel/vhost/cert/secure/fullchain.pem;
    ssl_certificate_key /www/server/panel/vhost/cert/secure/privkey.pem;
}
server {
    listen 8080;
    server_name custom.example.com;
}
`
	out, changed := rewriteVhostContent(in, 18080, 18443)
	if !changed {
		t.Fatal("expected changed=true")
	}
	if strings.Count(out, "listen 127.0.0.1:18080;") != 2 {
		t.Fatalf("expected 2 deduped 18080 listeners, got:\n%s", out)
	}
	if strings.Count(out, "listen 127.0.0.1:18443 ssl;") != 1 {
		t.Fatalf("expected 1 18443 ssl listener, got:\n%s", out)
	}
	if strings.Contains(out, "default_server") {
		t.Fatalf("default_server leaked:\n%s", out)
	}
	if !strings.Contains(out, "listen 8080;") {
		t.Fatalf("custom port 8080 was altered:\n%s", out)
	}
	out2, changed2 := rewriteVhostContent(out, 18080, 18443)
	if changed2 || out2 != out {
		t.Fatalf("rewrite not idempotent:\n%s", out2)
	}
}

func TestRewriteVhostContentBTMultilineBrace(t *testing.T) {
	in := `server
{
    listen 80;
    server_name kwaf.cherry3.cn;
    location ~* (\.env|\.git) {
        if ($uri ~ "^/\.env") { return 403; }
        return 404;
    }
}
server {
    listen 80;
    server_name second.example.com;
    listen 443 ssl;
}
`
	out, changed := rewriteVhostContent(in, 18080, 18443)
	if !changed {
		t.Fatal("expected changed=true for Baota multiline brace style")
	}
	if !strings.Contains(out, "listen 127.0.0.1:18080;") || strings.Contains(out, "\n    listen 80;") {
		t.Fatalf("listen 80 not rewritten:\n%s", out)
	}
	if !strings.Contains(out, "listen 127.0.0.1:18443 ssl;") {
		t.Fatalf("listen 443 ssl not rewritten:\n%s", out)
	}
	if !strings.Contains(out, "if ($uri ~ \"^/\\.env\") { return 403; }") {
		t.Fatalf("nested block body damaged:\n%s", out)
	}
	out2, changed2 := rewriteVhostContent(out, 18080, 18443)
	if changed2 || out2 != out {
		t.Fatalf("not idempotent:\n%s", out2)
	}
}

func TestParseVhostMeta(t *testing.T) {
	domains, cert, key := parseVhostMeta(`server {
    server_name "Example.COM" alias.test;
    ssl_certificate /tmp/a.pem;
    ssl_certificate_key /tmp/b.key;
}`)
	if len(domains) != 2 || domains[0] != "example.com" {
		t.Fatalf("domains parse mismatch: %v", domains)
	}
	if cert != "/tmp/a.pem" || key != "/tmp/b.key" {
		t.Fatalf("cert/key mismatch: %s %s", cert, key)
	}
}

func TestRewriteVhostBTForceHTTPSPortRule(t *testing.T) {
	in := `server {
    listen 80;
    listen 443 ssl;
    server_name kuma2.cn;
    #HTTP_TO_HTTPS_START
    set $isRedcert 1;
    if ($server_port != 443) {
        set $isRedcert 2;
    }
    #HTTP_TO_HTTPS_END
    location / {
        proxy_pass http://127.0.0.1:9000;
        proxy_set_header Host $host:$server_port;
    }
    # if ($server_port != 443) { comment must stay }
}`
	out, changed := rewriteVhostContent(in, 18080, 18443)
	if !changed {
		t.Fatal("expected changed")
	}
	if !strings.Contains(out, "if ($scheme != https) {") {
		t.Fatalf("force https rule not rewritten:/n%s", out)
	}
	if !strings.Contains(out, "proxy_set_header Host $host;") {
		t.Fatalf("Host header with internal port not normalized:/n%s", out)
	}
	if !strings.Contains(out, "# if ($server_port != 443) { comment must stay }") {
		t.Fatalf("comment altered:/n%s", out)
	}
	out2, changed2 := rewriteVhostContent(out, 18080, 18443)
	if changed2 || out2 != out {
		t.Fatalf("not idempotent:/n%s", out2)
	}
}

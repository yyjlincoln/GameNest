// HTTPS is terminated by the trusted ingress. Only this service publishes a port.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const cookie = "__Host-gamenest"
const lifetime = 24 * time.Hour
const page = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Enter GameNest</title><style>
*{box-sizing:border-box}body{margin:0;display:grid;place-items:center;min-height:100svh;background:#10243a;color:#f7fafc;font:17px system-ui}
form{width:min(90vw,24rem);padding:2rem;border-radius:22px;background:#193651}
h1{margin:0 0 1.5rem;letter-spacing:-1px}input,button{display:block;width:100%;font:inherit;padding:.8em;border:0;border-radius:10px;margin-top:.6em}button{font-weight:bold;cursor:pointer;background:#71ebc3;color:#10243a;margin-top:1.2em}
</style><form method="post"><h1>GameNest</h1><label>Site secret<input type="password" name="secret" required autofocus autocomplete="current-password"></label><button>Enter lobby</button>`

func main() {
	origin := os.Getenv("PUBLIC_ORIGIN")
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || origin != "https://"+u.Host {
		log.Fatal("PUBLIC_ORIGIN must be an HTTPS origin")
	}
	b, err := os.ReadFile("/run/secrets/site_digest")
	if err != nil {
		log.Fatal(err)
	}
	digest, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(digest) != 32 {
		log.Fatal("invalid site digest")
	}
	target, _ := url.Parse("http://game:3000")
	proxy := &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(target)
		p.Out.Host = u.Host
		p.Out.Header.Set("X-Forwarded-Proto", "https")
	}, ModifyResponse: func(r *http.Response) error {
		r.Header.Del("Set-Cookie")
		r.Header.Del("Cache-Control")
		return nil
	}}
	var mu sync.Mutex
	sessions := map[string]time.Time{}
	// A global budget avoids trusting forwarded IP headers. Use a random secret.
	attempts := 0
	window := time.Now()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "private, no-store")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'; default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' wss://"+u.Host+"; media-src 'self' blob: data:; worker-src 'self' blob:")
		ws := strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
		if r.Host != u.Host || !strings.HasPrefix(r.RequestURI, "/") || strings.HasPrefix(r.RequestURI, "//") || strings.Contains(r.RequestURI, "\\") || ((ws || r.Method == "POST") && r.Header.Get("Origin") != origin) {
			w.WriteHeader(403)
			return
		}
		if r.Method == "POST" {
			if ws || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
				w.WriteHeader(400)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1024)
			if r.ParseForm() != nil {
				w.WriteHeader(400)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			now := time.Now()
			if now.Sub(window) >= time.Minute {
				window = now
				attempts = 0
			}
			if attempts >= 30 {
				w.WriteHeader(429)
				io.WriteString(w, "Too many attempts. Try again in one minute.")
				return
			}
			sum := sha256.Sum256([]byte(r.PostForm.Get("secret")))
			if subtle.ConstantTimeCompare(sum[:], digest) != 1 {
				attempts++
				h.Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(401)
				io.WriteString(w, page+"<p>Incorrect secret. Try again.</p></form>")
				return
			}
			for k, end := range sessions {
				if !end.After(now) {
					delete(sessions, k)
				}
			}
			if len(sessions) >= 4096 {
				w.WriteHeader(503)
				return
			}
			var token [32]byte
			rand.Read(token[:])
			id := hex.EncodeToString(token[:])
			sessions[id] = now.Add(lifetime)
			http.SetCookie(w, &http.Cookie{Name: cookie, Value: id, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(lifetime.Seconds())})
			h.Set("Location", origin+r.RequestURI)
			w.WriteHeader(303)
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			w.WriteHeader(405)
			return
		}
		c, err := r.Cookie(cookie)
		allowed := false
		if err == nil {
			mu.Lock()
			allowed = time.Now().Before(sessions[c.Value])
			mu.Unlock()
		}
		if !allowed {
			if ws {
				w.WriteHeader(401)
				return
			}
			h.Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(401)
			io.WriteString(w, page+"</form>")
			return
		}
		// Send only game protocol headers. Never forward ingress credentials or cookies.
		headers := make(http.Header)
		for _, key := range []string{"Accept", "Accept-Encoding", "Accept-Language", "Range", "If-Range", "If-None-Match", "If-Modified-Since"} {
			headers[key] = r.Header.Values(key)
		}
		if ws {
			headers.Set("Connection", "Upgrade")
			headers.Set("Upgrade", "websocket")
			for _, key := range []string{"Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions", "Origin"} {
				headers[key] = r.Header.Values(key)
			}
		}
		r.Header = headers
		proxy.ServeHTTP(w, r)
	})
	srv := http.Server{Addr: ":8080", Handler: handler, ReadTimeout: 10 * time.Second, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768}
	log.Fatal(srv.ListenAndServe())
}

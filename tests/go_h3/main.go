// Yerel HTTP/3 test sunucusu: Go'nun kendi QUIC ve HTTP/3 yığını (GOROOT/src/vendor).
// Kullanım: h3srv [-retry] [-hrr] [-streams N] [-window N] [-altsvc] cert.pem key.pem
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/h3srv"
	"golang.org/x/net/quic"
)

var conns atomic.Int64
var lastHello atomic.Value

var altSvc string

func handler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	num := func(name string) int { n, _ := strconv.Atoi(q.Get(name)); return n }
	w.Header().Set("x-proto", r.Proto)
	if altSvc != "" {
		w.Header().Set("alt-svc", altSvc)
	}
	if ms := num("sleep"); ms > 0 {
		select {
		case <-time.After(time.Duration(ms) * time.Millisecond):
		case <-r.Context().Done():
			return
		}
	}
	switch r.URL.Path {
	case "/bytes":
		n := num("n")
		if q.Get("length") != "0" {
			w.Header().Set("content-length", strconv.Itoa(n))
		}
		chunk := make([]byte, 65536)
		for i := range chunk {
			chunk[i] = byte(i % 251)
		}
		for n > 0 {
			k := min(n, len(chunk))
			if _, err := w.Write(chunk[:k]); err != nil {
				return
			}
			n -= k
		}
	case "/stream":
		for i := range num("n") {
			fmt.Fprintf(w, "%d\n", i)
			w.(http.Flusher).Flush()
			time.Sleep(20 * time.Millisecond)
		}
	case "/headers":
		for i := range num("n") {
			w.Header().Add(fmt.Sprintf("x-h%d", i), strings.Repeat("v", num("size")))
		}
	case "/status":
		w.WriteHeader(num("code"))
	case "/short":
		w.Header().Set("content-length", "1000")
		w.Write([]byte("half"))
	default:
		body, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(body)
		json.NewEncoder(w).Encode(map[string]any{
			"method": r.Method, "path": r.URL.RequestURI(), "host": r.Host, "proto": r.Proto,
			"length": len(body), "sha256": hex.EncodeToString(sum[:]), "headers": r.Header,
			"conns": conns.Load(), "hello": lastHello.Load(),
		})
	}
}

func main() {
	retry := flag.Bool("retry", false, "")
	hrr := flag.Bool("hrr", false, "")
	streams := flag.Int64("streams", 0, "")
	alt := flag.Bool("altsvc", false, "")
	window := flag.Int64("window", 0, "")
	flag.Parse()
	cert, err := tls.LoadX509KeyPair(flag.Arg(0), flag.Arg(1))
	if err != nil {
		panic(err)
	}
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if *hrr {
		config.CurvePreferences = []tls.CurveID{tls.CurveP256}
	}
	config.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		conns.Add(1)
		lastHello.Store(map[string]any{"sni": h.ServerName, "extensions": h.Extensions, "alpn": h.SupportedProtos})
		return nil, nil
	}
	qc := &quic.Config{RequireAddressValidation: *retry, MaxBidiRemoteStreams: *streams,
		MaxStreamReadBufferSize: *window, MaxConnReadBufferSize: *window}
	copy(qc.StatelessResetKey[:], "durumsuz sifirlama test anahtari")
	// Aynı numarada TCP (h2, h1.1) ve UDP (h3).
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	addr := tcp.Addr().String()
	port := addr[strings.LastIndex(addr, ":")+1:]
	if *alt {
		altSvc = fmt.Sprintf(`h3=":%s"; ma=60`, port)
	}
	h3 := &http.Server{Addr: addr, Handler: http.HandlerFunc(handler), TLSConfig: config.Clone()}
	h3.Protocols = new(http.Protocols)
	h3srv.Enable(h3, qc)
	go func() {
		if err := h3.ListenAndServeTLS(flag.Arg(0), flag.Arg(1)); err != nil {
			panic(err)
		}
	}()
	<-h3srv.Ready
	h2 := &http.Server{Handler: http.HandlerFunc(handler), TLSConfig: config.Clone()}
	go h2.ServeTLS(tcp, flag.Arg(0), flag.Arg(1))
	fmt.Println(port)
	// Komutlar: "quit" düzgün kapanış (GOAWAY). Girdi kapanınca süreç biter.
	buf := make([]byte, 16)
	for {
		n, err := os.Stdin.Read(buf)
		if err != nil {
			return
		}
		if strings.HasPrefix(string(buf[:n]), "quit") {
			// HTTP/3 kapanışı arka planda sürer; bağlam bu yüzden iptal edilmez.
			ctx, _ := context.WithTimeout(context.Background(), 5*time.Second)
			h3.Shutdown(ctx)
			fmt.Println("down")
		}
	}
}

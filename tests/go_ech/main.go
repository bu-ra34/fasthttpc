// ECH sunucusu (Go standart kütüphanesi): fasthttpc'nin ECH'sini bağımsız bir
// uygulamaya karşı denemek için. Dinlediği portu stdout'a yazar.
package main

import (
	"crypto/ecdh"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
)

func main() {
	key := flag.String("key", "", "X25519 özel anahtarı (hex)")
	config := flag.String("config", "", "ECHConfig (hex)")
	retry := flag.Bool("retry", true, "reddederken retry_configs gönder")
	p256 := flag.Bool("p256", false, "yalnız P-256: HelloRetryRequest'e zorlar")
	tls12 := flag.Bool("tls12", false, "en çok TLS 1.2")
	clientCA := flag.String("clientca", "", "istemci sertifikası iste")
	flag.Parse()
	c := &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	for _, dir := range flag.Args() {
		pair, err := tls.LoadX509KeyPair(dir+"/cert.pem", dir+"/key.pem")
		if err != nil {
			log.Fatal(err)
		}
		c.Certificates = append(c.Certificates, pair)
	}
	if *key != "" {
		k, _ := hex.DecodeString(*key)
		if _, err := ecdh.X25519().NewPrivateKey(k); err != nil {
			log.Fatal(err)
		}
		cfg, _ := hex.DecodeString(*config)
		c.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{{Config: cfg, PrivateKey: k, SendAsRetry: *retry}}
	}
	if *p256 {
		c.CurvePreferences = []tls.CurveID{tls.CurveP256}
	}
	if *tls12 {
		c.MaxVersion = tls.VersionTLS12
	}
	if *clientCA != "" {
		b, _ := os.ReadFile(*clientCA)
		block, _ := pem.Decode(b)
		ca, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			log.Fatal(err)
		}
		c.ClientCAs = x509.NewCertPool()
		c.ClientCAs.AddCert(ca)
		c.ClientAuth = tls.VerifyClientCertIfGiven
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(ln.Addr().(*net.TCPAddr).Port)
	srv := &http.Server{TLSConfig: c, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"sni": r.TLS.ServerName, "ech": r.TLS.ECHAccepted, "proto": r.Proto,
			"curve": r.TLS.CurveID.String(), "hrr": r.TLS.HelloRetryRequest,
			"client_cert": len(r.TLS.PeerCertificates) > 0,
		})
	})}
	log.Fatal(srv.ServeTLS(ln, "", ""))
}

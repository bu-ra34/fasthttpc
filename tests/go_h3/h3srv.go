//go:build h3srv

// Go'nun net/http için yazdığı HTTP/3 sunucusunu dışarı açar (golang.org/x/net/internal/http3
// yalnızca golang.org/x/net altından içe aktarılabilir).
package h3srv

import (
	"net/http"
	_ "unsafe" // linkname

	"golang.org/x/net/internal/http3"
	"golang.org/x/net/quic"
)

//go:linkname protocolSetHTTP3 golang.org/x/net/internal/http3_test.protocolSetHTTP3
func protocolSetHTTP3(p *http.Protocols)

var Ready = make(chan struct{})

func Enable(s *http.Server, config *quic.Config) {
	protocolSetHTTP3(s.Protocols)
	http3.RegisterServer(s, http3.ServerOpts{QUICConfig: config,
		ListenQUIC: func(addr string, c *quic.Config) (*quic.Endpoint, error) {
			e, err := quic.Listen("udp", addr, c)
			close(Ready)
			return e, err
		}})
}

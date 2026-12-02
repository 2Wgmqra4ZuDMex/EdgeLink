package tunnel

import (
	"context"
	"crypto/tls"
	"net"
	"strings"

	utls "github.com/refraction-networking/utls"
)

// newChromeUTLSNetDialTLSContext returns a websocket.Dialer.NetDialTLSContext
// function using uTLS HelloChrome_Auto while forcing HTTP/1.1 ALPN so WebSocket
// upgrades succeed cleanly behind HTTP/2-capable reverse proxies such as Nginx.
func newChromeUTLSNetDialTLSContext(
	sni string,
	insecure bool,
	baseTLS *tls.Config,
	baseNetDial func(ctx context.Context, network, addr string) (net.Conn, error),
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if baseNetDial == nil {
		d := &net.Dialer{Timeout: defaultDialTimeout}
		baseNetDial = d.DialContext
	}
	var baseClone *tls.Config
	if baseTLS != nil {
		baseClone = baseTLS.Clone()
	}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		rawConn, err := baseNetDial(ctx, network, addr)
		if err != nil {
			return nil, err
		}

		serverName := strings.TrimSpace(sni)
		if serverName == "" && baseClone != nil {
			serverName = strings.TrimSpace(baseClone.ServerName)
		}
		if serverName == "" {
			if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
				serverName = host
			}
		}

		cfg := &utls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: insecure,
			NextProtos:         []string{"http/1.1"},
		}
		if baseClone != nil {
			cfg.RootCAs = baseClone.RootCAs
			cfg.ClientCAs = baseClone.ClientCAs
			cfg.MinVersion = baseClone.MinVersion
			cfg.MaxVersion = baseClone.MaxVersion
			if len(baseClone.Certificates) > 0 {
				cfg.Certificates = make([]utls.Certificate, len(baseClone.Certificates))
				for i, cert := range baseClone.Certificates {
					cfg.Certificates[i] = utls.Certificate{
						Certificate: cert.Certificate,
						PrivateKey:  cert.PrivateKey,
						Leaf:        cert.Leaf,
					}
				}
			}
		}

		spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		replacedALPN := false
		for _, ext := range spec.Extensions {
			if alpn, ok := ext.(*utls.ALPNExtension); ok {
				alpn.AlpnProtocols = []string{"http/1.1"}
				replacedALPN = true
			}
		}
		if !replacedALPN {
			spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{
				AlpnProtocols: []string{"http/1.1"},
			})
		}

		uConn := utls.UClient(rawConn, cfg, utls.HelloCustom)
		if err := uConn.ApplyPreset(&spec); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		if err := uConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		return uConn, nil
	}
}

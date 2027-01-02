//go:build windows

package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"

	"golang.org/x/net/proxy"
)

type queryRemotePeer func(conn net.Conn) (string, error)

// TransparentProxy represents a transparent proxy server.
type TransparentProxy struct {
	port uint16

	socksEndpoint string
	socksUsername string
	socksPassword string
	listener      net.Listener

	queryRemotePeer queryRemotePeer
}

// NewTransparentProxy creates a new instance of TransparentProxy.
// a transparent proxy that forwards traffic to a remote host via SOCKS5 proxy.
func NewTransparentProxy(localProxyPort uint16, socksEndpoint string, socksUsername, socksPassword string, queryRemotePeer queryRemotePeer) *TransparentProxy {
	return &TransparentProxy{
		port: localProxyPort,

		socksEndpoint:   socksEndpoint,
		socksUsername:   socksUsername,
		socksPassword:   socksPassword,
		queryRemotePeer: queryRemotePeer,
	}
}

// Listen opens the local port of the proxy. GetLocalProxyPort returns it from then on.
func (tp *TransparentProxy) Listen() error {
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", tp.port))
	if err != nil {
		return fmt.Errorf("failed to start listener: %v", err)
	}
	tp.listener = listener

	log.Printf("Transparent proxy listening on %s", listener.Addr().String())
	return nil
}

// Serve accepts connections until Stop is called. It returns an error if it ends for another reason.
func (tp *TransparentProxy) Serve() error {
	for {
		conn, err := tp.listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("failed to accept connection: %v", err)
		}

		go tp.handleConnection(conn)
	}
}

// GetLocalProxyPort returns the local proxy port.
func (tp *TransparentProxy) GetLocalProxyPort() uint16 {
	if tp.listener == nil {
		return 0
	}
	addr := tp.listener.Addr().(*net.TCPAddr)
	return uint16(addr.Port)
}

// handleConnection handles a new client connection that is redirected.
func (tp *TransparentProxy) handleConnection(clientConn net.Conn) {
	defer clientConn.Close()

	// Extract the original destination address from the connection
	dst, err := tp.queryRemotePeer(clientConn)
	if err != nil {
		log.Printf("failed to connect to remote host: %v", err)
		return
	}

	var remoteConn net.Conn
	remoteConn, err = tp.connectViaSocks5(dst)
	if err != nil {
		log.Printf("failed to connect to remote host: %v", err)
		return
	}
	defer remoteConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)

	// Forward data between client and remote server
	go tp.forwardData(clientConn, remoteConn, &wg)
	go tp.forwardData(remoteConn, clientConn, &wg)

	wg.Wait()
}

// connectViaSocks5 connects to the remote host via SOCKS5 proxy.
func (tp *TransparentProxy) connectViaSocks5(dst string) (net.Conn, error) {
	auth := &proxy.Auth{
		User:     tp.socksUsername,
		Password: tp.socksPassword,
	}

	dialer, err := proxy.SOCKS5("tcp", tp.socksEndpoint, auth, proxy.Direct)
	if err != nil {
		return nil, fmt.Errorf("failed to create SOCKS5 dialer: %v", err)
	}

	return dialer.Dial("tcp", dst)
}

// forwardData forwards data between source and destination connections.
func (tp *TransparentProxy) forwardData(src, dst net.Conn, wg *sync.WaitGroup) {
	defer wg.Done()
	io.Copy(dst, src)
	// Close connections when TCP connection has reset or finished
	if tcpConn, ok := src.(*net.TCPConn); ok {
		tcpConn.CloseRead()
	}
	if tcpConn, ok := dst.(*net.TCPConn); ok {
		tcpConn.CloseWrite()
	}
}

// Stop stops the transparent proxy server.
func (tp *TransparentProxy) Stop() {
	if tp.listener != nil {
		tp.listener.Close()
	}
}

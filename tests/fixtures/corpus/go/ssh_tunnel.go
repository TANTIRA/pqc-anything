// Package tunnel opens the SSH tunnel the nightly export runs through.
package tunnel

import (
	"net"
	"os"

	xssh "golang.org/x/crypto/ssh"
)

// Dial opens the tunnel with the key in EXPORT_SSH_KEY_PATH.
func Dial(addr string, hostKey []byte) (*xssh.Client, error) {
	raw, err := os.ReadFile(os.Getenv("EXPORT_SSH_KEY_PATH"))
	if err != nil {
		return nil, err
	}
	signer, err := xssh.ParsePrivateKey(raw) // expect: go-x-ssh-keys
	if err != nil {
		return nil, err
	}
	pinned, err := xssh.ParsePublicKey(hostKey) // expect: go-x-ssh-keys
	if err != nil {
		return nil, err
	}
	cfg := &xssh.ClientConfig{
		User:            "export",
		Auth:            []xssh.AuthMethod{xssh.PublicKeys(signer)}, // expect: go-x-ssh-keys
		HostKeyCallback: xssh.FixedHostKey(pinned),                  // expect: go-x-ssh-keys
	}
	return xssh.Dial("tcp", addr, cfg) // expect: go-x-ssh
}

// Serve accepts one export connection on a listener the caller opened.
func Serve(l net.Listener, cfg *xssh.ServerConfig) error { // expect: go-x-ssh-server
	c, err := l.Accept()
	if err != nil {
		return err
	}
	_, _, _, err = xssh.NewServerConn(c, cfg) // expect: go-x-ssh-server
	return err
}

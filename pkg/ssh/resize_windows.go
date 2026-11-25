//go:build windows

package ssh

import "golang.org/x/crypto/ssh"

func startTerminalResizeWatcher(_ int, _ *ssh.Session) func() {
	return func() {}
}

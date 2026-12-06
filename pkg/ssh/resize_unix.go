//go:build !windows

package ssh

import (
	"os"
	"os/signal"
	"sync"
	"syscall"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

func startTerminalResizeWatcher(fd int, sess *ssh.Session) func() {
	if sess == nil {
		return func() {}
	}
	sigCh := make(chan os.Signal, 1)
	stopCh := make(chan struct{})
	signal.Notify(sigCh, syscall.SIGWINCH)

	go func() {
		for {
			select {
			case <-stopCh:
				return
			case <-sigCh:
				if w, h, err := term.GetSize(fd); err == nil && w > 0 && h > 0 {
					_ = sess.WindowChange(h, w)
				}
			}
		}
	}()

	var once sync.Once
	return func() {
		once.Do(func() {
			signal.Stop(sigCh)
			close(stopCh)
		})
	}
}

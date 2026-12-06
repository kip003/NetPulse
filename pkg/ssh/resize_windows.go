//go:build windows

package ssh

import (
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

func startTerminalResizeWatcher(fd int, sess *ssh.Session) func() {
	if sess == nil {
		return func() {}
	}
	stopCh := make(chan struct{})
	var once sync.Once

	lastW, lastH, err := term.GetSize(fd)
	if err != nil {
		lastW, lastH = 0, 0
	}

	go func() {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				w, h, err := term.GetSize(fd)
				if err == nil && w > 0 && h > 0 && (w != lastW || h != lastH) {
					lastW, lastH = w, h
					_ = sess.WindowChange(h, w)
				}
			}
		}
	}()

	return func() {
		once.Do(func() {
			close(stopCh)
		})
	}
}

package switchprobe

import (
	"bytes"
	"sync"
)

// syncErrBuffer is a mutex-protected buffer safe for concurrent os/exec Stderr writes and error reads.
type syncErrBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncErrBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncErrBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

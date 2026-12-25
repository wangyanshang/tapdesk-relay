package relay

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

var copyBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 32*1024)
		return &buf
	},
}

// safeConn wraps a gorilla/websocket Conn with serialized writes and idempotent closing.
type safeConn struct {
	conn      *websocket.Conn
	writeMu   sync.Mutex
	closeOnce sync.Once
}

func newSafeConn(conn *websocket.Conn) *safeConn {
	return &safeConn{conn: conn}
}

func (c *safeConn) WriteJSON(v any, timeout time.Duration) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if timeout > 0 {
		_ = c.conn.SetWriteDeadline(time.Now().Add(timeout))
	}
	return c.conn.WriteJSON(v)
}

func (c *safeConn) CloseWithCode(code int, reason string) {
	c.closeOnce.Do(func() {
		if isWireCloseCode(code) {
			c.writeMu.Lock()
			_ = c.conn.WriteControl(
				websocket.CloseMessage,
				websocket.FormatCloseMessage(code, reason),
				time.Now().Add(2*time.Second),
			)
			c.writeMu.Unlock()
		}
		_ = c.conn.Close()
	})
}

func (c *safeConn) Close() {
	c.closeOnce.Do(func() {
		_ = c.conn.Close()
	})
}

func isWireCloseCode(code int) bool {
	return code >= 1000 && code <= 4999 && code != 1004 && code != 1005 && code != 1006 && code != 1015
}

// bridgeBinary relays WebSocket Binary frames bidirectionally without inspecting payload bytes.
// It enforces maxFrameBytes, per-direction rateBytesPerSec, and a shared bidirectional idleTimeout.
func bridgeBinary(
	parentCtx context.Context,
	a, b *safeConn,
	maxFrameBytes int64,
	rateBytesPerSec int64,
	idleTimeout time.Duration,
	writeTimeout time.Duration,
) {
	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	a.conn.SetReadLimit(maxFrameBytes)
	b.conn.SetReadLimit(maxFrameBytes)
	_ = a.conn.SetReadDeadline(time.Time{})
	_ = b.conn.SetReadDeadline(time.Time{})

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	touch := func() {
		lastActivity.Store(time.Now().UnixNano())
	}

	installPingPong := func(c *safeConn) {
		c.conn.SetPingHandler(func(appData string) error {
			touch()
			c.writeMu.Lock()
			err := c.conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(5*time.Second))
			c.writeMu.Unlock()
			return err
		})
		c.conn.SetPongHandler(func(string) error {
			touch()
			return nil
		})
	}
	installPingPong(a)
	installPingPong(b)

	// Shared idle timeout & cancellation watchdog.
	watchdogDone := make(chan struct{})
	go func() {
		defer close(watchdogDone)
		checkInterval := idleTimeout / 4
		if checkInterval < 25*time.Millisecond {
			checkInterval = 25 * time.Millisecond
		}
		if checkInterval > 5*time.Second {
			checkInterval = 5 * time.Second
		}
		ticker := time.NewTicker(checkInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				a.Close()
				b.Close()
				return
			case now := <-ticker.C:
				last := time.Unix(0, lastActivity.Load())
				if now.Sub(last) >= idleTimeout {
					cancel()
					a.CloseWithCode(websocket.CloseGoingAway, "idle_timeout")
					b.CloseWithCode(websocket.CloseGoingAway, "idle_timeout")
					return
				}
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	pipe := func(src, dst *safeConn) {
		defer wg.Done()
		defer cancel()
		limiter := NewByteLimiter(rateBytesPerSec)
		bufPtr := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bufPtr)
		buf := *bufPtr

		for {
			msgType, reader, err := src.conn.NextReader()
			if err != nil {
				if ce, ok := err.(*websocket.CloseError); ok && isWireCloseCode(ce.Code) {
					dst.CloseWithCode(ce.Code, ce.Text)
				} else {
					dst.Close()
				}
				return
			}
			touch()

			// Strictly relay Binary frames only; drain non-binary data frames without forwarding.
			if msgType != websocket.BinaryMessage {
				_, _ = io.CopyBuffer(io.Discard, reader, buf)
				continue
			}

			if err := copyBinaryFrame(ctx, reader, dst, limiter, buf, writeTimeout, touch); err != nil {
				dst.Close()
				return
			}
		}
	}

	go pipe(a, b)
	go pipe(b, a)

	wg.Wait()
	cancel()
	<-watchdogDone
	a.Close()
	b.Close()
}

func copyBinaryFrame(
	ctx context.Context,
	reader io.Reader,
	dst *safeConn,
	limiter *ByteLimiter,
	buf []byte,
	writeTimeout time.Duration,
	touch func(),
) error {
	dst.writeMu.Lock()
	defer dst.writeMu.Unlock()

	if writeTimeout > 0 {
		_ = dst.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	}
	w, err := dst.conn.NextWriter(websocket.BinaryMessage)
	if err != nil {
		return err
	}

	for {
		n, readErr := reader.Read(buf)
		if n > 0 {
			touch()
			if err := limiter.Wait(ctx, n); err != nil {
				return err
			}
			if writeTimeout > 0 {
				_ = dst.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			}
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return writeErr
			}
			touch()
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}

	if writeTimeout > 0 {
		_ = dst.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	}
	return w.Close()
}

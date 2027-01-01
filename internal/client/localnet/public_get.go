package localnet

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"syscall"
	"time"
)

// IsConnectionClose also recognizes Winsock errors. On Windows the POSIX
// ECONNRESET constant is distinct from WSAECONNRESET returned by WSARecv.
func IsConnectionClose(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) ||
		runtime.GOOS == "windows" && (errors.Is(err, syscall.Errno(10054)) || errors.Is(err, syscall.Errno(10053)))
}

// DoPublicGET retries a connection closed before any HTTP response. Callers
// use it only for public central-server reads. Do not substitute a different
// origin, proxy, certificate policy or transport on a retry.
func DoPublicGET(client *http.Client, req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet || req.Body != nil || req.URL.Scheme != "https" ||
		req.URL.User != nil || len(req.Header) != 0 || client.Jar != nil {
		return client.Do(req)
	}
	ctx := req.Context()
	for attempt := 0; ; attempt++ {
		resp, err := client.Do(req)
		if resp != nil || err == nil || attempt >= 2 || ctx.Err() != nil || !IsConnectionClose(err) {
			return resp, err
		}
		// Do not restart a redirect chain at the original URL.
		var ue *url.Error
		if errors.As(err, &ue) && ue.URL != req.URL.String() {
			return nil, err
		}
		delay := time.Duration(attempt+1) * 200 * time.Millisecond
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= delay {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		req = req.Clone(ctx)
	}
}

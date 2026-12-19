package drill

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"
)

// Only release asset GETs can be repeated. Keep the deployment probes,
// checksum comparison and upgrade itself outside the retry loop.
func fetchRelease(url string) ([]byte, error) {
	return downloadWithRetry(&http.Client{Timeout: 2 * time.Minute}, url, time.Sleep)
}

func downloadWithRetry(client *http.Client, url string, sleep func(time.Duration)) ([]byte, error) {
	const attempts = 3
	for attempt := 1; ; attempt++ {
		body, retry, err := downloadOnce(client, url)
		if err == nil || !retry || attempt == attempts {
			return body, err
		}
		delay := time.Second << (attempt - 1)
		fmt.Fprintf(os.Stderr, "Release download attempt %d failed (%v), retrying in %s\n", attempt, err, delay)
		sleep(delay)
	}
}

func downloadOnce(client *http.Client, url string) ([]byte, bool, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, transientDownloadError(err), err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Do not immediately retry rate limits or a server's explicit backoff.
		retry := false
		switch resp.StatusCode {
		case http.StatusRequestTimeout, http.StatusInternalServerError, http.StatusBadGateway,
			http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			retry = resp.Header.Get("Retry-After") == ""
		}
		return nil, retry, fmt.Errorf("%s: %s", url, resp.Status)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, transientDownloadError(err), err
	}
	return body, false, nil
}

func transientDownloadError(err error) bool {
	var networkErr net.Error
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EPIPE) || (errors.As(err, &networkErr) && networkErr.Timeout())
}

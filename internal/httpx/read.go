package httpx

import (
	"errors"
	"io"
	"net/http"
)

var ErrTooLarge = errors.New("response too large")

// ReadBody reads an upstream response, failing if it's over max bytes.
func ReadBody(res *http.Response, max int64) ([]byte, error) {
	if res.ContentLength > max {
		return nil, ErrTooLarge
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > max {
		return nil, ErrTooLarge
	}
	return body, nil
}

package db

import (
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
)

// ErrorKind describes an error without its message, which can include request
// data. Use it to log failures on workspace data.
func ErrorKind(err error) string {
	if pg := (*pgconn.PgError)(nil); errors.As(err, &pg) {
		return "postgres " + pg.Code
	}
	for next := errors.Unwrap(err); next != nil; next = errors.Unwrap(err) {
		err = next
	}
	return fmt.Sprintf("%T", err)
}

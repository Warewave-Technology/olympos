package clickhouse

import (
	"errors"
	"fmt"
	"testing"

	"github.com/ClickHouse/ch-go"
	"github.com/ClickHouse/ch-go/proto"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/targettls"
)

func TestConnErrKind(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{targettls.ErrNoRoots, backup.ConnErrTLS},
		{fmt.Errorf("clickhouse: connect: %w", &ch.Exception{Code: proto.ErrAuthenticationFailed}), backup.ConnErrAuth},
		{&ch.Exception{Code: proto.ErrUnknownUser}, backup.ConnErrAuth},
		{&ch.Exception{Code: proto.ErrUnknownTable}, ""},
		{errors.New("dial: connection refused"), ""},
	} {
		if got := connErrKind(c.err); got != c.want {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
	}
}

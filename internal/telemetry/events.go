package telemetry

import (
	"fmt"
	"io"
	"sync/atomic"
	"time"
)

type Event struct{ ok, fail, last atomic.Int64 }

var SMTP, Logout, Cleanup, Rotation Event

func (e *Event) Record(err error) {
	if err != nil {
		e.fail.Add(1)
		return
	}
	e.ok.Add(1)
	e.last.Store(time.Now().Unix())
}
func Expose(w io.Writer) {
	for name, e := range map[string]*Event{"smtp": &SMTP, "logout": &Logout, "cleanup": &Cleanup, "oidc_rotation_check": &Rotation} {
		fmt.Fprintf(w, "sso_operations_total{operation=%q,result=\"success\"} %d\n"+"sso_operations_total{operation=%q,result=\"error\"} %d\n"+"sso_operation_last_success_timestamp_seconds{operation=%q} %d\n", name, e.ok.Load(), name, e.fail.Load(), name, e.last.Load())
	}
}

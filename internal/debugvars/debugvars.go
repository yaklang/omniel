// Package debugvars serves runtime diagnostics for soak tests and incident
// work: /debug/vars (expvar: Go memstats, goroutines and the given
// counters) and /debug/pprof/.
package debugvars

import (
	"expvar"
	"net/http"
	"net/http/pprof"
	"runtime"
	"sync"
)

var publishOnce sync.Once

// Handler serves the debug endpoints and passes every other request to next.
// vars are published once per process under their names; each is called on
// every /debug/vars request and must be safe for concurrent use.
func Handler(next http.Handler, vars map[string]func() any) http.Handler {
	publishOnce.Do(func() {
		expvar.Publish("goroutines", expvar.Func(func() any { return runtime.NumGoroutine() }))
		for name, f := range vars {
			expvar.Publish(name, expvar.Func(f))
		}
	})
	mux := http.NewServeMux()
	mux.Handle("GET /debug/vars", expvar.Handler())
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	mux.Handle("/", next)
	return mux
}

package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"time"

	"github.com/wuzixian/enterprise-ai-starter/internal/bridge"
	"github.com/wuzixian/enterprise-ai-starter/internal/dedup"
	"github.com/wuzixian/enterprise-ai-starter/internal/secutil"
)

const maxHeaderBytes = 1 << 20 // 1 MiB

// Dependencies holds the HTTP server's collaborators.
type Dependencies struct {
	ListenAddr    string
	Pool          *bridge.Pool
	Dedup         *dedup.Cache
	FeishuHandler http.Handler
	WeComHandler  http.Handler
	DemoEnabled   bool
	DemoHandler   http.Handler
	Logger        *slog.Logger
}

// Server wraps the HTTP listener, middleware stack, and graceful shutdown lifecycle.
type Server struct {
	httpServer *http.Server
	pool       *bridge.Pool
	dedup      *dedup.Cache
	logger     *slog.Logger
	handler    http.Handler
}

// New constructs a configured HTTP Server with routing and middleware.
func New(deps Dependencies) *Server {
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		resp := map[string]any{
			"status": "ok",
		}
		if deps.Pool != nil {
			resp["workers"] = deps.Pool.Workers()
			resp["queue_depth"] = deps.Pool.Queued()
			resp["in_flight"] = deps.Pool.InFlight()
		}
		if deps.Dedup != nil {
			resp["dedup_entries"] = deps.Dedup.Len()
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp)
	})

	if deps.FeishuHandler != nil {
		mux.Handle("POST /webhooks/feishu", deps.FeishuHandler)
	}
	if deps.WeComHandler != nil {
		mux.Handle("GET /webhooks/wecom", deps.WeComHandler)
		mux.Handle("POST /webhooks/wecom", deps.WeComHandler)
	}
	if deps.DemoEnabled && deps.DemoHandler != nil {
		mux.Handle("GET /demo", deps.DemoHandler)
		mux.Handle("POST /demo/api/simulate", deps.DemoHandler)
	}

	// Place requestLogMiddleware outside recoverMiddleware so panicked requests still emit
	// an access log with accurate status and header-written state.
	wrapped := requestLogMiddleware(logger, recoverMiddleware(logger, mux))

	httpSrv := &http.Server{
		Addr:              deps.ListenAddr,
		Handler:           wrapped,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
	}

	return &Server{
		httpServer: httpSrv,
		pool:       deps.Pool,
		dedup:      deps.Dedup,
		logger:     logger,
		handler:    wrapped,
	}
}

// Handler returns the root HTTP handler (useful for httptest).
func (s *Server) Handler() http.Handler {
	return s.handler
}

// Start binds to the configured address and serves requests until Shutdown is called.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.httpServer.Addr)
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

// Serve accepts incoming connections on the provided listener.
func (s *Server) Serve(ln net.Listener) error {
	s.logger.Info("[Server] http bridge listening", slog.String("addr", ln.Addr().String()))
	err := s.httpServer.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully stops accepting new HTTP requests first, then drains the
// bounded async worker pool and closes the deduplication cache.
func (s *Server) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var errs []error

	s.logger.Info("[Server] graceful shutdown started: stopping http listener")
	if err := s.httpServer.Shutdown(ctx); err != nil {
		errs = append(errs, err)
	}

	if s.pool != nil {
		s.logger.Info("[Server] draining async worker pool",
			slog.Int("queued", s.pool.Queued()),
			slog.Int64("in_flight", s.pool.InFlight()),
		)
		if err := s.pool.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}

	if s.dedup != nil {
		s.dedup.Close()
	}

	return errors.Join(errs...)
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	bytes       int
	wroteHeader bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if sr.wroteHeader {
		return
	}
	sr.wroteHeader = true
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	if !sr.wroteHeader {
		sr.WriteHeader(http.StatusOK)
	}
	n, err := sr.ResponseWriter.Write(p)
	sr.bytes += n
	return n, err
}

func (sr *statusRecorder) WroteHeader() bool {
	return sr.wroteHeader
}

// Unwrap exposes the underlying ResponseWriter for http.ResponseController and MaxBytesReader.
func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

type headerStateWriter interface {
	WroteHeader() bool
}

func recoverMiddleware(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tracker, ok := w.(headerStateWriter)
		if !ok {
			sr := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			w = sr
			tracker = sr
		}
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				wrote := tracker.WroteHeader()
				logger.Error("[Server] http handler panicked",
					slog.String("method", r.Method),
					slog.String("path", r.URL.Path),
					slog.Bool("headers_written", wrote),
					slog.String("panic", secutil.FormatPanic(rec)),
					slog.String("stack", string(debug.Stack())),
				)
				if !wrote {
					w.Header().Set("Content-Type", "application/json; charset=utf-8")
					w.WriteHeader(http.StatusInternalServerError)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"code": 500,
						"msg":  "internal server error",
					})
				}
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func requestLogMiddleware(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		logger.Info("[Server] http request completed",
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.String("query", RedactQuery(r.URL.RawQuery)),
			slog.Int("status", rec.status),
			slog.Int("bytes", rec.bytes),
			slog.Duration("duration", time.Since(start)),
			slog.String("remote_addr", r.RemoteAddr),
		)
	})
}

// RedactQuery masks sensitive query parameter values so callback tokens and
// encrypted challenge payloads never leak into logs.
func RedactQuery(rawQuery string) string {
	return secutil.RedactQuery(rawQuery)
}

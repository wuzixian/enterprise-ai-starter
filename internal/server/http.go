package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"strings"
	"time"

	"github.com/wuzixian/enterprise-ai-starter/internal/bridge"
	"github.com/wuzixian/enterprise-ai-starter/internal/dedup"
)

var sensitiveQueryKeys = map[string]struct{}{
	"echostr":       {},
	"msg_signature": {},
	"signature":     {},
	"token":         {},
	"secret":        {},
	"corpsecret":    {},
	"access_token":  {},
	"api_key":       {},
	"key":           {},
}

// Dependencies holds the HTTP server's collaborators.
type Dependencies struct {
	ListenAddr    string
	Pool          *bridge.Pool
	Dedup         *dedup.Cache
	FeishuHandler http.Handler
	WeComHandler  http.Handler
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

	wrapped := recoverMiddleware(logger, requestLogMiddleware(logger, mux))

	httpSrv := &http.Server{
		Addr:              deps.ListenAddr,
		Handler:           wrapped,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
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
	s.logger.Info("http bridge listening", slog.String("addr", ln.Addr().String()))
	err := s.httpServer.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully stops accepting new HTTP requests first, then drains the
// bounded async worker pool and closes the deduplication cache.
func (s *Server) Shutdown(ctx context.Context) error {
	var errs []error

	s.logger.Info("graceful shutdown started: stopping http listener")
	if err := s.httpServer.Shutdown(ctx); err != nil {
		errs = append(errs, err)
	}

	if s.pool != nil {
		s.logger.Info("draining async worker pool",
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
	status int
	bytes  int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	if sr.status == 0 {
		sr.status = http.StatusOK
	}
	n, err := sr.ResponseWriter.Write(p)
	sr.bytes += n
	return n, err
}

func recoverMiddleware(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				logger.Error("http handler panicked",
					slog.String("method", r.Method),
					slog.String("path", r.URL.Path),
					slog.Any("panic", rec),
					slog.String("stack", string(debug.Stack())),
				)
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code": 500,
					"msg":  "internal server error",
				})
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

		logger.Info("http request completed",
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
	if rawQuery == "" {
		return ""
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "[REDACTED_INVALID_QUERY]"
	}
	for k := range vals {
		if _, sensitive := sensitiveQueryKeys[strings.ToLower(k)]; sensitive {
			vals[k] = []string{"[REDACTED]"}
		}
	}
	return vals.Encode()
}

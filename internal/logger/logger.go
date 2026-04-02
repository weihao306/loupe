package logger

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
)

// ============================================================
// 1. 配置
// ============================================================

type Config struct {
	// 是否开启调试模式（Debug 级别日志）
	Debug bool

	// 统一日志文件路径
	LogFile string
}

// 默认配置
var DefaultConfig = Config{
	Debug:   false,
	LogFile: "./logs/loupe.log",
}

// ============================================================
// 2. LeveledHandler：按级别分发到不同 Handler
// ============================================================

// LeveledHandler 将不同级别的日志分发给不同的 Handler
type LeveledHandler struct {
	handlers    map[slog.Level]slog.Handler
	rootHandler slog.Handler // 兜底（默认控制台）
	mu          sync.RWMutex
}

func NewLeveledHandler(rootHandler slog.Handler) *LeveledHandler {
	return &LeveledHandler{
		handlers:    make(map[slog.Level]slog.Handler),
		rootHandler: rootHandler,
	}
}

func (lh *LeveledHandler) RegisterHandler(level slog.Level, h slog.Handler) {
	lh.mu.Lock()
	defer lh.mu.Unlock()
	lh.handlers[level] = h
}

func (lh *LeveledHandler) Enabled(ctx context.Context, level slog.Level) bool {
	lh.mu.RLock()
	defer lh.mu.RUnlock()
	if h, ok := lh.handlers[level]; ok {
		return h.Enabled(ctx, level)
	}
	return lh.rootHandler.Enabled(ctx, level)
}

func (lh *LeveledHandler) Handle(ctx context.Context, r slog.Record) error {
	lh.mu.RLock()
	defer lh.mu.RUnlock()
	if h, ok := lh.handlers[r.Level]; ok {
		return h.Handle(ctx, r)
	}
	return lh.rootHandler.Handle(ctx, r)
}

func (lh *LeveledHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	lh.mu.RLock()
	defer lh.mu.RUnlock()
	newHandlers := make(map[slog.Level]slog.Handler, len(lh.handlers))
	for level, h := range lh.handlers {
		newHandlers[level] = h.WithAttrs(attrs)
	}
	return &LeveledHandler{
		handlers:    newHandlers,
		rootHandler: lh.rootHandler.WithAttrs(attrs),
	}
}

func (lh *LeveledHandler) WithGroup(name string) slog.Handler {
	lh.mu.RLock()
	defer lh.mu.RUnlock()
	newHandlers := make(map[slog.Level]slog.Handler, len(lh.handlers))
	for level, h := range lh.handlers {
		newHandlers[level] = h.WithGroup(name)
	}
	return &LeveledHandler{
		handlers:    newHandlers,
		rootHandler: lh.rootHandler.WithGroup(name),
	}
}

// ============================================================
// 3. 全局 Logger & 初始化（统一日志文件 + 控制台，无日志轮转）
// ============================================================

var (
	defaultLogger *slog.Logger
	leveled       *LeveledHandler
)

// Init 初始化日志系统
func Init(cfg Config) error {
	opts := &slog.HandlerOptions{
		Level: func() slog.Level {
			if cfg.Debug {
				return slog.LevelDebug
			}
			return slog.LevelInfo
		}(),
	}

	// 确保日志目录存在
	if err := os.MkdirAll(filepath.Dir(cfg.LogFile), 0o755); err != nil {
		return err
	}

	// 统一写入一个日志文件
	logFile, err := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}

	// 文件 JSON 日志 + 控制台文本日志
	fileHandler := slog.NewJSONHandler(logFile, opts)
	consoleHandler := slog.NewTextHandler(os.Stdout, opts)

	// 使用 LeveledHandler 作为多路分发器：同时写文件和控制台
	leveled = NewLeveledHandler(consoleHandler)
	leveled.RegisterHandler(slog.LevelDebug, fileHandler)
	leveled.RegisterHandler(slog.LevelInfo, fileHandler)
	leveled.RegisterHandler(slog.LevelWarn, fileHandler)
	leveled.RegisterHandler(slog.LevelError, fileHandler)

	defaultLogger = slog.New(leveled)
	slog.SetDefault(defaultLogger)

	return nil
}

// ============================================================
// 5. 对外封装的 API
// ============================================================

func Debug(msg string, args ...any) {
	defaultLogger.Debug(msg, args...)
}

func DebugCtx(ctx context.Context, msg string, args ...any) {
	defaultLogger.DebugContext(ctx, msg, args...)
}

func Info(msg string, args ...any) {
	defaultLogger.Info(msg, args...)
}

func InfoCtx(ctx context.Context, msg string, args ...any) {
	defaultLogger.InfoContext(ctx, msg, args...)
}

func Warn(msg string, args ...any) {
	defaultLogger.Warn(msg, args...)
}

func WarnCtx(ctx context.Context, msg string, args ...any) {
	defaultLogger.WarnContext(ctx, msg, args...)
}

func Error(msg string, args ...any) {
	defaultLogger.Error(msg, args...)
}

func ErrorCtx(ctx context.Context, msg string, args ...any) {
	defaultLogger.ErrorContext(ctx, msg, args...)
}

// With 返回带有预设字段的 Logger
func With(args ...any) *slog.Logger {
	return defaultLogger.With(args...)
}

// WithCtx 返回带有上下文信息的 Logger（方便从 context 中提取 trace_id 等）
func WithCtx(ctx context.Context, args ...any) *slog.Logger {
	// 这里可以自动从 ctx 中提取 trace_id，也可以由调用方自己传
	return defaultLogger.With(args...)
}

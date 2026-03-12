package logger

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"gopkg.in/natefinch/lumberjack.v2"
)

// ============================================================
// 1. 配置
// ============================================================

type Config struct {
	// 是否开启调试模式（Debug 级别日志）
	Debug bool

	// 日志文件路径，按级别分文件
	DebugFile string
	InfoFile  string
	WarnFile  string
	ErrorFile string

	// 单个日志文件最大大小（MB）
	MaxSizeMB int
	// 保留旧日志文件的最大数量
	MaxBackups int
	// 保留旧日志文件的最大天数
	MaxAgeDays int
	// 是否压缩旧日志文件
	Compress bool
}

// 默认配置
var defaultConfig = Config{
	Debug:      false,
	DebugFile:  "./logs/debug.log",
	InfoFile:   "./logs/info.log",
	WarnFile:   "./logs/warn.log",
	ErrorFile:  "./logs/error.log",
	MaxSizeMB:  100,
	MaxBackups: 10,
	MaxAgeDays: 7,
	Compress:   true,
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
// 3. 日志轮转 Writer（基于 lumberjack）
// ============================================================

func newRotateWriter(filename string, cfg Config) (io.Writer, error) {
	if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
		return nil, err
	}
	return &lumberjack.Logger{
		Filename:   filename,
		MaxSize:    cfg.MaxSizeMB,
		MaxBackups: cfg.MaxBackups,
		MaxAge:     cfg.MaxAgeDays,
		LocalTime:  true,
		Compress:   cfg.Compress,
	}, nil
}

// ============================================================
// 4. 全局 Logger & 初始化
// ============================================================

var (
	defaultLogger *slog.Logger
	leveled       *LeveledHandler
)

// Init 初始化日志系统（使用默认配置）
func Init(cfg Config) error {
	// 1. 创建各级别日志 Writer
	debugWriter, err := newRotateWriter(cfg.DebugFile, cfg)
	if err != nil {
		return err
	}
	infoWriter, err := newRotateWriter(cfg.InfoFile, cfg)
	if err != nil {
		return err
	}
	warnWriter, err := newRotateWriter(cfg.WarnFile, cfg)
	if err != nil {
		return err
	}
	errorWriter, err := newRotateWriter(cfg.ErrorFile, cfg)
	if err != nil {
		return err
	}

	// 2. 创建各级别 Handler
	opts := &slog.HandlerOptions{
		// 如果 cfg.Debug 为 true，最低级别为 Debug；否则为 Info
		Level: func() slog.Level {
			if cfg.Debug {
				return slog.LevelDebug
			}
			return slog.LevelInfo
		}(),
	}

	debugHandler := slog.NewJSONHandler(debugWriter, opts)
	infoHandler := slog.NewJSONHandler(infoWriter, opts)
	warnHandler := slog.NewJSONHandler(warnWriter, opts)
	errorHandler := slog.NewJSONHandler(errorWriter, opts)

	// 3. 控制台 Handler（兜底）
	consoleHandler := slog.NewTextHandler(os.Stdout, opts)

	// 4. 创建分级 Handler
	leveled = NewLeveledHandler(consoleHandler)
	leveled.RegisterHandler(slog.LevelDebug, debugHandler)
	leveled.RegisterHandler(slog.LevelInfo, infoHandler)
	leveled.RegisterHandler(slog.LevelWarn, warnHandler)
	leveled.RegisterHandler(slog.LevelError, errorHandler)

	// 5. 创建全局 Logger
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

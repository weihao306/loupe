package cmd

type contextKey string

const (
	CTX_TAR_TYPE    contextKey = "tarType"
	CTX_OUTPUT      contextKey = "output"
	CTX_SKIP_UPDATE contextKey = "skip"
	CTX_ENGINE      contextKey = "engine"
)

const (
	ARG_TAR_TYPE    = "tarType"
	ARG_OUTPUT      = "output"
	ARG_SKIP_UPDATE = "skip"
	ARG_ENGINE      = "engine"
)

package config

type contextKey string

const (
	CTX_TAR_TYPE    contextKey = "tarType"
	CTX_OUTPUT      contextKey = "output"
	CTX_SKIP_UPDATE contextKey = "skip"
	CTX_ENGINE      contextKey = "engine"
	CTX_NAMESPACE   contextKey = "namespace"
)

const (
	ARG_TAR_TYPE    = "tarType"
	ARG_OUTPUT      = "output"
	ARG_SKIP_UPDATE = "skip"
	ARG_ENGINE      = "engine"
	ARG_NAMESPACE   = "namespace"
)

const (
	ENGINE_DOCKER     = "docker"
	ENGINE_CONTAINERD = "containerd"
)

const (
	ENV_VULN_DIR = "LOUPE_DATA"
)

var RPM_OSID = []string{"centos", "rhel", "suse", "fedora"}

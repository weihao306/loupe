# loupe Agent Guide

Container image vulnerability scanner and SBOM analyzer. Offline-first, supports OCI tar, Docker, and containerd images.

## Build & Test

```bash
go build -o loupe .
go vet ./...
go test ./...
```

Entry point: `main.go` → `cmd.Execute()` (Cobra CLI in `cmd/`)

## Commands

Three subcommands, all defined in `cmd/`:

- `loupe package`: build software inventory (OS + packages) from image
- `loupe scan`: match inventory against local vuln DB, output report
- `loupe vulndb`: manage SQLite vulnerability database (init/fetch/stats)

### Image input sources

All commands accept three input modes via `--source` flag:

- `tar` (default): local OCI tar archive (via `-i/--input`)
- `docker`: local Docker image (via `--image + --socket`)
- `containerd`: local containerd image (via `--image + --socket`)

Docker/containerd also accept `--parse-mode` (`tar` or `direct`):
- `tar`: export to temp tar then parse (stable, lower memory)
- `direct`: stream layers via API (faster, higher memory)

### Typical workflows

```bash
# Build inventory from tar
./loupe package -i alpine.tar -o json

# Build inventory from Docker image
./loupe package --source docker --image alpine:3.18 --socket /var/run/docker.sock -o table

# Scan tar image for vulnerabilities
./loupe scan -i alpine.tar -d vuln.db -o table

# Scan containerd image
./loupe scan --source containerd --image docker.io/library/alpine:3.18 \
  --socket /run/containerd/containerd.sock -d vuln.db -o json

# Initialize and populate vuln DB
./loupe vulndb init -d vuln.db
./loupe vulndb fetch --source alpine -d vuln.db
./loupe vulndb stats -d vuln.db
```

## Architecture

Pipeline: `provider` → `extract` → `analyzer` → `inventory` → `matcher` → `report`

```
internal/
├── provider/      # Image layer access (tar/docker/containerd)
├── extract/       # FS view from layers (tarfs.go, fsview.go)
├── analyzer/      # OS detection + package DB parsing (alpine.go, debian.go, redhat.go)
├── inventory/     # Unified OS/Package model (builder.go, types.go)
├── vulndb/        # SQLite schema + query (vulndb.go, types.go, gorm_logger.go)
├── fetcher/       # Download vuln data (nvd.go, alpine.go, debian.go, ubuntu.go)
├── matcher/       # Match packages to vulns (matcher.go, alpine.go, debian.go, redhat.go, util.go)
└── report/        # JSON/table output (json.go, table.go, types.go)
```

`cmd/` orchestrates via `internal/app/` service layer (PackagesService, ScanService, VulnDBService).

## Supported Distros & Package Managers

- Alpine (apk)
- Debian (dpkg/deb)
- Ubuntu (dpkg/deb)
- RedHat family (rpm) — partial

See `docs/milestone/phase-*.md` for incremental support roadmap.

## Vuln Data Sources

Managed in `internal/fetcher/`:
- NVD CVE
- Alpine secdb
- Debian security-tracker
- Ubuntu OVAL

Use `--source <name>` with `vulndb fetch`.

## CI/CD

Gitea Actions workflows in `.gitea/workflows/`:
- `loupe-dev.yaml`: build/test on all branches
- `loupe-release.yaml`: build/test + upload binaries on tags

Both run on openSUSE runner, build for `linux/amd64` and `linux/arm64`.

Standard Go verification order: `go vet → go test → go build`

## Quirks

- No remote registry support; user must pre-pull or export tar
- No language-level package managers (npm/pip/maven)
- Version matching is conservative (may over-report to avoid false negatives)
- First NVD fetch is slow and disk-heavy
- vendored deps via `vendor/` (no need to `go mod download`)

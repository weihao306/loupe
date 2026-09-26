# loupe

## 介绍

`loupe` 是一个面向离线场景的容器镜像漏洞扫描与软件清单分析工具，围绕以下目标设计：

- 将本地 OCI 镜像（tar 文件）或本地 Docker 镜像中的 OS 与已安装软件包解析为统一的软件清单（inventory）；
- 从公开漏洞源拉取数据，落库本地 SQLite 漏洞数据库（vulndb）；
- 在 inventory 与 vulndb 之间完成漏洞匹配，并以 JSON/表格形式输出可审计的报告。

## 项目结构

```text
cmd/                        # CLI 入口（loupe、package / scan / vulndb 等子命令）
internal/app/               # 应用编排层：封装 PackagesService / ScanService / VulnDBService
internal/provider/          # 镜像 provider：本地 tar 或 docker 镜像解析、镜像层访问
internal/extract/           # 层合成与文件提取（FS 视图构建）
internal/analyzer/          # OS + 包管理器分析器（Alpine apk、Debian/Ubuntu dpkg 等）
internal/inventory/         # 统一 OS / Package / Inventory 模型与构建逻辑
internal/vulndb/            # 漏洞数据库模型、SQLite schema 与查询接口
internal/fetcher/           # 漏洞数据源 fetcher 与 parser（NVD、Alpine、Debian、Ubuntu 等）
internal/matcher/           # inventory 与 vulndb 之间的漏洞匹配引擎
internal/report/            # JSON / table 漏洞与软件清单报告渲染
internal/logger/            # 日志封装
internal/utils/             # 通用工具函数（文件、镜像处理等）
common/                     # 常量与公共枚举（OS family、数据源标识、镜像来源类型等）
```

更细致的阶段性设计与演进规划见：

- [`docs/milestone/phase-0.md`](docs/milestone/phase-0.md:1)
- [`docs/milestone/phase-1.md`](docs/milestone/phase-1.md:1)
- [`docs/milestone/phase-2.md`](docs/milestone/phase-2.md:1)
- [`docs/milestone/phase-3.md`](docs/milestone/phase-3.md:1)
- [`docs/milestone/phase-4.md`](docs/milestone/phase-4.md:1)
- [`docs/milestone/phase-5.md`](docs/milestone/phase-5.md:1)

## 核心能力与特性

### 软件清单（SBOM-like 清单）

- 从本地 OCI 镜像 tar 或本地 Docker 镜像中解析：
  - OS family / name / version（Alpine / Debian / Ubuntu / RedHat 系等）；
  - 已安装包列表：包名、版本、架构、来源仓库等；
- 输出统一的 `Inventory` 模型，方便与外部系统对接或做资产盘点。

对应命令：`loupe package`（见下文）。

### 漏洞数据库管理

- 支持从多种公开数据源拉取漏洞数据：
  - NVD CVE 数据；
  - Alpine 相关安全数据源；
  - Debian security-tracker；
  - Ubuntu OVAL 数据源；
  - 以及项目逐步扩展接入的其他源（详见 milestone 文档与代码）；
- 将不同源的数据清洗为统一的 `Vulnerability` / `AffectedPackage` 模型，存储在本地 SQLite（`vuln.db`）中；
- 提供按包名 + 版本 + OS family/版本 的查询接口，为扫描阶段提供基础数据。

对应命令：`loupe vulndb`。

### 漏洞扫描

- 基于阶段 0/1/2/3/4/5 的能力，完成单个镜像的漏洞扫描闭环：
  - 输入：本地 OCI 镜像 tar 或本地 Docker 镜像 + 本地 SQLite 漏洞库；
  - 处理：
    - 解析镜像 → 构建 inventory；
    - 针对每个包在 vulndb 中查询可能受影响的记录；
    - 按包与漏洞 ID 聚合结果；
  - 输出：
    - JSON 格式：便于机器消费与 CI 集成；
    - table 格式：适合人工阅读与快速审查。

对应命令：`loupe scan`（独立扫描命令）。

## 支持范围

### 输入镜像类型

- 支持：
  - 本地 OCI 镜像 tar 文件（同时支持 OCI layout `index.json` 和 Docker layout `manifest.json`）；
  - 本地 Docker 镜像（通过 docker.sock 访问）；
  - 本地 containerd 镜像（通过 containerd.sock 访问）；
  - 典型获取方式：
    - `docker pull alpine:3.18`
    - `docker save alpine:3.18 -o alpine.tar`
- 暂不支持：
  - 直接从远程 registry 拉取镜像（需要用户先导出 tar，或由 Docker 本地已有镜像）。

#### Docker API 兼容性

当前使用的 Docker API（moby/moby client v0.4.0）适配的 Docker 服务版本范围为：最小支持 API 版本 1.40（对应 Docker 19.03），最大支持 API 版本 1.54（对应较新的 Docker 版本，如 Docker 30+）。客户端会自动进行 API 版本协商，向下兼容到 Docker 19.03 及以上版本。

#### Containerd API 兼容性

当前使用的 containerd API（containerd client v1.7.31）适配的 containerd 服务版本范围为：最小支持服务器版本 1.6，最大支持服务器版本为最新版本（包括 2.x 系列）。客户端会自动进行 API 版本协商，向后兼容到 containerd 1.6 及以上版本。API 版本保持在 1.x 以确保向后兼容性。

### 支持的 OS 与包管理器

根据当前代码与 milestone 设计，loupe 目标支持：

- OS family：
  - Alpine（apk）
  - Debian（dpkg）
  - Ubuntu（dpkg）
  - RedHat 系（rpm）：RHEL / CentOS / Rocky Linux / AlmaLinux
- 包管理器：
  - Alpine：apk
  - Debian/Ubuntu：dpkg（deb）
  - RedHat 系：rpm（含 RHEL / CentOS / Rocky / AlmaLinux）

不同发行版的支持程度以 `docs/milestone` 中各阶段说明为准，项目会按阶段逐步增强：

- 阶段 0：Alpine 软件清单；
- 阶段 1：漏洞数据库与数据源；
- 阶段 2：Alpine 漏洞扫描闭环；
- 阶段 3：Debian 支持；
- 阶段 4：Ubuntu 支持；
- 阶段 5：RedHat 系支持与更多特性（已实现 RHEL / CentOS / Rocky / AlmaLinux 的软件清单与漏洞扫描）。

### 支持的数据源

具体数据源实现位于：

- NVD：[`internal/fetcher/nvd.go`](internal/fetcher/nvd.go:1)
- Alpine：[`internal/fetcher/alpine.go`](internal/fetcher/alpine.go:1)
- Debian security-tracker：[`internal/fetcher/debian.go`](internal/fetcher/debian.go:1)
- Ubuntu：[`internal/fetcher/ubuntu.go`](internal/fetcher/ubuntu.go:1)
- 统一 fetcher 抽象与工厂：[`internal/fetcher/fetcher.go`](internal/fetcher/fetcher.go:1)

各数据源覆盖的发行版版本：

**Debian 版本覆盖：**

| Codename | Version |
|----------|---------|
| duke    | 15      |
| forky   | 14      |
| trixie  | 13      |
| bookworm | 12     |
| bullseye | 11     |
| buster  | 10      |
| stretch | 9       |
| jessie  | 8       |

**Ubuntu 版本覆盖：**

| Codename | Version |
|----------|---------|
| noble | 24.04 |
| jammy | 22.04 |
| focal | 20.04 |
| bionic | 18.04 |
| xenial | 16.04 |

Alpine 数据源会自动发现所有支持版本的安全公告，并通过 ETag/If-Modified-Since 实现增量更新。

### 目前不支持的能力

为了避免误解，当前版本暂不支持：

- pacman / emerge 等其他包管理器；
- 语言级包管理器（pip、npm、maven 等）；
- 在线实时扫描运行中容器（只针对离线镜像 tar 或本地 Docker 镜像）；
- 策略引擎、风险评分、修复编排等高级能力；
- 批量镜像扫描（当前以单镜像为单位）。

## 安装与编译

### 环境要求

- Go 版本：参考 [`go.mod`](go.mod:1) 中的 `go` 版本（推荐使用当前主流稳定版本，如 Go 1.21+）；
- 操作系统：Linux / macOS（其他平台视 Go 支持情况而定）；
- Docker：如果需要使用 Docker 镜像扫描能力，需要本地 Docker 环境并具备访问 docker.sock 的权限。
- containerd：如果需要使用 containerd 镜像扫描能力，需要本机运行 containerd 并具备访问 containerd.sock 的权限（默认 `/run/containerd/containerd.sock`），并确保目标镜像已存在于本地 containerd 中。

### 从源码编译

1. 克隆仓库：

   ```bash
   git clone https://example.com/your-org/loupe.git
   cd loupe
   ```

2. 编译二进制：

   ```bash
   go build -o loupe .
   ```

   或者（如果未来调整 main 入口）：

   ```bash
   go build -o loupe ./cmd
   ```

3. 验证安装：

   ```bash
   ./loupe --help
   ```

目前仓库未固定预编译发行版二进制（如有变更，以项目 Release 页面为准）。

## 快速上手

### 1. 准备镜像

以 Alpine 为例：

```bash
# 方式一：通过 tar 文件

docker pull alpine:3.18
docker save alpine:3.18 -o alpine.tar

# 方式二：直接使用本地 Docker 镜像（无需导出 tar）

docker pull alpine:3.18
```

### 2. 初始化漏洞数据库

```bash
# 初始化 SQLite schema
./loupe vulndb init -d vuln.db

# 从某个数据源拉取漏洞数据（示例以 alpine 为主）
./loupe vulndb fetch --source alpine -d vuln.db

# 查看当前漏洞数据量
./loupe vulndb stats -d vuln.db
```

实际可用的数据源标识（`--source`）请参考帮助输出和 [`internal/fetcher/fetcher.go`](internal/fetcher/fetcher.go:1)。

### 3. 对镜像执行漏洞扫描

#### 3.1 使用镜像 tar

```bash
./loupe scan \
  -i alpine.tar \
  -d vuln.db \
  -o table
```

示例说明：

- `-i, --input`：镜像 tar 路径；
- `-d, --database`：SQLite 漏洞库路径；
- `-o, --output`：输出格式（`table` 或 `json`），默认为 `table`。

示例 JSON 输出：

```bash
./loupe scan -i alpine.tar -d vuln.db -o json > report.json
```

#### 3.2 使用本地 Docker 镜像

`scan` 支持直接从本地 Docker 守护进程读取镜像（无需事先导出 tar）：

```bash
./loupe scan \
  --source docker \
  --image alpine:3.18 \
  --socket /var/run/docker.sock \
  -d vuln.db \
  -o table
```

- `--source`（`-s`）：镜像来源类型，`tar`（默认）、`docker` 或 `containerd`；
- `--image`：Docker 镜像引用，例如 `nginx:latest` 或 `nginx@sha256:...`；
- `--socket`：Docker 守护进程 Unix socket 路径（默认通常为 `/var/run/docker.sock`）；
- `--parse-mode` (`-m`)：Docker 镜像解析模式，`tar` 或 `direct`（见下文）。

#### 3.3 使用本地 containerd 镜像

`scan` 也支持直接从本地 containerd 读取镜像（无需事先导出 tar）。

```bash
./loupe scan \
  --source containerd \
  --image docker.io/library/alpine:3.18 \
  --socket /run/containerd/containerd.sock \
  -d vuln.db \
  -o table
```

- `--source`：`containerd`；
- `--image`：镜像引用（通常为完整引用，例如 `docker.io/library/alpine:3.18`）；
- `--socket`：containerd socket 路径（默认通常为 `/run/containerd/containerd.sock`）；
- `--parse-mode`（`-m`）：复用同一个参数名作为运行模式选择（`tar` 或 `direct`）。
- `--namespace`（`-n`）：containerd namespace（默认 `default`）。

说明：

- `tar`：通过 containerd 导出镜像为 tar，再按 tar 方式解析；
- `direct`：通过 containerd content store 按需读取 layer blob（更接近流式读取，适合大镜像/资源受限场景）。

### 4. 仅生成软件清单（不做漏洞匹配）

如果仅希望获得镜像的软件清单（OS + 包），可以使用 `package` 子命令。

#### 4.1 使用镜像 tar

```bash
./loupe package -i alpine.tar -o table
```

或 JSON 格式：

```bash
./loupe package -i alpine.tar -o json > inventory.json
```

#### 4.2 使用本地 Docker 镜像

```bash
./loupe package \
  --source docker \
  --image alpine:3.18 \
  --socket /var/run/docker.sock \
  -o table
```

#### 4.3 使用本地 containerd 镜像

```bash
./loupe package \
  --source containerd \
  --image docker.io/library/alpine:3.18 \
  --socket /run/containerd/containerd.sock \
  -o table
```

同样支持 `--parse-mode tar|direct`（short: `-m`）选择解析模式，`--namespace`（short: `-n`）指定 containerd namespace（默认 `default`）。

## 命令行使用说明

### 顶层命令

入口定义见 [`cmd/command.go`](cmd/command.go:1)。

`loupe` 顶层命令提供统一的全局选项：

- `--debug`：开启 debug 日志输出（debug 日志同时写入 `./logs/loupe.log`）。

示例：

```bash
./loupe --debug scan -i alpine.tar -d vuln.db -o table
```

### `loupe version`：查看版本

输出当前 loupe 版本号。

```bash
./loupe version
```

### `loupe package`：构建软件清单

入口定义见 [`cmd/package.go`](cmd/package.go:1)。

功能：

- 解析本地 OCI 镜像 tar 或本地 Docker 镜像；
- 检测镜像 OS；
- 解析包数据库（apk / dpkg / rpm 等），构建统一的包清单；
- 以表格或 JSON 方式输出。

常用参数（以当前实现为准）：

- `-i, --input string`：镜像 tar 文件路径（当 `--source=tar` 时必选）；
- `-o, --output string`：输出格式，`table`（默认）或 `json`；
- `-s, --source string`：镜像来源类型，`tar`（默认）、`docker` 或 `containerd`；
- `-I, --image string`：镜像引用（当 `--source=docker|containerd` 时必选，例如 `nginx:latest` 或 `docker.io/library/nginx:latest`）；
- `--socket string`：runtime socket 路径：
  - Docker：默认通常为 `/var/run/docker.sock`
  - containerd：默认通常为 `/run/containerd/containerd.sock`
- `-m, --parse-mode string`：镜像解析模式（对 docker/containerd 均适用）：
  - `tar`（默认）：先将镜像导出为临时 tar 再解析（更稳定，内存占用更可控）；
  - `direct`：通过 Docker API 直接解析镜像层（大镜像时可能占用更多内存，不推荐在资源紧张环境中使用）。
- `-n, --namespace string`：containerd namespace（默认 `default`，仅对 containerd 有效）。

示例：

```bash
# 表格查看软件清单（tar 模式）
./loupe package -i alpine.tar -o table

# 以 JSON 形式输出，方便后处理
./loupe package -i alpine.tar -o json > inventory.json

# 使用本地 Docker 镜像，并指定 direct 模式（示例）
./loupe package \
  --source docker \
  --image alpine:3.18 \
  --socket /var/run/docker.sock \
  --parse-mode direct \
  -o json > inventory.json

# 使用本地 containerd 镜像，并指定 direct 模式（示例）
./loupe package \
  --source containerd \
  --image docker.io/library/alpine:3.18 \
  --socket /run/containerd/containerd.sock \
  --parse-mode direct \
  -o json > inventory.json
```

### `loupe scan`：漏洞扫描

入口定义见 [`cmd/scan.go`](cmd/scan.go:1)。

功能：

- 在 `loupe package` 的基础上，结合漏洞数据库，对每个包查询相关漏洞；
- 输出按包聚合的漏洞列表，用于人工审计与自动化检查。

主要参数：

- `-i, --input string`：镜像 tar 文件路径（当 `--source=tar` 时必选）；
- `-o, --output string`：输出格式，`table`（默认）或 `json`；
- `-d, --database string`：SQLite 漏洞数据库路径（默认 `vuln.db`）；
- `-s, --source string`：镜像来源类型，`tar`（默认）、`docker` 或 `containerd`；
- `-I, --image string`：镜像引用（当 `--source=docker|containerd` 时必选）；
- `--socket string`：runtime socket 路径：
  - Docker：默认通常为 `/var/run/docker.sock`
  - containerd：默认通常为 `/run/containerd/containerd.sock`
- `-m, --parse-mode string`：镜像解析模式，语义同 `loupe package`（对 docker/containerd 均适用）。
- `-n, --namespace string`：containerd namespace（默认 `default`，仅对 containerd 有效）。

示例：

```bash
# 使用默认 vuln.db 扫描（tar 模式）
./loupe scan -i alpine.tar

# 指定 DB 路径，并输出 JSON
./loupe scan -i alpine.tar -d data/vuln.db -o json

# 使用本地 Docker 镜像进行扫描
./loupe scan \
  --source docker \
  --image alpine:3.18 \
  --socket /var/run/docker.sock \
  -d vuln.db \
  -o table

# 使用本地 containerd 镜像进行扫描
./loupe scan \
  --source containerd \
  --image docker.io/library/alpine:3.18 \
  --socket /run/containerd/containerd.sock \
  -d vuln.db \
  -o table
```

根据 milestone 设计，后续版本还可以在 scan 命令中扩展：

- `--severity`：按严重等级过滤（如 `>=HIGH`）；
- `--package`：按包名过滤；
- `--with-fixed`：仅展示存在修复版本的漏洞；

具体以实际实现的 flags 为准。

### `loupe vulndb`：漏洞数据库管理

入口定义见 [`cmd/vulndb.go`](cmd/vulndb.go:1)。

子命令概览：

- `loupe vulndb init`：初始化 SQLite schema；
- `loupe vulndb fetch`：从指定数据源拉取漏洞数据并导入；
- `loupe vulndb stats`：输出当前漏洞条目与受影响包条目统计。

主要参数：

- `-d, --database string`：SQLite 漏洞数据库路径（默认 `vuln.db`）；
- `-s, --source string`：数据源标识（`nvd`、`alpine`、`debian`、`ubuntu` 等，具体以实现为准）；
- `--skip-download`：跳过下载，只解析已有本地数据文件（适合预先同步数据的场景）。

> 各数据源的下载文件存放路径：
>
> - Alpine：无本地缓存，内存中处理
> - NVD：`./data/nvd/`
> - Debian：`./data/debian/`
> - Ubuntu：`./data/ubuntu/`

示例：

```bash
# 初始化数据库
./loupe vulndb init -d vuln.db

# 从 Alpine 数据源拉取并导入
./loupe vulndb fetch --source alpine -d vuln.db

# 从 NVD 数据源拉取并导入
./loupe vulndb fetch --source nvd -d vuln.db

# 从 Debian 数据源拉取并导入
./loupe vulndb fetch --source debian -d vuln.db

# 查看统计信息
./loupe vulndb stats -d vuln.db
```

更多支持的数据源与选项，请参考命令帮助：

```bash
./loupe vulndb --help
./loupe vulndb fetch --help
```

## 架构与数据流概览

从使用者视角，整个扫描链路可以概括为：

1. provider：解析镜像层，提供文件访问能力；
2. extract：按层合成文件系统视图（FSView）；
3. analyzer：基于 FSView 检测 OS 并解析包数据库；
4. inventory：将 OS 与包信息组装为统一的清单模型；
5. vulndb：从本地 SQLite 中查询漏洞数据；
6. matcher：将 inventory 中的包与 vulndb 中的受影响记录进行匹配与过滤；
7. report：以 JSON 或表格形式输出最终报告。

对应代码目录与类型可以在以下文件中找到：

- provider 层：[`internal/provider/provider.go`](internal/provider/provider.go:1), [`internal/provider/tar.go`](internal/provider/tar.go:1), [`internal/provider/docker.go`](internal/provider/docker.go:1)
- extract 层：[`internal/extract/fsview.go`](internal/extract/fsview.go:1), [`internal/extract/tarfs.go`](internal/extract/tarfs.go:1)
- analyzer 层：
  - 通用接口：[`internal/analyzer/types.go`](internal/analyzer/types.go:1)
  - OS 检测与调度：[`internal/analyzer/analyzer.go`](internal/analyzer/analyzer.go:1)
  - Alpine：[`internal/analyzer/alpine.go`](internal/analyzer/alpine.go:1)
  - Debian：[`internal/analyzer/debian.go`](internal/analyzer/debian.go:1)
  - RedHat：[`internal/analyzer/redhat.go`](internal/analyzer/redhat.go:1)
- inventory 构建：[`internal/inventory/builder.go`](internal/inventory/builder.go:1), [`internal/inventory/types.go`](internal/inventory/types.go:1)
- vulndb：[`internal/vulndb/vulndb.go`](internal/vulndb/vulndb.go:1), [`internal/vulndb/types.go`](internal/vulndb/types.go:1), [`internal/vulndb/gorm_logger.go`](internal/vulndb/gorm_logger.go:1)
- matcher：[`internal/matcher/matcher.go`](internal/matcher/matcher.go:1), [`internal/matcher/alpine.go`](internal/matcher/alpine.go:1), [`internal/matcher/debian.go`](internal/matcher/debian.go:1), [`internal/matcher/redhat.go`](internal/matcher/redhat.go:1), [`internal/matcher/util.go`](internal/matcher/util.go:1)
- report：[`internal/report/report.go`](internal/report/report.go:1), [`internal/report/json.go`](internal/report/json.go:1), [`internal/report/table.go`](internal/report/table.go:1), [`internal/report/types.go`](internal/report/types.go:1)
- CLI 编排：[`cmd/command.go`](cmd/command.go:1), [`cmd/package.go`](cmd/package.go:1), [`cmd/scan.go`](cmd/scan.go:1), [`cmd/vulndb.go`](cmd/vulndb.go:1)

### 数据流 Mermaid 图

```mermaid
flowchart LR
    A[输入 OCI 镜像 tar 文件或本地 Docker 镜像] --> B[provider 解析镜像层]
    B --> C[extract 合成文件系统视图]
    C --> D[analyzer 检测 OS 并解析包数据库]
    D --> E[inventory 构建统一软件清单]
    E --> F[matcher 为每个包构造查询请求]
    F --> G[vulndb 查询受影响记录]
    G --> H[matcher 聚合漏洞命中列表]
    E --> I[report 组合清单与漏洞信息]
    H --> I
    I --> J[输出 JSON 或表格形式的扫描报告]
```

## 里程碑与路线图

项目按阶段设计与落地能力，详细说明参见：

- Alpine 起步与软件清单：[`docs/milestone/phase-0.md`](docs/milestone/phase-0.md:1)
- 漏洞数据库与数据源：[`docs/milestone/phase-1.md`](docs/milestone/phase-1.md:1)
- Alpine 漏洞扫描闭环：[`docs/milestone/phase-2.md`](docs/milestone/phase-2.md:1)
- Debian 支持：[`docs/milestone/phase-3.md`](docs/milestone/phase-3.md:1)
- Ubuntu 支持：[`docs/milestone/phase-4.md`](docs/milestone/phase-4.md:1)
- RedHat 与扩展特性：[`docs/milestone/phase-5.md`](docs/milestone/phase-5.md:1)

你可以将这些阶段理解为：

- 阶段 0：能看清镜像里有什么软件；
- 阶段 1：本地有一份可查询的漏洞“知识库”；
- 阶段 2：能把软件清单与漏洞知识库连起来，完成扫描；
- 阶段 3/4：把这种能力扩展到 Debian 与 Ubuntu；
- 阶段 5：面向 RedHat 系和更多生态进行扩展。

## 限制与已知问题

为了设定合理预期，当前版本存在以下限制：

- 仅支持本地 OCI 镜像 tar 文件或本地 Docker / containerd 镜像，不支持直接连接远程 registry 进行扫描；
- 发行版支持范围以 Alpine / Debian / Ubuntu / RedHat 系（RHEL / CentOS / Rocky / AlmaLinux）为主，其他发行版暂不支持；
- 部分数据源格式调整或网络异常可能导致 `vulndb fetch` 失败，需要根据错误提示检查网络或更新版本；
- 首次拉取 NVD 以及体量较大的数据源时，可能耗时较长且占用一定磁盘空间；
- 版本约束解析采用尽量贴近各发行版语义的实现，但在复杂边界场景下可能采用“保守匹配”（宁可多报少漏）。

## 参与贡献与开发

欢迎提交 issue 与 PR。开发者可以从以下入口快速了解代码结构：

- CLI：[`cmd/`](cmd/command.go:1)
- 应用编排：[`internal/app/`](internal/app/package.go:1)
- provider / extract / analyzer / inventory / vulndb / matcher / report：见上文“架构与数据流概览”对应文件。

本地开发建议：

```bash
# 运行基础测试
go test ./...

# 运行示例命令（确保准备好测试用 tar、vuln.db 以及 Docker 环境）
./loupe package -i testdata/alpine.tar -o table
./loupe scan -i testdata/alpine.tar -d vuln.db -o table

# 也可以直接使用 Docker 镜像进行快速验证（示例）
./loupe package --source docker --image alpine:3.18 --socket /var/run/docker.sock -o table
./loupe scan --source docker --image alpine:3.18 --socket /var/run/docker.sock -d vuln.db -o table
```

更多详细的技术设计与后续规划，建议直接阅读 milestone 文档与对应内部包的代码注释。

## 许可证

本项目使用的许可证见：[`LICENSE`](LICENSE:1)

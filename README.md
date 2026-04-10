# loupe

## 介绍

`loupe` 是一个面向离线场景的容器镜像漏洞扫描工具，围绕以下目标设计：

- 将本地 OCI 镜像（tar 文件）中的 OS 与已安装软件包解析为统一的软件清单（inventory）；
- 从公开漏洞源拉取数据，落库本地 SQLite 漏洞数据库（vulndb）；
- 在 inventory 与 vulndb 之间完成漏洞匹配，并以 JSON/表格形式输出可审计的报告。

## 项目结构

```text
cmd/                        # CLI 入口（loupe package / scan / vulndb 等子命令）
internal/app/               # 应用编排层：封装 PackagesService / ScanService / VulnDBService
internal/provider/          # 镜像 provider：本地 tar 解析、镜像层访问
internal/extract/           # 层合成与文件提取（FS 视图构建）
internal/analyzer/          # OS + 包管理器分析器（Alpine apk、Debian/Ubuntu dpkg 等）
internal/inventory/         # 统一 OS / Package / Inventory 模型与构建逻辑
internal/vulndb/            # 漏洞数据库模型、SQLite schema 与查询接口
internal/fetcher/           # 漏洞数据源 fetcher 与 parser（NVD、Alpine、Debian 等）
internal/matcher/           # inventory 与 vulndb 之间的漏洞匹配引擎
internal/report/            # JSON / table 漏洞与软件清单报告渲染
internal/logger/            # 日志封装
internal/utils/             # 通用工具函数（文件、镜像处理等）
common/                     # 常量与公共枚举（OS family、数据源标识等）
```

更细致的阶段性设计与演进规划见：

- [`docs/milestone/phase-0.md`](docs/milestone/phase-0.md:1)
- [`docs/milestone/phase-1.md`](docs/milestone/phase-1.md:1)
- [`docs/milestone/phase-2.md`](docs/milestone/phase-2.md:1)
- [`docs/milestone/phase-3.md`](docs/milestone/phase-3.md:1)
- [`docs/milestone/phase-4.md`](docs/milestone/phase-4.md:1)

## 核心能力与特性

### 软件清单（SBOM-like 清单）

- 从本地 OCI 镜像 tar 中解析：
  - OS family / name / version（Alpine / Debian / Ubuntu 等）；
  - 已安装包列表：包名、版本、架构、来源仓库等；
- 输出统一的 `Inventory` 模型，方便与外部系统对接或做资产盘点。

对应命令：`loupe package`（见下文）。

### 漏洞数据库管理

- 支持从多种公开数据源拉取漏洞数据：
  - NVD CVE 数据；
  - Alpine 相关安全数据源；
  - Debian security-tracker；
  - 以及项目逐步扩展接入的其他源（详见 milestone 文档与代码）；
- 将不同源的数据清洗为统一的 `Vulnerability` / `AffectedPackage` 模型，存储在本地 SQLite（`vuln.db`）中；
- 提供按包名 + 版本 + OS family/版本 的查询接口，为扫描阶段提供基础数据。

对应命令：`loupe vulndb`。

### 漏洞扫描

- 基于阶段 0/1/2/3/4 的能力，完成单个镜像的漏洞扫描闭环：
  - 输入：本地 OCI 镜像 tar 与本地 SQLite 漏洞库；
  - 处理：
    - 解析镜像 → 构建 inventory；
    - 针对每个包在 vulndb 中查询可能受影响的记录；
    - 按包与漏洞 ID 聚合结果；
  - 输出：
    - JSON 格式：便于机器消费与 CI 集成；
    - table 格式：适合人工阅读与快速审查。

对应命令：`loupe scan`（独立扫描命令）以及可选的 `loupe package --with-vuln` 组合模式（视实际代码实现）。

## 支持范围

### 输入镜像类型

- 支持：
  - 本地 OCI 镜像 tar 文件；
  - 典型获取方式：
    - `docker pull alpine:3.18`
    - `docker save alpine:3.18 -o alpine.tar`
- 暂不支持：
  - 直接从远程 registry 拉取镜像（需要用户先导出 tar）。

### 支持的 OS 与包管理器

根据当前代码与 milestone 设计，loupe 目标支持：

- OS family：
  - Alpine
  - Debian
  - Ubuntu
- 包管理器：
  - Alpine：apk
  - Debian/Ubuntu：dpkg（deb）

不同发行版的支持程度以 `docs/milestone` 中各阶段说明为准，项目会按阶段逐步增强：

- 阶段 0：Alpine 软件清单；
- 阶段 1：漏洞数据库与数据源；
- 阶段 2：Alpine 漏洞扫描闭环；
- 阶段 3：Debian 支持；
- 阶段 4：Ubuntu 支持。

### 支持的数据源

具体数据源实现位于：

- NVD：[`internal/fetcher/nvd.go`](internal/fetcher/nvd.go:1)
- Alpine：[`internal/fetcher/alpine.go`](internal/fetcher/alpine.go:1)
- Debian security-tracker：[`internal/fetcher/debian.go`](internal/fetcher/debian.go:1)
- 统一 fetcher 抽象与工厂：[`internal/fetcher/fetcher.go`](internal/fetcher/fetcher.go:1)

### 目前不支持的能力

为了避免误解，当前版本暂不支持：

- rpm / pacman / emerge 等其他包管理器；
- 语言级包管理器（pip、npm、maven 等）；
- 在线实时扫描运行中容器（只针对离线镜像 tar）；
- 策略引擎、风险评分、修复编排等高级能力；
- 批量镜像扫描（当前以单镜像为单位）。

## 安装与编译

### 环境要求

- Go 版本：参考 [`go.mod`](go.mod:1) 中的 `go` 版本（推荐使用当前主流稳定版本，如 Go 1.21+）；
- 操作系统：Linux / macOS（其他平台视 Go 支持情况而定）。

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

### 1. 准备镜像 tar

以 Alpine 为例：

```bash
docker pull alpine:3.18
docker save alpine:3.18 -o alpine.tar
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

使用独立的 `scan` 命令：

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

输出 JSON 可以进一步接入 CI、可视化平台或自定义分析脚本。

### 4. 仅生成软件清单（不做漏洞匹配）

如果仅希望获得镜像的软件清单（OS + 包），可以使用 `package` 子命令：

```bash
./loupe package -i alpine.tar -o table
```

或 JSON 格式：

```bash
./loupe package -i alpine.tar -o json > inventory.json
```

## 命令行使用说明

### `loupe package`：构建软件清单

入口定义见 [`cmd/package.go`](cmd/package.go:1)。

功能：

- 解析本地 OCI 镜像 tar；
- 检测镜像 OS；
- 解析包数据库（apk / dpkg 等），构建统一的包清单；
- 以表格或 JSON 方式输出。

常用参数（以当前实现为准）：

- `-i, --input string`：必选，镜像 tar 文件路径；
- `-o, --output string`：输出格式，`table`（默认）或 `json`。

示例：

```bash
# 表格查看软件清单
./loupe package -i alpine.tar -o table

# 以 JSON 形式输出，方便后处理
./loupe package -i alpine.tar -o json > inventory.json
```

### `loupe scan`：漏洞扫描

入口定义见 [`cmd/scan.go`](cmd/scan.go:1)。

功能：

- 在 `loupe package` 的基础上，结合漏洞数据库，对每个包查询相关漏洞；
- 输出按包聚合的漏洞列表，用于人工审计与自动化检查。

主要参数：

- `-i, --input string`：必选，镜像 tar 文件路径；
- `-o, --output string`：输出格式，`table`（默认）或 `json`；
- `-d, --database string`：SQLite 漏洞数据库路径（默认 `vuln.db`）。

示例：

```bash
# 使用默认 vuln.db 扫描
./loupe scan -i alpine.tar

# 指定 DB 路径，并输出 JSON
./loupe scan -i alpine.tar -d data/vuln.db -o json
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

示例：

```bash
# 初始化数据库
./loupe vulndb init -d vuln.db

# 从 Alpine 数据源拉取并导入
./loupe vulndb fetch --source alpine -d vuln.db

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

- provider 层：[`internal/provider/provider.go`](internal/provider/provider.go:1), [`internal/provider/tar.go`](internal/provider/tar.go:1)
- extract 层：[`internal/extract/fsview.go`](internal/extract/fsview.go:1), [`internal/extract/tarfs.go`](internal/extract/tarfs.go:1)
- analyzer 层：
  - 通用接口：[`internal/analyzer/types.go`](internal/analyzer/types.go:1)
  - OS 检测与调度：[`internal/analyzer/analyzer.go`](internal/analyzer/analyzer.go:1)
  - Alpine：[`internal/analyzer/alpine.go`](internal/analyzer/alpine.go:1)
  - Debian：[`internal/analyzer/debian.go`](internal/analyzer/debian.go:1)
- inventory 构建：[`internal/inventory/builder.go`](internal/inventory/builder.go:1), [`internal/inventory/types.go`](internal/inventory/types.go:1)
- vulndb：[`internal/vulndb/vulndb.go`](internal/vulndb/vulndb.go:1), [`internal/vulndb/types.go`](internal/vulndb/types.go:1)
- matcher：[`internal/matcher/matcher.go`](internal/matcher/matcher.go:1), [`internal/matcher/alpine.go`](internal/matcher/alpine.go:1), [`internal/matcher/debian.go`](internal/matcher/debian.go:1)
- report：[`internal/report/report.go`](internal/report/report.go:1), [`internal/report/json.go`](internal/report/json.go:1), [`internal/report/table.go`](internal/report/table.go:1), [`internal/report/types.go`](internal/report/types.go:1)
- CLI 编排：[`cmd/command.go`](cmd/command.go:1), [`cmd/package.go`](cmd/package.go:1), [`cmd/scan.go`](cmd/scan.go:1), [`cmd/vulndb.go`](cmd/vulndb.go:1)

### 数据流 Mermaid 图

```mermaid
flowchart LR
    A[输入 OCI 镜像 tar 文件] --> B[provider 解析镜像层]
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

你可以将这些阶段理解为：

- 阶段 0：能看清镜像里有什么软件；
- 阶段 1：本地有一份可查询的漏洞“知识库”；
- 阶段 2：能把软件清单与漏洞知识库连起来，完成扫描；
- 阶段 3/4：把这种能力扩展到 Debian 与 Ubuntu。

## 限制与已知问题

为了设定合理预期，当前版本存在以下限制：

- 仅支持离线镜像 tar，不支持直接连接 Docker 守护进程或容器运行时；
- 发行版支持范围以 Alpine/Debian/Ubuntu 为主，其他发行版暂不支持；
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

# 运行示例命令（确保准备好测试用 tar 与 vuln.db）
./loupe package -i testdata/alpine.tar -o table
./loupe scan -i testdata/alpine.tar -d vuln.db -o table
```

更多详细的技术设计与后续规划，建议直接阅读 milestone 文档与对应内部包的代码注释。

## 许可证

本项目使用的许可证见：[`LICENSE`](LICENSE:1)

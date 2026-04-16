## 阶段 6

### 目标

在阶段 0/1/2/3/4/5 能力基础上，补齐以下“可用性 + 生态集成”相关特性，并将当前新增的功能沉淀为一个相对稳定的 CLI 与扫描体验：

- 明确支持“本地 Docker 镜像”扫描场景（通过 docker.sock 访问），与已有“离线 OCI tar 文件”场景并行；
- 在 provider/analyzer/matcher/report 等层面，将 RedHat 系支持与 Docker 镜像来源能力统一到稳定的数据流中；
- 为 CI/CD、批量扫描和可观测性预留接口（例如 JSON 报告结构、日志与 debug 能力的稳定化）；
- 整理文档与命令行帮助，使用户可以从 README 和 `--help` 中快速理解当前可用能力与限制。

### 范围

**范围内：**

- 镜像来源统一抽象：
  - 支持两类镜像来源：
    - `tar`：本地 OCI/OCI-like 镜像 tar 文件；
    - `docker`：本地 Docker 镜像（通过 docker.sock 访问）；
  - 在 CLI 层通过 `--source`/`--image`/`--socket`/`--docker-mode` 等 flag 暴露；
  - 在 provider 层抽象出统一的 `ImageProvider` 接口，实现 tar 与 docker 两种实现；
- CLI 使用体验稳定化：
  - `loupe package`/`loupe scan`：
    - 支持 `--source tar|docker`；
    - 支持 `--image` 与 `--socket` 参数；
    - 支持 `--docker-mode` 以在“导出 tar 后解析”与“直接通过 Docker API 解析”之间选择；
  - `loupe vulndb`：
    - 支持 `--source nvd|alpine|debian|ubuntu|...` 等数据源标识；
    - 在帮助信息中明确当前已实现的数据源集合；
- RedHat 系与多发行版统一输出：
  - 在 inventory / vulndb / matcher / report 中，将 `Family == redhat` 与 `Type == rpm` 的路径视为稳定能力；
  - 与 Alpine/Debian/Ubuntu 的扫描路径在报告结构与 CLI 体验上保持一致；
- 日志与 debug：
  - 顶层 `loupe` 命令提供 `--debug` 全局开关；
  - logger 初始化在根命令统一处理，子命令不再重复；
- 文档与 README：
  - README 中明确：
    - 支持的 OS family（Alpine/Debian/Ubuntu/RedHat 系）；
    - 支持的镜像来源类型（tar/docker）；
    - 支持的数据源；
    - 全局与各子命令的典型使用方式。

**不在范围内：**

- 不新增新的 OS family 或语言级包管理器（pip/npm/maven 等）；
- 不实现远程 registry 直接拉取镜像（仍要求本地已有镜像或 tar 文件）；
- 不实现“大规模批量扫描调度器”，仅为后续扩展预留接口（例如 JSON 报告结构）；
- 不实现复杂策略引擎、合规规则引擎，仅保证漏洞匹配与报告输出稳定。

### 当前新增能力回顾

在进入阶段 6 之前，当前代码相较于早期设计新增/强化了以下能力，这些能力将在本阶段被视作“稳定能力”并纳入文档与 CLI 体验：

1. **镜像来源扩展：tar + docker**

   - 在 CLI 层：
     - `package` 命令：[`cmd/package.go`](cmd/package.go:1)
       - 新增/稳定参数：
         - `-s, --source string`：镜像来源类型，`tar`（默认）或 `docker`；
         - `-I, --image string`：Docker 镜像引用（当 `--source=docker` 时必选）；
         - `--socket string`：Docker socket 路径（如 `/var/run/docker.sock`）；
         - `--docker-mode string`：Docker 镜像解析模式（`tar` 或 `direct`）；
     - `scan` 命令：[`cmd/scan.go`](cmd/scan.go:1)
       - 与 `package` 保持对齐的 `--source`/`--image`/`--socket`/`--docker-mode` 参数；
   - 在 provider 层：
     - tar provider：[`internal/provider/tar.go`](internal/provider/tar.go:1)
     - docker provider：[`internal/provider/docker.go`](internal/provider/docker.go:1)
       - 负责基于 `--image` 和 `--socket` 访问本地 Docker 守护进程，获取镜像层并提供统一文件访问能力；

2. **RedHat 系支持与扩展的 OS family**

   - analyzer：
     - RedHat OS 检测与 rpm 包解析：[`internal/analyzer/redhat.go`](internal/analyzer/redhat.go:1)
     - 统一 analyzer 工厂：[`internal/analyzer/analyzer.go`](internal/analyzer/analyzer.go:1)
   - matcher：
     - RedHat 匹配实现：[`internal/matcher/redhat.go`](internal/matcher/redhat.go:1)
     - 版本比较工具：[`internal/matcher/util.go`](internal/matcher/util.go:1)
   - vulndb：
     - 统一模型：[`internal/vulndb/types.go`](internal/vulndb/types.go:1)
     - 存储与查询逻辑：[`internal/vulndb/vulndb.go`](internal/vulndb/vulndb.go:1)
   - report：
     - 报告结构与输出：[`internal/report/types.go`](internal/report/types.go:1), [`internal/report/json.go`](internal/report/json.go:1), [`internal/report/table.go`](internal/report/table.go:1)

3. **漏洞数据源扩充**

   - 相比早期仅有 NVD/Alpine/Debian，目前已扩展到：
     - NVD：[`internal/fetcher/nvd.go`](internal/fetcher/nvd.go:1)
     - Alpine：[`internal/fetcher/alpine.go`](internal/fetcher/alpine.go:1)
     - Debian：[`internal/fetcher/debian.go`](internal/fetcher/debian.go:1)
     - Ubuntu：[`internal/fetcher/ubuntu.go`](internal/fetcher/ubuntu.go:1)
   - 统一 fetcher 抽象与工厂：[`internal/fetcher/fetcher.go`](internal/fetcher/fetcher.go:1)
   - 解析层统一抽象：[`internal/fetcher/parser/parser.go`](internal/fetcher/parser/parser.go:1) 及各具体 parser：
     - [`internal/fetcher/parser/nvd.go`](internal/fetcher/parser/nvd.go:1)
     - [`internal/fetcher/parser/alpine.go`](internal/fetcher/parser/alpine.go:1)
     - [`internal/fetcher/parser/debian.go`](internal/fetcher/parser/debian.go:1)
     - [`internal/fetcher/parser/ubuntu.go`](internal/fetcher/parser/ubuntu.go:1)

4. **CLI 顶层结构与调试体验**

   - 顶层命令与全局 debug 开关：[`cmd/command.go`](cmd/command.go:1)
     - `rootCmd` 提供统一的 `--debug` 选项，通过 [`internal/logger/logger.go`](internal/logger/logger.go:1) 初始化日志；
   - 各子命令：
     - `loupe package`：[`cmd/package.go`](cmd/package.go:1)
     - `loupe scan`：[`cmd/scan.go`](cmd/scan.go:1)
     - `loupe vulndb`：[`cmd/vulndb.go`](cmd/vulndb.go:1)

5. **文档同步与 README 更新**

   - README 中已经更新并描述：
     - 支持的镜像来源：tar + docker；
     - 支持的 OS family：Alpine/Debian/Ubuntu/RedHat 系；
     - 各命令的 flags 与典型用法；
   - 本阶段将这些内容视为“接口约定”，后续演进尽量保持向后兼容。

### 技术路径

#### 1. provider 层：统一镜像来源接口

- 接口与抽象：[`internal/provider/provider.go`](internal/provider/provider.go:1)
  - 明确 `ImageProvider`/`LayerReader` 等接口语义：
    - 能够从 tar 或 docker 源输出统一的“镜像层 + 文件系统视图”能力；
  - 确保 tar 与 docker provider 在行为上保持一致：
    - 层顺序、白名单/白化处理、软链接解析等。
- tar provider：[`internal/provider/tar.go`](internal/provider/tar.go:1)
- docker provider：[`internal/provider/docker.go`](internal/provider/docker.go:1)
  - 在阶段 6 中需要：
    - 补充必要的错误处理与日志；
    - 在 README 与命令帮助中明确依赖 Docker、权限与常见错误（例如 socket 权限不足）。

#### 2. app 层：统一请求模型

- PackagesService 与 ScanService：[`internal/app/package.go`](internal/app/package.go:1), [`internal/app/scan.go`](internal/app/scan.go:1)
  - 请求模型：`PackagesRequest` / `ScanRequest`：
    - `ImageTarFile`、`ImageSourceType`、`ImageRef`、`RuntimeSocket`、`RunMode` 等字段；
  - 阶段 6 中的目标：
    - 保持这些字段的语义稳定，作为对外（CLI/后续 SDK）的长期接口；
    - 将 `ImageSourceType == docker` 的分支逻辑在 app 层固化，避免在 CLI 逻辑中重复处理。

#### 3. cmd 层：参数与帮助统一

- `loupe package`：[`cmd/package.go`](cmd/package.go:1)
  - 核心 flag：
    - `--source`、`--image`、`--socket`、`--docker-mode`；
- `loupe scan`：[`cmd/scan.go`](cmd/scan.go:1)
  - 核心 flag 与 package 对齐；
- `loupe vulndb`：[`cmd/vulndb.go`](cmd/vulndb.go:1)
  - 核心 flag：`--database`、`--source`、`--skip-download`；
- 阶段 6 中需要：
  - 确认帮助文案与 README 描述一致；
  - 统一错误消息风格，对常见误用给出明确提示（例如缺少 `-i` 或 `--image`）。

#### 4. report 层：面向集成的稳定输出

- 报告结构定义：[`internal/report/types.go`](internal/report/types.go:1)
  - 阶段 6 目标：
    - 确认 JSON 报告包含：OS 信息、包信息、漏洞列表、严重等级等核心字段；
    - 保证在 Alpine/Debian/Ubuntu/RedHat 系与 tar/docker 两种来源下结构完全一致，仅字段值不同；
- JSON 输出：[`internal/report/json.go`](internal/report/json.go:1)
- 表格输出：[`internal/report/table.go`](internal/report/table.go:1)

#### 5. logger 与 debug 能力

- 日志实现：[`internal/logger/logger.go`](internal/logger/logger.go:1)
- 根命令：[`cmd/command.go`](cmd/command.go:1)
  - 阶段 6 中：
    - 将 `--debug` 视为稳定接口：
      - 开启后输出更多 provider/analyzer/matcher 关键步骤日志；
      - 方便在真实环境中排查解析失败、数据源问题等。

### 验收标准

1. **CLI 与 README 一致性**

   - `README.md` 中列出的：
     - 命令、参数、示例与实际 `--help` 输出保持一致；
     - 支持的镜像来源与 OS family 与代码实现保持一致；
   - 所有示例命令在准备好相应数据后可直接运行：
     - `loupe vulndb init/fetch/stats`；
     - `loupe package`/`loupe scan` 对 tar 与 docker 两种来源；

2. **镜像来源行为稳定**

   - 对同一镜像：
     - 使用 tar 与 docker 两种方式解析，得到的 OS 信息与包清单在语义上等价（允许个别字段有实现差异，但不影响扫描结果）；
   - 对错误场景：
     - 缺失 tar 文件、Docker 镜像不存在、socket 权限不足等，错误信息清晰可读；

3. **多发行版统一体验**

   - 对 Alpine/Debian/Ubuntu/RedHat 系镜像：
     - `loupe package` 能稳定输出 inventory；
     - `loupe scan` 能稳定输出漏洞报告；
   - 在报告层不再需要针对单一发行版做特例处理；

4. **日志与调试**

   - 在开启 `--debug` 时：
     - 能看到 provider/analyzer/matcher/vulndb 调用链的关键步骤；
   - 在关闭 `--debug` 时：
     - 日志输出保持简洁，不影响批量运行与 CI 集成。

### 阶段内里程碑

- **M0：镜像来源接口整理**
  - provider 与 app 层对 tar/docker 的抽象稳定；
  - CLI 与 app 层之间的参数传递路径清晰，错误提示明确；

- **M1：多发行版 + 多来源端到端验证**
  - 针对至少 1 个 Alpine / 1 个 Debian / 1 个 Ubuntu / 1 个 RedHat 系镜像：
    - 通过 tar 与 docker 两种方式执行 `package` 与 `scan`；
    - 验证扫描结果在语义上的一致性；

- **M2：文档与帮助统一**
  - `README.md` 与 `loupe --help`/`loupe <subcommand> --help` 描述一致；
  - docs/milestone/phase-0~5 与当前实现之间不再存在明显冲突；

- **M3：日志与调试体验**
  - 针对 tar/docker/RedHat 场景的典型故障，依赖 `--debug` 日志即可定位到问题位置（provider/analyzer/matcher/vulndb 之一）。

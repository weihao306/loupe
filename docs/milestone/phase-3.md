## 阶段 3

### 目标

在阶段 0/1/2 能力基础上，新增对 Debian 系统的完整支持，实现 Debian 镜像的软件清单构建与漏洞扫描闭环：

- 输入：包含 Debian rootfs 的本地 OCI tar 镜像；
- 处理：识别 Debian OS 信息，解析 dpkg 包数据库，利用扩展后的 vulndb 与 matcher 完成漏洞匹配；
- 输出：以 JSON/表格形式统一展示 Alpine + Debian 的漏洞扫描结果，CLI 与报告格式尽量复用现有设计。

### 范围

**范围内：**

- Debian OS 与 dpkg 包的识别与清单构建；
- 在 analyzer/inventory 层扩展通用模型，支持 Debian 家族字段与包类型；
- 在 vulndb 中接入至少一个适合 Debian 的漏洞源（如 Debian 安全公告、OSV 的 debian 生态等），并与现有模型对齐；
- 在 matcher 中基于 Debian 包与版本约束完成漏洞匹配；
- 在 CLI 层复用 `loupe package` 与 `loupe scan` 能力，实现对 Debian 镜像的扫描；
- 报告输出（JSON/表格）对 Debian 与 Alpine 统一建模、统一字段。

**不在范围内：**

- 不支持 rpm、apk 之外的其他包管理器（如 pacman、emerge 等）；
- 不支持容器运行时内在线上环境扫描，仅针对离线 OCI tar 镜像；
- 不做复杂的多发行版同镜像混合场景处理（假设一个镜像只包含一个主 OS）；
- 不实现高级策略引擎（如策略基线、合规检查等）。

### 验收标准

- 对典型 Debian 镜像（如基于 debian:stable 的 rootfs OCI tar）：
  - `loupe package -i debian.tar -o json` 能输出包含 OS 与 dpkg 包的软件清单；
  - `loupe package -i debian.tar --with-vuln -d vuln.db -o json` 能输出漏洞列表，字段与 Alpine 模式保持一致；
  - `loupe scan -i debian.tar -d vuln.db -o table`（如已实现 `scan` 命令）能输出表格形式的漏洞报告。
- OS 识别正确：
  - 能通过 `/etc/os-release` 或 `/etc/debian_version` 识别 family 为 `debian`，并解析版本号；
- 包清单完整性：
  - 能从 `var/lib/dpkg/status` 等文件中解析出绝大多数已安装包，包含名称、版本、arch、源仓库（如可获取）；
- 漏洞匹配：
  - 至少接入一个 Debian 相关漏洞源，将 deb 包与漏洞记录正确关联；
  - 在测试镜像中包含已知有漏洞的 deb 包时，能在报告中看到对应漏洞记录；
- 多发行版兼容：
  - 对 Alpine 镜像保持原有行为不变；
  - 在混合场景下（如非 Alpine/非 Debian）能给出“暂不支持的 OS 家族”提示。

### 技术路径

#### 1. analyzer 层扩展：Debian OS 与 dpkg 包

- 在 [`internal/analyzer`](internal/analyzer/types.go:1) 中：
  - 扩展 `OSInfo` 结构，确保能表达 Debian family（如 `Family` 字段支持 `debian`），以及 `ID`、`IDLike` 等信息；
  - 确认现有字段能覆盖 Debian 需求，必要时新增 `Codename` 等属性。
- 新增 Debian OS analyzer（[`internal/analyzer/debian.go`](internal/analyzer/debian.go:1)）：
  - 读取 `/etc/os-release`，优先使用其中的 `ID`、`VERSION_ID`、`VERSION_CODENAME`；
  - 当 `os-release` 不存在时，回退解析 `/etc/debian_version`；
  - 将结果映射为 `OSInfo`，`Family` 固定为 `debian`；
  - 与 Alpine OS analyzer 保持一致的返回/错误语义。
- 新增 dpkg 包 analyzer（[`internal/analyzer/debian_packages.go`](internal/analyzer/debian_packages.go:1)）：
  - 解析 `var/lib/dpkg/status` 文件：
    - 提取 `Package`、`Version`、`Architecture`、`Status`、`Source` 等字段；
    - 忽略未安装/已移除状态的条目，仅保留 `install ok installed`；
  - 将结果映射为统一的包结构列表，为 inventory 层复用。

#### 2. inventory 层扩展：支持多 family

- 在 [`internal/inventory/types.go`](internal/inventory/types.go:1) 中：
  - 确认 `OS.Family` 支持 `debian` 值，并在文档注释中补充；
  - 为 `Package.Type` 增加 `deb`（或 `dpkg`）类型枚举；
  - 用注释明确 `apk` 对应 Alpine，`deb` 对应 Debian。
- 在 [`internal/inventory/builder.go`](internal/inventory/builder.go:1) 中：
  - 扩展 `BuildInventory` 逻辑：
    - 根据 analyzer 返回的 OS family，选择对应的包 analyzer 流程；
    - 对 `Family == alpine` 时走现有 apk 分支，对 `Family == debian` 时调用 Debian analyzer；
  - 确保输出的 `Inventory` 在字段语义上对 Alpine/Debian 一致。

#### 3. vulndb 扩展：Debian 漏洞源与模型对齐

- 在 [`internal/fetcher/fetcher.go`](internal/fetcher/fetcher.go:1) 中：
  - 为 `SourceID` 增加 `debian` 与 `osv_debian` 等标识；
- 新增 Debian 漏洞 fetcher：
  - [`internal/fetcher/debian.go`](internal/fetcher/debian.go:1)：
    - 支持从 Debian 安全公告 JSON/YAML 源或 OSV API 中拉取 debian 相关漏洞；
    - 复用现有 HTTP 客户端、缓存控制逻辑；
    - 输出 `RawAdvisory` 列表。
- 在 [`internal/vulndb/types.go`](internal/vulndb/types.go:1) 中：
  - 确认 `Ecosystem` 字段能表达 deb 包（如使用 `deb` 或 `debian`）；
  - `OSFamily` 字段支持 `debian`，并与 inventory 对齐；
  - 必要时为 Debian 增加仓库字段约定（如 `main`、`security`）。
- 在 [`internal/vulndb/debian.go`](internal/vulndb/debian.go:1) 中新增解析器：
  - 将 Debian 源格式解析为 `Vulnerability` 与 `AffectedPackage`：
    - 包名与版本约束遵循 Debian 的版本语义；
    - 为版本约束字段提供统一格式（如 `<= 1.2.3-1` 等）；
  - 保证与 Alpine/NVD 场景共存，不破坏现有 schema。

#### 4. matcher 扩展：Debian 版本与匹配逻辑

- 在 [`internal/matcher/matcher.go`](internal/matcher/matcher.go:1) 中：
  - 扩展 `Service` 或内部逻辑，支持对 `OS.Family == debian` 的 `Inventory` 执行匹配；
  - 确保接口对调用方保持不变（仍然只传入 `Inventory`）。
- 在 [`internal/matcher/alpine.go`](internal/matcher/alpine.go:1) 与新建 [`internal/matcher/debian.go`](internal/matcher/debian.go:1) 中：
  - 将 Alpine 与 Debian 的版本比较与过滤逻辑解耦；
  - Debian 版本比较可以先采用简化实现：
    - 解析版本字符串中的 epoch、upstream、debian revision（如 `1:1.2.3-4`）；
    - 支持 `<=`、`<`、`>=`、`>`、`=` 前缀；
    - 不覆盖 dpkg 的全部复杂语义，无法解析时保守认为“可能受影响”。
- 在 [`internal/vulndb/types.go`](internal/vulndb/types.go:107) 中：
  - 复用 `PackageKey` 与 `MatchedVuln` 结构，新增注释说明 Debian 用法；
- 确保 matcher 对 Alpine 与 Debian 使用相同的数据流与错误语义（如不支持的 family 返回统一错误类型）。

#### 5. report 与 CLI：统一多发行版输出

- 在 [`internal/report/types.go`](internal/report/types.go:1) 与相关实现中：
  - 确认 `VulnReport`、`PackageWithVulns` 等结构无需因 Debian 做大改动，只需保证 OS family 与 version 展示清晰；
- 在 [`internal/report/json.go`](internal/report/json.go:1) 中：
  - 确保 JSON 输出中包含 `os.family` 与 `os.version` 字段，区分 Alpine 与 Debian；
- 在 [`internal/report/table.go`](internal/report/table.go:1) 中：
  - 表格输出中增加一列 OS family 或在标题中注明当前扫描 OS；
- 在 [`cmd/package.go`](cmd/package.go:1) 与 [`cmd/scan.go`](cmd/scan.go:1) 中：
  - CLI 行为保持不变，对 Debian 镜像无需额外参数；
  - 帮助文档中更新支持的 OS 列表为“Alpine、Debian”。

#### 6. 端到端流程与 Mermaid

- 多发行版支持的数据流：

```mermaid
flowchart LR
    A[输入 OCI tar 文件] --> B[provider 解析镜像层]
    B --> C[extract 合成文件系统视图]
    C --> D[analyzer 检测 OS family]
    D --> D1[analyzer Alpine 分支处理 apk 包]
    D --> D2[analyzer Debian 分支处理 dpkg 包]
    D1 --> E[inventory 构建统一清单]
    D2 --> E
    E --> F[matcher 按包构造查询键并选择对应 family 匹配逻辑]
    F --> G[vulndb 查询受影响记录 支持 apk 与 deb 生态]
    G --> H[matcher 聚合生成漏洞命中列表]
    E --> I[report 组合 inventory 和漏洞命中]
    H --> I
    I --> J[JSON 或表格输出统一扫描报告]
```

#### 7. 测试与示例

- 准备测试数据：
  - 在 `testdata/debian/` 下放置：
    - `debian-sample.tar`：包含少量已知包的 Debian rootfs；
    - 对应的样本漏洞数据源（如 `debian-sample.json`），用于构建 `vuln-test-debian.db`；
- 单元测试：
  - analyzer：
    - 针对虚构 `os-release` 与 `debian_version` 内容，验证 Debian OS 识别与字段映射；
    - 针对简化的 `var/lib/dpkg/status` 样本，验证包解析逻辑；
  - vulndb：
    - 针对 Debian 漏洞源样本，验证解析与写入；
    - 验证按照 `PackageKey` 查询时能返回预期 Debian 漏洞；
  - matcher：
    - 构造 Debian `Inventory` 与对应的 `MatchedVuln` 样本，验证匹配与版本过滤逻辑；
  - report：
    - 验证在 Debian 场景下 JSON 与表格输出结构与字段完整性。
- 端到端测试：
  - `loupe package -i testdata/debian/debian-sample.tar -o json`：
    - 校验 OS family 为 `debian`，包列表包含预期 dpkg 包；
  - `loupe vulndb init -d testdata/debian/vuln-test-debian.db` + `loupe vulndb fetch --source debian -d testdata/debian/vuln-test-debian.db`：
    - 校验 DB 中存在与样本包对应的漏洞记录；
  - `loupe package -i testdata/debian/debian-sample.tar --with-vuln -d testdata/debian/vuln-test-debian.db -o json`：
    - 校验漏洞条目数量与关键字段；
  - 如已实现 `scan` 命令：`loupe scan -i testdata/debian/debian-sample.tar -d testdata/debian/vuln-test-debian.db -o table`：
    - 校验表格输出包含预期漏洞 ID、包名与严重等级。

### 阶段内里程碑

- **M0：Debian 软件清单支持**
  - analyzer 能识别 Debian OS family 与 version；
  - 能解析 `var/lib/dpkg/status` 并构建 Debian 包清单；
  - `loupe package -i debian.tar -o json` 输出 Debian OS + 包列表。

- **M1：Debian 漏洞数据库与匹配**
  - vulndb 接入至少一个 Debian 漏洞源，并完成解析与入库；
  - matcher 能对 Debian `Inventory` 中的包调用 `FindVulnsForPackage` 并返回 `MatchedVuln`；
  - 通过针对样本镜像与样本 DB 的测试，验证基本漏洞匹配能力。

- **M2：多发行版统一扫描体验**
  - CLI 与报告层在用户视角下对 Alpine 与 Debian 行为一致，仅 OS family 不同；
  - 支持在同一 CLI 与报告格式下查看 Alpine 与 Debian 的漏洞结果；
  - 对 Debian 场景下的错误与边界情况（如缺失 dpkg 状态文件、无漏洞命中等）提供清晰提示。
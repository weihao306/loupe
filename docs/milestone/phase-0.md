## 阶段 0

### 目标

基于本地单个 Alpine OCI 镜像 tar，解析 OS 与已安装软件包信息，并以统一结构输出（JSON/表格），为后续漏洞扫描复用。

### 范围

**范围内：**
- 输入：本地单个 Alpine rootfs OCI 镜像 tar。
- 输出：包含 OS 与已安装包的软件包清单，至少支持 JSON 和表格输出。

**不在范围内：**
- 不从远程 registry 拉取镜像。
- 不集成漏洞数据库与匹配逻辑。
- 不做性能优化和缓存等高级特性。

### 验收标准

- 命令行：`loupe package -i /path/to/alpine.tar -o json` 能稳定运行，无 panic 或明显错误日志。
- 对典型 Alpine 镜像能识别：
  - OS 名称、版本等基本信息；
  - 若干已安装包（名称、版本、arch、来源仓库等）。
- 对异常输入（文件不存在、非 tar、layer 结构异常）有清晰错误信息。

### 技术路径

按现有目录分层实现：

- [`cmd/`](cmd/main.go)
  - 新增 `package` 子命令，负责参数解析与调用 app 层。
- [`internal/provider/`](internal/provider/.gitkeep)
  - 基于 OCI tar 的 `ImageProvider`：解析 manifest/config/layers，提供 `ListLayers`、`OpenLayer` 等接口。
- [`internal/extract/`](internal/extract/.gitkeep)
  - 在 provider 之上重建文件系统视图，至少支持读取 `etc/os-release`、`lib/apk/db/installed`。
- [`internal/analyzer/`](internal/analyzer/.gitkeep)
  - OS analyzer：识别 Alpine 及版本；
  - apk analyzer：解析 `lib/apk/db/installed` 得到包清单。
- [`internal/inventory/`](internal/inventory/.gitkeep)
  - 定义 OS / Package 统一模型；
  - 提供从 analyzer 结果构建 `Inventory` 的转换逻辑。
- [`internal/report/`](internal/report/.gitkeep)
  - 基于 `Inventory` 实现 JSON / 表格输出。
- [`internal/app/`](internal/app/.gitkeep)
  - 串联 provider → extract → analyzer → inventory → report。

### 详细子任务

#### 1. CLI 设计

- 命令：
  - `loupe package`：构建软件包清单。
- 参数：
  - `-i, --input`：必选，OCI tar 路径；
  - `-o, --output`：可选，`table`/`json`，默认 `table`；
  - `--os-only`：可选，仅输出 OS 信息。
- 在 [`cmd/main.go`](cmd/main.go:1) 中集成，解析参数并构造 `app.PackagesRequest`。

#### 2. provider：OCI tar 读取

- 在 [`internal/provider`](internal/provider/image.go:1) 定义：
  - `ImageProvider`：`ListLayers`、`OpenLayer` 等；
  - `LayerReader`：对单个 layer tar 的遍历与文件读取。
- 实现 tar provider：
  - 从本地路径打开 tar；
  - 支持标准 OCI layout（`manifest.json` 或 `oci-layout` + `index.json`）；
  - 能按顺序访问 rootfs layers。
- 阶段 0 仅支持：
  - 单架构、单 manifest 场景；
  - 能读取 rootfs 关键元信息文件即可。

#### 3. extract：FS 视图与关键文件

- 在 [`internal/extract`](internal/extract/fsview.go:1) 定义：
  - `FSView` 接口，支持按路径读取“合成后”的文件内容。
- 按 layer 顺序合成：
  - 普通文件/目录覆盖；
  - whiteout 处理可简化或留 TODO。
- 提供高层 API：
  - 读取 OS 识别文件（`/etc/os-release`、`/etc/alpine-release`）；
  - 读取 apk 包数据库（`/lib/apk/db/installed`）。

#### 4. analyzer：OS 与软件包

- 在 [`internal/analyzer`](internal/analyzer/types.go:1) 中：
  - 定义 `OSInfo` 等基础结构。
- OS analyzer（[`internal/analyzer/alpine/os.go`](internal/analyzer/alpine/os.go:1)）：
  - 解析 `/etc/os-release`、`/etc/alpine-release`，提取 `ID`、`VERSION_ID` 等。
- apk analyzer（[`internal/analyzer/alpine/package.go`](internal/analyzer/alpine/package.go:1)）：
  - 解析 `installed` 文件，提取包名、版本、arch、来源仓库等；
  - 返回包结构列表。
- 输出对接 inventory 模型。

#### 5. inventory：统一模型与构建

- 在 [`internal/inventory`](internal/inventory/types.go:1) 中定义：
  - `OS`：name、version、family、id_like 等；
  - `Package`：name、version、arch、type（apk）、source、layerID（可选）等；
  - `Inventory`：包含一个 OS 与多个 Package。
- 在 [`internal/inventory/builder.go`](internal/inventory/builder.go:1) 中实现：
  - `BuildInventory(fsView)`：依赖 OS analyzer 与 apk analyzer 构建 `Inventory`。

#### 6. report：输出格式

- 在 [`internal/report/json.go`](internal/report/json.go:1) 中：
  - `RenderJSON(inventory.Inventory, io.Writer)`：稳定字段命名。
- 在 [`internal/report/table.go`](internal/report/table.go:1) 中：
  - `RenderTable(inventory.Inventory, io.Writer)`：
    - 使用标准库输出简易表格；
    - 列示例：name、version、arch、type、source。
- 在 [`internal/report/report.go`](internal/report/report.go:1) 中：
  - 定义 `Renderer` 接口及 JSON/table 渲染选择逻辑。

#### 7. app：流程编排

- 在 [`internal/app/package.go`](internal/app/package.go:1) 中新增 `PackagesService`：
  - 创建 tar provider；
  - 构建 FS 视图；
  - 构建 inventory；
  - 调用 report 输出。
- 统一错误处理与日志：
  - 输入文件不存在/不可读；
  - tar 格式异常；
  - 未识别到支持的 OS；
  - 未解析到任何包（记录 warning）。
- `cmd` 层只做参数解析与调用 app，业务逻辑封装在 internal。

#### 8. 测试与示例

- 在 `testdata/` 准备简单 Alpine 镜像 tar。
- 单元测试：
  - provider：给定小型 tar，验证 layer 与关键文件访问；
  - analyzer：针对虚构 `os-release`、`installed` 内容验证解析；
  - inventory：验证聚合结果结构。
- 端到端测试：
  - `loupe packages -i testdata/alpine.tar -o json`，校验输出结构与关键字段。

### 阶段内里程碑

- **M0：最小端到端通路**
  - CLI 能接收 tar 路径；
  - provider 能读取 tar 并暴露基本文件访问；
  - analyzer 仅识别 OS 信息；
  - report 只输出 OS 信息（JSON）。

- **M1：完整 apk 包清单**
  - extract 能构建基本 FS 视图；
  - analyzer 能解析 apk 包数据库；
  - inventory 与 JSON 输出打通；
  - CLI 支持 `-o json` 输出完整包清单。

- **M2：体验与健壮性**
  - 支持 `-o table`；
  - 完善错误信息与 `loupe packages -h` 帮助文案；
  - 增加常见异常测试与友好提示。
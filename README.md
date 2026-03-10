# loupe

## 介绍

“逐步迭代、易扩展、开发难度可控”的容器镜像漏洞扫描工具

## 项目结构

```
cmd/                        # CLI 入口
internal/app/               # 扫描编排
internal/provider/          # tar/docker/containerd providers
internal/extract/           # 层读取、文件提取、whiteout(后续)
internal/analyzer/          # os + dpkg/apk/rpm 分析器
internal/inventory/         # 统一包/OS模型
internal/vulndb/            # 存储(SQLite)与查询
internal/fetcher/           # 数据源同步与规范化
internal/matcher/           # 漏洞匹配
internal/report/            # table/json/sarif 输出
pkg/                        # 可对外复用的库（若需要）
```

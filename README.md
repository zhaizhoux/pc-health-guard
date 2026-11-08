# pc-health-guard

**本机报错与文件损坏巡检工具** —— 一个零第三方依赖、纯本地运行的 Python CLI。

它同时回答两个问题：

1. **本机最近报了什么错？** 扫描应用日志里的报错行，并读取 Windows 事件日志（Application / System 的「严重」「错误」事件）或 Linux `journalctl`。
2. **文件是不是坏了？** 用 SHA-256 基线发现文件丢失/被改写/被截断，再用文件头尾签名识别「文件还在但内容已经损坏」的情况（下载中断、坏道写入、扩展名被改写、全零填充等）。

所有数据只留在本机，不联网、不上传、不依赖任何服务。

---

## 能检测什么

| 类别 | 检测内容 | 典型场景 |
| --- | --- | --- |
| 本机报错 | 日志中的 `ERROR` / `FATAL` / `Traceback` / 磁盘与校验错误关键词 | 程序崩溃、驱动报错、服务反复失败 |
| 本机报错 | Windows 事件日志严重/错误事件（含 EventID、来源、时间） | 蓝屏前兆、应用崩溃、磁盘 I/O 错误 |
| 文件完整性 | 文件丢失、大小变化、SHA-256 指纹变化、新增文件、无法读取 | 误删、被篡改、掉电后写入不完整 |
| 文件内容 | 文件头/尾签名不符、缺少结束标记、0 字节、开头全 `0x00` | 图片打不开、ZIP/PDF 损坏、坏道写入 |
| 系统状态 | 各固定分区可用空间过低、分区无法访问 | 空间耗尽导致写入失败、掉盘 |

支持 PNG / JPEG / GIF / BMP / TIFF / PDF / ZIP(含 jar、whl、apk、epub) / GZIP / 7z / RAR / SQLite / PE(exe、dll) / ELF / WAV / MP4 / OLE(doc、xls) 等常见格式。

## 安装

需要 Python 3.9+，无其他依赖。

```bash
# 方式一：直接用源码（无需安装）
git clone https://github.com/zhaizhoux/pc-health-guard.git
cd pc-health-guard
python -m healthguard --help

# 方式二：安装为命令
pip install -e .
healthguard --help
```

## 快速开始

```bash
# 1) 为重要目录建立基线快照（记录每个文件的大小、时间、SHA-256）
python -m healthguard baseline --path D:/data --path D:/photos

# 2) 任何时候检查一次：文件丢了？被改了？内容坏了？
python -m healthguard check --path D:/data

# 3) 查看本机最近 24 小时的报错（应用日志 + 系统事件日志）
python -m healthguard errors --log C:/myapp/logs --hours 24

# 4) 一键全量巡检：报错 + 完整性 + 格式 + 磁盘，并生成 Markdown/JSON 报告
python -m healthguard scan --path D:/data --log C:/myapp/logs
```

`scan` / `check` / `errors` / `magic` 默认会把报告写到 `~/.healthguard/reports/`，同时在终端打印摘要。加 `--json` 可把结构化结果输出到 stdout 便于二次处理。

## 命令参考

| 命令 | 作用 | 常用参数 |
| --- | --- | --- |
| `baseline` | 建立文件指纹基线 | `--path`（可重复）、`--output` |
| `check` | 与基线比对 + 格式头校验 | `--path`、`--baseline`、`--no-magic` |
| `errors` | 日志报错与系统事件日志 | `--log`（可重复）、`--hours`、`--all`、`--no-system`、`--no-state` |
| `magic` | 只做文件内容/格式损坏检查 | `--path`（可重复） |
| `scan` | 上述全部 + 磁盘空间检查 | `--path`、`--log`、各 `--no-*` 开关 |

通用参数（放在子命令之后）：`--json`、`--quiet`、`--no-report`、`--report-dir`。
全局参数（放在子命令之前）：`-c/--config`、`--state-dir`、`--version`。

日志扫描默认**增量**：状态文件记录每个日志已读到的位置，定时巡检不会重复报同一条错误；日志轮转会自动重置游标。用 `--all` 强制重扫全文，`--no-state` 完全不读写状态。

### 退出码

| 码 | 含义 |
| --- | --- |
| 0 | 未发现中/高危问题 |
| 1 | 发现中危问题 |
| 2 | 发现高危问题 |
| 3 | 配置或用法错误 |

可直接用于计划任务 / CI / 脚本告警，例如：`healthguard scan ... && echo OK || 触发通知`。

## 配置

复制 `examples/healthguard.example.json` 为 `healthguard.json`（当前目录）或 `~/.healthguard/healthguard.json`，之后命令行只需 `healthguard scan`。也可以用 `-c` 指定任意路径。命令行传入的 `--path` / `--log` / `--hours` 会覆盖配置。

主要字段：

- `watch_paths`：要建立基线 / 做内容检查的目录
- `log_paths`：要扫描的日志文件或目录
- `excludes`：glob 排除规则（默认已排除 `.git`、`node_modules`、缓存、系统交换文件等）
- `error_patterns`：自定义报错正则
- `event_log_hours` / `max_events` / `max_matches`：回溯时间与数量上限
- `max_file_mb`：超过该大小的文件跳过哈希（0 表示不限制）
- `check_magic`：是否启用格式头校验

## 定时巡检

Windows 计划任务（每天 09:00）：

```bat
schtasks /Create /TN "HealthGuard Daily" /SC DAILY /ST 09:00 ^
  /TR "python -m healthguard scan -c C:\tools\healthguard.json --quiet"
```

Linux / macOS cron：

```cron
0 9 * * * cd /opt/pc-health-guard && python -m healthguard scan -c ~/.healthguard/config.json --quiet
```

报告默认落在 `~/.healthguard/reports/`，`--quiet` 只是不打印终端摘要，不影响报告生成。

## 工作原理

1. **基线层**：遍历目录，记录 `size / mtime_ns / SHA-256`，保存为 JSON。再次检查时逐文件重算，区分「丢失 / 大小变化 / 指纹变化 / 新增 / 无法读取」。
2. **结构层**：按扩展名读取文件头 magic bytes 与尾部结束标记（如 PNG `IEND`、PDF `%%EOF`、ZIP EOCD、JPEG `FFD9`），另外识别 0 字节和整段 `0x00` 填充。这能抓住基线建立之前就已经损坏的文件。
3. **报错层**：正则增量扫描日志文件；Windows 调用 `Get-WinEvent` 取 Application/System 的 Level 1/2 事件，Linux 用 `journalctl -p err`。任何一路不可用都会自动降级并在报告里注明原因。

## 隐私与局限

- 报告包含**本机绝对路径和日志片段**，属于敏感信息。默认写入 `~/.healthguard/`，且 `.gitignore` 已排除报告、基线和状态文件；请勿把报告贴到公开场合。
- 格式头校验只验证结构签名，不逐块校验 CRC（例如 ZIP 中央目录、PNG 每个 chunk），也不会真正解码文件；如需更强验证，可在此基础上扩展。
- 哈希基线只能发现「与基线相比的变化」，不能判断基线建立时文件是否已经损坏——所以请配合 `magic` 检查一起用。
- 本工具**不能替代** S.M.A.R.T. 硬盘健康检测、坏道扫描、备份与杀毒软件。它定位为轻量日常巡检与早期预警。
- 部分系统事件日志需要管理员权限；权限不足时会跳过并在报告的「说明」中给出提示。

## 开发

```bash
python -m unittest discover -s tests -v
python -m healthguard magic --path examples --no-report
```

CI 覆盖 Ubuntu / Windows / macOS 与 Python 3.9 / 3.11 / 3.13。

```
healthguard/
  cli.py        命令行与命令编排
  config.py     配置、状态目录、排除规则
  errors.py     日志增量扫描 + 系统事件日志
  integrity.py  SHA-256 基线建立与比对
  magic.py      文件头尾签名校验
  hashing.py    分块哈希
  system.py     磁盘空间与运行环境
  report.py     终端 / Markdown / JSON 报告与退出码
tests/          单元测试（不依赖网络与管理员权限）
```

## License

MIT — 见 [LICENSE](LICENSE)。

# LogChecker

sdsLogChecker 是一个 Python 日志检查工具，用于从日志平台批量下载 Transaction/Auth 日志，按配置的时间窗口和规则分析异常，并生成统计文件。分析结果还会尝试通过 UDP 组播发送给监控端。

当前目录包含程序、配置和说明文件。

## 功能概览

- 支持按配置从日志查询接口下载日志。
- 支持只分析本地已有日志，适合离线排查。
- 支持 Transaction 和 Auth 两套配置顺序执行。
- 支持按交易时间窗口、节假日、工作日过滤日志。
- 支持自定义规则统计。
- 支持 Transaction 专项检查：开闭市流程校验、丢包乱序、超过 64K 组播包、校验和错误、异常报错、WARN/ERROR 未匹配项输出。
- 支持把分析结果封装为监控消息并通过组播发送。

## 目录结构

```text
.
├── analyzer
    ├── auth_analyzer.py                # Auth日志分析
    ├── tx_analyzer.py                  # Transaction日志分析
├── common
    ├── base_analyzer.py                # 日志分析基类
    ├── constants.py                    # 常量
├── utils
    ├── download.py                     # 日志下载与落地
    ├── MultiCastConnection.py          # UDP 组播发送
    ├── timeUtils.py                    # 时间校验
├── log_checker.py                      # 日志检查、统计和结果上报
├── parseconfig_transaction.properties  # Transaction 下载和检查配置
├── parseconfig_auth.properties         # Auth 下载和检查配置
└── README.md                           # 使用说明
```

## 环境要求

- Python 3.7+
- Python 依赖：requests

```bash
python3 -m pip install requests
```

## 快速开始

进入主程序目录：

```bash
cd sdsLogChecker-V1.1
```

按需修改配置文件：

- `parseconfig_transaction.properties`
- `parseconfig_auth.properties`

运行：

直接运行时，程序会自动调用 `utils/download.py` 下载日志，然后依次完成 Transaction、Auth 的检查和组播上报：

```bash
python3 log_checker.py
```

执行顺序为：

```text
parseconfig_transaction.properties：下载 -> 检查 -> 上报
parseconfig_auth.properties：下载 -> 检查 -> 上报
```

某个配置文件不存在时会跳过。也可以通过 `--config` 单独运行一套配置：

```bash
# 只运行 Transaction
python3 log_checker.py --config parseconfig_transaction.properties

# 只运行 Auth
python3 log_checker.py --config parseconfig_auth.properties
```


## 运行模式

### 只分析本地日志

```properties
downloadSwitch=N
source_output_dir=/path/to/input-data
analysized_output_dir=/path/to/output-res
```

```bash
python3 log_checker.py 
```

此模式只分析 `source_output_dir` 下的 `.txt` 文件。

### 下载并分析日志

默认运行 `log_checker.py` 即会先下载再分析：

```properties
downloadSwitch=Y
downloadUrl=http://example.com/rest/v4/union/_q
download_source=elasticsearch-1_cluster:aums.hq.app.log*
download_paths=/level2/log/auth/all.log
source_output_dir=/path/to/input-data
analysized_output_dir=/path/to/output-res
```

下载完成后会继续执行分析。

## 输入日志格式

本地日志文件按行读取，每行需要是一个 JSON 对象，至少包含：

```json
{"hostname": "host-name", "hostip": "172.39.11.71", "message": "2026-06-15 09:15:03.504 [Thread-1] ..."}
```

当前代码按 `message` 字段开头的日期和时间解析日志：

- 日期格式：`YYYY-MM-DD`
- 时间格式：`HH:MM:SS.sss`


## 重要配置项

| 配置项 | 说明 |
| --- | --- |
| `host_ip` | 当前检查器上报使用的主机标识 |
| `soure_log_file_name` | 上报结果中的文件名标识，注意代码里字段名是 `soure` |
| `downloadSwitch` | 是否跳过下载 |
| `downloadUrl` | 日志查询接口地址 |
| `download_source` | 查询的日志索引或 source |
| `download_paths` | 查询的日志路径，多个路径用逗号分隔 |
| `source_req_size` | 单次查询返回条数 |
| `todayLog` | `Y` 使用配置时间，时间格式为`%H:%M:%S`；`N` 使用配置时间，格式 `%Y-%m-%d %H:%M:%S` |
| `oneLog` | `Y` 多主机合并为当天 `_all.txt`；`N` 每个 IP 单独生成日志文件 |
| `start_download` / `end_download` | 下载时间范围，格式 `%H:%M:%S` 或 `%Y-%m-%d %H:%M:%S` ，结合 `todayLog` |
| `source_output_dir` | 原始日志保存或读取目录 |
| `analysized_output_dir` | 分析结果输出目录 |
| `check_today` | 是否只检查当天的日志；`Y` 检查当天00:00:00后的日志 |
| `start_analysis` / `end_analysis` | 日志分析时间窗口，格式 `%H:%M:%S`，支持跨天，需跨天配置`check_today`为 `N`|
| `onlyWeekDay` | `Y` 排除周末；`N` 不排除周末 |
| `holiday` | 需要排除的日期列表 |
| `local_host` | 发送组播使用的本地网卡 IP |
| `multicast_group` / `multicast_port` | 组播地址和端口 |
| `ip@<ip>` | 下载日志时的 IP 到主机名映射 |

## Transaction 专项配置

`parseconfig_transaction.properties` 支持额外检查项：

| 配置项 | 说明 |
| --- | --- |
| `exclude_keywords` | 后续分析时需要过滤的正常⽇志关键语句，多个用逗号分隔, 若出现则输出到exclude_<日期>.txt |
| `market@<hostname>` | 分析日志时需要校验的市场，格式为`市场名:1`或`市场名:2`。1：开启实时接收、逐笔落地、扫描和回补功能，2：开启实时接收、逐笔落地功能，默认各个市场开启实时接收和回补，例如`SHTick:1` |
| `close_check@<hostname>` | 格式`市场名:秒数`，检查指定主机和市场的 Scan 模块，从停止到完全关闭是否超出了配置的时间阈值 |

### Transaction告警规则

主程序内置的主要规则包括：

- `open finish`
- `start`
- `Send login message successful`
- `Login successful`
- `Subscribe successful`
- `Received Eos message`
- `close finish`
- `has been stopped`
- `Scan timeout`
- `key generate failed`
- `auth error`
- `discarded`
- `timeout`
- `lost`
- `ipSwitch`
- `Topic status error`
- `validCheckSum`
- `excepted msgSeq`
- `Message length error`
- `Send subscribe request failed`
- `subscribe * error`
- `Exception`

开闭市流程关键字未正常出现则告警，其他关键字出现则告警，关键字说明详见https://ewps.uap.sse.com.cn/weboffice/l/sZXbfHgHi7coa


## Auth 专项配置

`parseconfig_auth.properties` 支持动态配置需匹配的关键字与检验规则：

| 配置项 | 说明 |
| --- | --- |
| `alarm.<index>.keyword` / `check.<index>.keyword` | 匹配日志的正则表达式，若包含捕获组 `(\S+)` 会自动提取用户或关键字段进行二级分组统计 |
| `alarm.<index>.statisticsInfo` / `check.<index>.statisticsInfo` | 规则对应的统计描述信息 |
| `alarm.<index>.filtedLogNamePrefix` / `check.<index>.filtedLogNamePrefix` | 过滤日志文件前缀，命中日志将保存到 `filter/<前缀>_<文件名>` |
| `alarm.<index>.threshold` / `check.<index>.threshold` | 触发阈值。对于普通规则总条数达到阈值即触发；对于包含二级用户分组的多用户规则，要求单人达到阈值且这类用户累计达到阈值时才触发（仅 `alarm` 会亮红灯告警） |
| `alarm.<index>.requireProcess` / `check.<index>.requireProcess` | 是否为流程校验项（`true`/`false`）。为 `true` 时检查该流程是否按期出现；未出现时，`alarm` 级别会触发红灯告警，`check` 级别仅在当日统计文件中汇总输出 |

### Auth告警规则

主程序内置的主要规则包括：

- `user.txt name length error: (\S+)`
- `(\S+) decrypt error`
- `(\S+) time is error`
- `(\S+) auth:encrypt error`
- `System start`
- `Exception`
- `(\S+) cert load error`
- `(\S+) auth:decode error`
- `(\S+) auth:cert error`
- `(\S+) auth:param error`
- `(\S+) auth:version error`
- `(\S+) crpty data password.*not equals.*`
- `crpty data name.*not equals (\S+)`
- `(\S+) authType.*not equals`
- `cannot find user (\S+)`

其中 `alarm.*` 规则命中并达到阈值时会把本次分析结果标记为异常亮红灯，`check.*` 规则仅做当日汇总统计输出。关键字说明详见https://ewps.uap.sse.com.cn/weboffice/l/sZXbfHgHi7coa


## 输出结果

每个输入 `.txt` 会生成一个独立结果目录：

```text
<analysized_output_dir>/<输入文件名去后缀>/
└── statistics_<输入文件名去后缀>.txt
└── filter #保存过滤的异常日志
```

统计文件会包含：

- 命中日期。
- 告警类别统计。
- 首次和末次出现时间。
- 二级分组统计，例如 IP 地址、vendor、category、正则模式。
- 各 hostname 命中次数。
- transaction 开闭市关键字缺失提示。

部分规则还会输出过滤后的原始日志片段到 `filter/` 子目录。


## 组播上报

分析完成后，程序会构造如下结构并发送：

```json
{
  "host": "Static_File",
  "item": [
    {
      "key": "staticFileInfo",
      "value": [
        {
          "ip": "logCheckerIp",
          "file_name": "tx_log_checker",
          "reason": "...",
          "code": 0,
          "state": 1
        }
      ]
    }
  ]
}
```

如果组播发送失败，程序只打印 `组播发送失败（可忽略）`，不会中断分析。

## 常见问题

### 为什么没有分析任何文件？

- 确认 `source_output_dir` 存在且目录下有 `.txt` 文件。
- 如果 `oneLog=Y`，代码只分析当天日期开头的文件，例如 `2026-07-09_all.txt`。
- 确认日志 `message` 字段开头能被解析为日期和时间。

### 为什么下载结果为空？

- 确认 `downloadUrl`、`download_source`、`download_paths`、`ip@<ip>` 配置正确。
- 确认 `start_download` / `end_download` 或 `todayLog` 计算出的时间范围内有数据。
- 确认 `source_req_size` 没有设置得过小。

### 为什么组播没有收到？

- 确认 `local_host` 是本机可用网卡 IP。
- 确认 `multicast_group` 和 `multicast_port` 与接收端一致。
- 本地调试可以先把 `local_host` 配为 `127.0.0.1`，并关注控制台是否有发送失败提示。

### 如何检查每日分析结果？

- 确认 `source_output_dir` 目录下当天日志已下载。
- 检查脚本日志，`analysis: * start`和`analysis: * end`成对出现，组播发送正常。
- 确认 `statistics_<日期>.txt` 无异常信息。

## 版本修订记录

### V1.1

- 将单配置运行模式升级为依次读取 `parseconfig_transaction.properties` 和 `parseconfig_auth.properties`，支持 Transaction、Auth 分别下载、分析和组播上报。
- 适配新的日志查询接口、查询参数和返回数据结构，支持通过 `download_source`、`download_paths` 配置日志来源和路径。
- 分离日志检查工具落地与检查模块，落地部分各模块使用相同代码download.py。
- 新增 Auth 日志检查，支持配置文件自定义校验关键字和校验规则。
- 整理配置项，添加对应注释。

### V1.0

- 初始单配置版本，支持通过 `parseconfig_day.properties` 下载并分析 Transaction 日志。
- 支持按时间窗口、工作日和节假日过滤日志，生成统计结果和过滤后的日志文件。
- 支持各市场开市流程校验、各市场闭市流程校验、认证异常、连接异常、数据集群主题状态查询异常和出现Exception等告警规则。
- 支持自定义正常日志排除规则、异常结果汇总及 UDP 组播上报。
# sdsLogChecker

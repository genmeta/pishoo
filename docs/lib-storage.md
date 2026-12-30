# Lib 私有卷和 /db

同一身份下，同一个包的开发版和商店版共用业务卷。切换版本后读不到原文件，先检查新组件能否访问 `/db`。宿主按最终 WASM 的实际导入授予目录句柄。源码中显式调用的接口和依赖间接引入的接口都计入。

| 导入 `pishoo:host/db` | 导入 `pishoo:host/fs` | WASI `/db` | 组件如何访问数据 |
|---|---|---|---|
| 否 | 否 | 预打开，可读写 | WASI 文件操作，如 `File::open("/db/config.json")` |
| 是 | 否 | 未预打开 | `pishoo_sdk::db::HostDb` |
| 否 | 是 | 未预打开 | `pishoo_sdk::fs`，按作用域和文件 ID 访问 |
| 是 | 是 | 未预打开 | 两个宿主接口均可用 |

单独导入身份、签名或 WASI HTTP 接口不会关闭 `/db`。宿主识别带版本后缀的接口。使用受管存储时，应用不能用文件 ID 打开任意路径。

## 读取一份本地配置

以普通包 `lab/login` 为例。在隔离身份首次加载该包后，把以下非敏感示例保存到身份目录下的 `.volume/lab/login/config.json`。标准包和历史包沿用[既有路径映射](../src/package/files.rs)。宿主不会自动创建该配置文件。

```json
{
  "policy_origin": "http://127.0.0.1:18084"
}
```

将[示例模块 config.rs](../tests/fixtures/lib-http-probe/src/config.rs) 放入项目的 `wasm/src/`，在同目录的 `lib.rs` 声明 `mod config;` 并调用 `config::policy_origin()`。这个示例依赖 `serde_json`，最多读取 16 KiB 加一个用于判定超限的字节，只接受上述回环来源。换票前先检查读取结果。

| 结果 | 应用处理 |
|---|---|
| `Ok(origin)` | 使用受控地址。出站仍需[显式声明来源](wasi-http-lib.md)，服务端仍需核验调用者 |
| `config_not_found` | 组件在该路径找不到文件。核对实际执行的版本及目录授权，再检查文件是否存在 |
| `config_read_failed` | 检查权限、文件类型和读错误 |
| `config_too_large`、`config_invalid`、`policy_origin_invalid` | 检查长度、JSON 格式和业务字段 |

任何错误都应停止本次换票，保留原文件。不要在错误响应和日志中回显配置、凭据或会话正文。

## 升级与排查

在本机用 `RUST_LOG=warn,pishoo::sandbox::runtime=debug` 启动宿主，查看 `stage: lib_storage`。按 `package` 和 `version` 找到目标组件的加载记录，核对 `host_db`、`host_fs` 和 `db_preopened`。这条日志报告授予的能力，宿主不读取业务配置。

重启、升级、撤下开发版和卸载都会保留业务数据。撤下开发版不会撤销已提交的写入。引入 db 或 fs 前，先保留原文件，在受控环境导出必要字段，再经应用授权操作导入并核对。宿主不会把旧配置自动写入数据库或文件索引。测试不兼容的存储变更应使用隔离身份。

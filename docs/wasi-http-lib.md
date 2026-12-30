# 写一个能发 HTTP 请求的 Pishoo Lib

调用 `GET /http-demo/fetch`，Rust Lib 会用标准 WASI HTTP 请求百度首页 `https://www.baidu.com/`，返回上游状态码和正文大小。**把 `www.baidu.com` 写进包的域名列表后，首次调用即可访问。** 新增域名需要更新清单并重新部署。

网络声明从 Pishoo 0.9.5 起生效。建议安装 Pishoo 0.9.6 或更新的正式版。使用 Jade 0.1.6 及以上版本，可直接[创建项目、声明目标、部署和发布](https://github.com/genmeta/gmutils/blob/v0.9.6/jade/NETWORK.zh-CN.md)。下面的隔离测试适合没有开发身份的读者，无需启动常驻服务或准备开发者证书。

## 1. 先跑通，再改代码

在 Pishoo 源码仓库根目录运行。需要 Rust、OpenSSL 3、系统信任根，以及可以解析并直连 `www.baidu.com:443` 的网络。首次编译宿主需要下载依赖。

```sh
rustup target add wasm32-wasip2
sh tests/scripts/try-wasi-http.sh
```

按默认清单运行会向百度发送一次真实 HTTPS GET。示例不携带你的账号、Cookie 或访问令牌，只统计字节数，不保存或返回网页内容。

[脚本](../tests/scripts/try-wasi-http.sh)编译[示例源码](../tests/fixtures/lib-http-demo/wasm/src/lib.rs)。[测试程序](../tests/unit/server/tests/network/ordinary/tutorial.rs)建立临时身份和数据库，在内存中组装未签名开发 WAZ，通过宿主的开发部署入口安装，再按版本调用 Lib。结束后清理临时身份，不生成可发布的 WAZ。

成功时会看到类似输出，字节数随网页变化。测试要求上游返回 200 和非空正文。

```text
development | declared domains=["www.baidu.com"]
GET https://www.baidu.com/ -> 200 upstream=200 bytes=17143
```

想保留一份可编辑的副本，在 Pishoo 旁边新建项目。**如果已经有 `../http-demo`，只运行最后一条命令。**

```sh
sh tests/scripts/try-wasi-http.sh --init ../http-demo
sh tests/scripts/try-wasi-http.sh ../http-demo
```

把副本里 `jade.toml` 的 `domains` 改为 `[]`，重跑最后一条命令。宿主在解析百度域名前就会拒绝请求，示例输出 `403 host_denied`。恢复 `["www.baidu.com"]` 再运行即可访问。脚本只验证该包名、版本和这两种列表。换成自己的服务时，请同步修改测试预期。

## 2. 从示例改成自己的 Lib

| 文件 | 你要维护的内容 |
|---|---|
| [jade.toml](../tests/fixtures/lib-http-demo/jade.toml) | 包名、作者、发布版本、最低宿主版本和声明的域名 |
| [wasm/Cargo.toml](../tests/fixtures/lib-http-demo/wasm/Cargo.toml) | `cdylib` 组件，只需标准 `wasip2` 绑定。示例附带 Cargo.lock |
| [wasm/openapi.json](../tests/fixtures/lib-http-demo/wasm/openapi.json) | 对调用者公开的接口。填写相对路径 `/fetch`，普通包由宿主加上 `/http-demo` 前缀 |
| [wasm/src/lib.rs](../tests/fixtures/lib-http-demo/wasm/src/lib.rs) | 处理入站请求，构造出站请求，读取并转换上游响应 |

如果服务地址来自本地文件，先检查[私有卷导入表和配置读取示例](lib-storage.md)。读取配置与授权出站相互独立。

### 声明要访问的域名

下面是示例 `jade.toml` 的关键字段。改已有项目时合并进原来的表，保留其他必填字段。换服务时，清单中的域名与代码发起请求时的主机名要一致。

```toml
[package]
name = "http-demo"
version = "0.1.0"
pishoo = ">=0.9.5"

[network]
domains = ["www.baidu.com"]
```

- 省略整个 `[network]` 会保留旧版 DHttp 寻址。普通主机名可能被解释成 DHttp 身份。空列表 `domains = []` 才表示显式寻址且没有预先声明的域名。
- 最多声明 100 个精确来源。每个子域名单独列出。不要填裸 IP、通配符、DHttp 保留名、凭据、路径、查询或片段。大小写、IDNA、默认端口和末尾根点规范化后不能重复。
- 源项目只写 `domains`。打包工具在 [WAZ v2 清单](../WAZ.md#network-declaration-pishoo-095-and-later)中生成 `network.version = 1` 和 `package.pishoo-version`。不要手改已签名的包。
- 裸域名仅允许 HTTPS 443。明文 HTTP、其他端口或直接 IP 必须写成完整来源，例如 `http://api.internal:8080`、`https://[fd00::8]:8443`。端口范围为 1–65535。HTTPS 按原始域名或 IP 校验证书，明文 HTTP 不提供传输加密。
- 正式版和开发版各自使用当前执行版本的声明。升级、回退或开发版同版本替换后，以实际执行的包为准。安装和部署权限应只交给可信主体。入站 ACL 继续决定谁可以调用 Lib。
- 域名声明覆盖该主机的不同路径和常规 HTTP 方法。示例只发 GET 是组件自身的选择。不要把它做成接收任意 URL 的转发接口。

### 访问内网和本机服务

例如，多个集群可以在同一份 WAZ 中使用同一个服务名。

```toml
[network]
domains = ["https://policy.default.svc.cluster.local:8443"]
```

宿主所在网络要能解析并连接这个服务，服务证书须匹配声明的域名。升级宿主后，新旧包中已声明的域名均可解析到公网、RFC 1918 私网 IPv4、IPv6 ULA（`fc00::/7`）或回环（`127.0.0.0/8`、`::1`）。已发布的 0.9.6 仍会过滤普通域名的私网和回环解析结果。

例如，已声明的 `http://api.internal:8080` 在开发环境可由系统解析到 `127.0.0.1`，在集群内可解析到 `10.43.12.8`。两处都使用同一份 WAZ 和相同的 `Host: api.internal:8080`，无需添加 Pishoo 配置。显式 `http://localhost:8080` 仍只接受回环地址。链路本地、未指定和多播地址仍被拒绝。

已有域名的解析结果也可能变为本机地址。升级前请检查已安装 Lib 的域名，并确保本机服务独立校验调用凭据。

### 修改真实出站请求

打开 `fetch()`。访问 `https://www.baidu.com/` 需要分别设置协议、主机和路径。不要把入站 URL、Cookie、Authorization 或访客身份原样复制到外部请求。

```rust
request.set_scheme(Some(&Scheme::Https))
    .map_err(|_| ErrorCode::HttpRequestUriInvalid)?;
request.set_authority(Some("www.baidu.com"))
    .map_err(|_| ErrorCode::HttpRequestUriInvalid)?;
request.set_path_with_query(Some("/"))
    .map_err(|_| ErrorCode::HttpRequestUriInvalid)?;
```

`outgoing_handler::handle` 和响应 future 都可能返回错误。只有取得 `IncomingResponse` 后才有上游 HTTP 状态。示例的 `report()` 将宿主拒绝映射为 403，传输或读取失败映射为 502，这是该 Lib 自己的接口约定。实际业务可换成结构化错误。不要自动重发写请求，也不要在看到 401 或 403 后换地址或换协议。

`report()` 先保存上游状态，`body_size()` 分块统计正文，最多读 2 MiB 加 1 字节。释放子输入流后才调用 `IncomingBody::finish`，并检查尾部结果。JSON 等短响应适合有界读取。大文件、SSE 和模型流应逐段消费，不要把整条流放进内存。宿主不会自动跟随重定向。

使用 DHttp 时，当前身份写成 `~`，对端使用 `team.lab~` 或 `team.lab.dhttp.net`。显式模式下 `team.lab:443` 是普通主机和 TCP 端口，`team.lab.dhttp.net:443` 中的 443 是证书序列。当前宿主按原值校验证书序列，范围为 0–2147483647。部分旧宿主在设置地址时就拒绝大于 65535 的序列，不能去掉序列重试。DHttp 专用头不能用于普通 HTTP 请求。

### 编译自己的组件

在副本的项目根目录执行。

```sh
cargo build --locked --manifest-path wasm/Cargo.toml --release --target wasm32-wasip2
```

产物通常是 `wasm/target/wasm32-wasip2/release/http_demo.wasm`。它还需要打包步骤才能部署。示例采用 `wasm/openapi.json`，其 `info.version` 必须等于包版本。用 Jade 0.1.6 执行 `jade create my-service --template api` 时，模板会生成 `pishoo = ">=0.9.5"` 和空的 `domains`，按需填写目标即可。旧项目迁移前先核对手写的 DHttp 短名。可保留模板的 `jade:routes` 并更新路由，或者删掉该段改用这个 JSON 文件。两种来源只能选一个。

## 3. 核对结果

在自己的 Jade 项目里执行 `jade build --json`，确认 `result.addressing.mode` 为 `"explicit"`，再核对 `result.addressing.domains`。使用已在 Pishoo 上监听的开发身份执行 `jade deploy`。如果从教学副本开始，先把示例作者 `alice` 改成自己的开发身份，并为自己的应用选用唯一包名。修改后的项目直接使用 Jade，教学脚本只接受原来的固定示例。

在 Workspace 的已安装包详情里查看对应版本的声明域名。实际部署前还要核对运行中的宿主版本和安装回执中的包身份、版本、`package_sha256`。已有兼容的未签名开发 WAZ 时，参照[开发部署说明](jade-deploy.md)使用 `jade deploy --path`。上面的脚本只在临时身份中运行。

| 示例返回 | 如何定位 |
|---|---|
| `403 host_denied` | 核对实际运行版本的域名、请求协议和端口。未声明时改包并重新部署 |
| `403 upstream=403` | 已经收到上游拒绝，检查上游服务的调用条件 |
| `502 dns_error` 或 `502 ip_prohibited` | 检查宿主版本、宿主所在网络的 DNS 和解析结果是否符合[地址规则](../WAZ.md#network-declaration-pishoo-095-and-later) |
| `502 tls_error` 或 `502 transport_error` | 检查证书链、系统信任根和直连能力。宿主进程需移除 `SSL_CERT_FILE` 和 `SSL_CERT_DIR` 两个覆盖变量 |
| `502 upstream=200 body_too_large` | 上游正文超过示例的 2 MiB 上限 |

## 4. 根据本机日志区分 403 和 504

用 `RUST_LOG=warn,pishoo::sandbox=debug,pishoo::routes::access=debug,pishoo::routes::proxy=debug` 启动测试宿主。核对目标身份的实际包和版本，按 `stage` 排查。含上游地址的日志只供本机使用。

| 日志 | 含义与下一步 |
|---|---|
| `inbound_acl` | 入站 ACL 已拒绝，先核对访客、操作和有效规则。等待审批的 202 仍在处理中 |
| `egress_policy` | `origin_not_declared` 表示所选版本没有声明目标来源。遇到 `control_header_denied` 检查控制头，遇到 `release_check_failed` 核对版本登记。仅凭 SDK 的通用拒绝不能推断缺少域名 |
| `egress_response` | Lib 已取得上游响应。403 应检查业务认证和权限 |
| `connect`、`response_headers`、`websocket_handshake` 或 `websocket_upgrade` | 挂载代理自身超时。普通 HTTP 的 `idle_ms` 从派发或最近一次有效上传进展算起 |
| `upstream_response` | 挂载上游自己返回了错误状态。即使是 504 也应查看上游处理结果 |

写操作没有收到响应时，执行结果仍未确认。不要自动重放请求或扩大权限。

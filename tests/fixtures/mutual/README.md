# 两个相互依赖、可独立升级的 Lib

浏览器测试页 `/app/demo/message/` 随 Demo Message 安装。在运行本机测试宿主的会话中，以已安装这两个包的身份打开。程序只读版本信息，使用独立的 `std/demo` 路径，不读写聊天数据。

| 组件 | 基础版 | 可单独安装的补丁 | 对另一边的要求 |
| --- | --- | --- | --- |
| [Demo Message](message/jade.toml) | 0.3.8 | 0.3.9、0.3.10、0.3.11、0.3.12、0.3.13、0.3.14、0.3.15 | `std/demo/group ^0.1.5` |
| [Demo Group](group/jade.toml) | 0.1.5 | 0.1.6、0.1.7、0.1.8、0.1.9、0.1.10 | `std/demo/message ^0.3.8` |

先用原子批次发布和安装两个基础版。后续补丁分别发布。升级一个组件时只提交它自己的具体版本。清单中的依赖范围允许对方继续使用原版本。测试清单使用 `>=0.9.3, <0.11.0` 以包含本地开发宿主，正式发行的最低宿主尚未选定。

## 在页面测试

1. 选 Message → Group。第一跳用默认版，第二跳选择 `0.1.5`。这条要求允许 0.1 系列中从 0.1.5 起的补丁。改用 `=0.1.5` 只匹配该版本。
2. 选 Group → Message。第二跳可自定义 `>=0.3.10, <0.3.14`，逗号两边必须同时满足。检查请求明细中的原文和响应中的具体版本。
3. 可指定任意已安装的组合。第一跳不指定时使用默认版，第二跳不指定时按已签名依赖选最高匹配版。缺少指定补丁返回 406，第二跳超出声明范围返回 409。两者都可查看符合依赖范围的已安装版本。
4. 选用 Message 0.3.15 或 Group 0.1.10 作为调用方，在「调用详情」中分别展开两跳的请求与响应。浏览器将第一跳选择放入 Accept-Versions，独立的 peer 查询值由调用方写入第二跳的 Accept-Versions。宿主校验该值与调用方清单的交集。第二跳的 `/info` 只回传本组件编译时名称和版本，避免循环调用。

每一跳单独展示请求路径、选版头、状态码和响应头。第二跳的请求由调用方在发起本地调用时记录到 `peer_request`，只有收到响应才记录 `peer_status`。第一跳被拒时，第二跳显示「未发起」。Message 0.3.14 的页面还可显示旧包发出的请求，标为「请求 · 宿主记录」。

[调用方](handler.rs) 和[页面](message/public/app.js) 分别展示每一跳实际收到的 `Server`（宿主）和 `Version`（执行的组件），并核对组件与 Wasm 自报版本。选版返回 406 或依赖冲突的 409 时，只在被拒绝的一跳显示宿主提供的 `Supported-Versions`。第二跳的候选版本保存在 `peer_error.headers`，第一跳仍有自己的执行版本。每次测试只发一条浏览器业务请求，拒绝后不换版本重试。

新版不要求兼容头。开启 `compat-wire` 时，原始响应中仍可看到 `Pishoo-Package-Version`，它须与 `Version` 一致。早于 Message 0.3.12 或 Group 0.1.8 的调用方显式指定第二跳版本时仍发送单数头，宿主会返回 400。这些版本仍能作为被调用方被选中。

## 旧版 Demo 的请求记录

[调试适配器](compat-wire/capture.rs) 仅用于本机测试宿主，按调用隔离。它只观察指定旧版本对另一个 Demo 的本地 `GET /info`，用 `Demo-Peer-Request` 在本次响应中携带方法、路径、实发版本头和 `If-Reviewed`。原始包、响应正文和状态码保持不变。记录不写入数据库，不转发凭据，不额外发起请求。新版调用方仍使用自己的 `peer_request`。

复测时，在调试用的 Pishoo 源码副本应用 [host.patch](compat-wire/host.patch)，把 `capture.rs` 复制为 `src/sandbox/demo_capture.rs`。把[隔离测试](compat-wire/capture-test.rs)附加到副本的 `tests/unit/server/tests/mutual.rs`，使用回环商店的签名包运行 `capture_old_demo_hops`。正式宿主不包含该适配器。

## 本地复测

在两个工程各自目录用本地 Jade 构建。发布新补丁前同步更新对应 jade.toml 和 wasm/Cargo.toml 的版本号。正式签名包及既有版本不可覆盖。本地测试仅使用固定到回环地址的专用 Jade。

[签名验收](../../unit/server/tests/mutual.rs) 使用两个基础版、Message 0.3.15 和 Group 0.1.10 的 WAZ 和同名 JSON 回执。将 PISHOO_DEMO_DIR 指向它们所在目录，在绑定回执商店名称与主体的调试构建中运行 `cargo test --locked --offline --lib server::tests::mutual::signed_pair_upgrades_in_either_order -- --ignored --exact`。测试在临时身份分别先升级其中一边，核对另一边的登记和实例，最后重新加载并指定历史版本。

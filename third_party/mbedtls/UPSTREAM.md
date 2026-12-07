# Mbed TLS（vendored）

来源：[github.com/Mbed-TLS/mbedtls](https://github.com/Mbed-TLS/mbedtls) 的发布 `mbedtls-3.6.7`（LTS）。本目录是发布包中 `include/` 与 `library/` 的副本（274 个文件，只有下表"补丁"一行的改动；`LICENSE` 同发布包），libnpf 的配置在 `../mbedtls-config/npf_mbedtls_config.h`。

| 项目 | 值 |
|---|---|
| 上游标签 | `mbedtls-3.6.7`（提交 `068ff080b369adfac81509f9b57b2afabaf82dc5`） |
| 发布包 | `mbedtls-3.6.7.tar.bz2`，SHA-256 `a7e8bcbec0e6f761b4af24f25677626b35f762f68eef79c08677a363212d11f6`（与发布说明中的一致） |
| 核对日期 | 2026-11-02：本目录每个文件与发布包中的相同 |
| 补丁 | `patches/0001-tls13-last-certificate-unknown-algorithm.patch`（2026-12-07，`library/ssl_tls13_generic.c` 一行）：TLS 1.3 读服务器的证书链时，签名算法不认识的证书按库自己的注释是跳过的，但它正好是链的最后一张时错误码被原样返回，握手失败（TLS 1.2 的同一段代码返回 0）。libnpf 不编译 RSA，公共 CA 的链常以一张 RSA 交叉签名的根结尾（Cloudflare：GTS Root R4 由 GlobalSign 签），官网因此连不上。上游修掉后删去 |

更新：下载新的发布包，核对发布说明里的 SHA-256，用其中的 `include/`、`library/`、`LICENSE` 替换本目录，在 `client/lib` 下 `git apply third_party/mbedtls/patches/*.patch`（上游已修的补丁删去），更新本表，然后构建并运行全部测试（npf 仓库的 `tests/integration/sources.sh` 检查补丁还在起作用）。

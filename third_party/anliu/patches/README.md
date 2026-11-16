# libnpf 对 AnLiu 副本的补丁

libnpf 不修改 AnLiu 的公开仓库（[github.com/wanghengwen/AnLiu](https://github.com/wanghengwen/AnLiu)）；需要的改动以补丁放在这里，`scripts/anliu-update.sh` 复制上游文件后按文件名顺序应用（`patch -p1`，在副本目录内，路径写成 `a/anliu.c`、`b/anliu.c`）。

- 文件名 `NNNN-简述.patch`，开头写明原因、对应的问题（如路线图 3.2 的 A3）与验证方法；
- 上游合入了同样的修改后删除对应补丁；
- 补丁不能应用时脚本停止，现有副本保持不变，修正或删除补丁后再运行。

当前补丁：无。

- `0001-keep-started-frames`（2026-11-16）已由上游 074bee5 合入（改为只保留关键帧：保留全部已开始发送的帧会在容量不足、有丢包时反复重传，被限速器检测误判为限速，上游 `test_fec_capacity_recovery` 失败）。接收端的 `rcv_deadline_ms = 0` 仍由 libnpf 设置（`src/stream/media.c`，测试 `tests/unit/test_anliu_audit.c` 的 `no_deadline`）。
（`0001-atomic-send-and-input-length` 已由上游 6986761 合入，2026-10-25，编号从 0001 重新开始。）

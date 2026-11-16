# libnpf 对 AnLiu 副本的补丁

libnpf 不修改 AnLiu 的公开仓库（[github.com/wanghengwen/AnLiu](https://github.com/wanghengwen/AnLiu)）；需要的改动以补丁放在这里，`scripts/anliu-update.sh` 复制上游文件后按文件名顺序应用（`patch -p1`，在副本目录内，路径写成 `a/anliu.c`、`b/anliu.c`）。

- 文件名 `NNNN-简述.patch`，开头写明原因、对应的问题（如路线图 3.2 的 A3）与验证方法；
- 上游合入了同样的修改后删除对应补丁；
- 补丁不能应用时脚本停止，现有副本保持不变，修正或删除补丁后再运行。

当前补丁：

- `0001-keep-started-frames.patch`（2026-11-16）：只对 `drop_until_key` 的流。
  - 已开始发送的帧，关键帧和非关键帧都一样，不按 `max_age_ms` 放弃，照常重传；
  - 排队的关键帧也不按时效丢，来了更新的关键帧才连同其余排队的帧一起替换掉；
  - 排队的非关键帧照旧过期；
  - `KEEP_MAX_MS`（10 秒）兜底，防路径停了以后一直等。
  - 接收端由 libnpf 关掉媒体流自己跳过空洞的等待时限（`rcv_deadline_ms = 0`），只等重传或发送端的 FWD；线上格式不变，新旧两端互通（旧接收端仍按自己的时限跳过）。
  - 原因：路径一个 `max_age` 里发不完一个关键帧时，关键帧过期被丢，后面的帧跟着全丢，下一个关键帧又一样，一帧也到不了（2026-11-16，ouDesk 远程控制 Wi-Fi 上的 Mac mini）。思路是用户的："已经在传输的帧就不要丢弃，包括非关键帧"，"第二个关键帧如果在排队中并且第三个关键帧来了，应该丢弃第二个关键帧"。
  - 验证：`tests/unit/test_anliu_audit.c` 的 `frames_kept`、`no_deadline`。

（`0001-atomic-send-and-input-length` 已由上游 6986761 合入，2026-10-25，编号从 0001 重新开始。）

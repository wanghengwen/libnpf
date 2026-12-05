# AnLiu（vendored）

来源：AnLiu 公开仓库 [github.com/wanghengwen/AnLiu](https://github.com/wanghengwen/AnLiu) 的 `main` 分支。libnpf 不改公开仓库；需要的修改以补丁形式放在本目录的 `patches/`（见其中的 README），更新上游后重新应用。

| 项目 | 值 |
|---|---|
| 上游提交 | `00488f5fab812a0fcd4302aed372490b41d76519` |
| 复制日期 | 2026-11-16 |
| `anliu.c` SHA-256 | `2827a81ea0ba4f35194ab0aaf0f7754725166ade8961029185590cf58dc1a66b`（上游文件，打补丁前） |
| `anliu.h` SHA-256 | `44cef91e8c29a0114385033aa2faf247a25416909dff7b6393c803f427d3859b`（上游文件，打补丁前） |
| 线上版本 | `ANL_VERSION 1`，与 libnpf 之前使用的私有分叉（2026-10-01）互不兼容 |
| 补丁 | `0001-sender-frame-wait.patch`、`0002-video-frame-aging.patch`、`0003-repaired-datagrams.patch`、`0004-target-rate-still-desktop.patch`、`0005-rate-counters.patch`、`0006-dozing-receiver.patch`、`0007-estimate-diagnostics.patch`、`0008-small-samples.patch`、`0009-low-sample-diagnostics.patch`、`0010-queue-evidence.patch` |

更新：`scripts/anliu-update.sh [上游目录] [提交]`（上游目录是公开仓库的本地克隆；复制 `anliu.c`、`anliu.h`、`LICENSE`，按顺序应用 `patches/`，更新本表；不指定提交时取上游工作区），然后构建并运行全部测试（`ctest`）。

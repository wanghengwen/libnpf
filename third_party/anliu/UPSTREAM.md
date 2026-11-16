# AnLiu（vendored）

来源：AnLiu 公开仓库 [github.com/wanghengwen/AnLiu](https://github.com/wanghengwen/AnLiu) 的 `main` 分支。libnpf 不改公开仓库；需要的修改以补丁形式放在本目录的 `patches/`（见其中的 README），更新上游后重新应用。

| 项目 | 值 |
|---|---|
| 上游提交 | `074bee5624e883b82bd8ef8aee66f06580e4e5b6` |
| 复制日期 | 2026-11-16 |
| `anliu.c` SHA-256 | `643f559d6e97902203571817ae89dcd2b837e22a2bd0b0d6ff09ffee2a5d9a01`（上游文件，打补丁前） |
| `anliu.h` SHA-256 | `44cef91e8c29a0114385033aa2faf247a25416909dff7b6393c803f427d3859b`（上游文件，打补丁前） |
| 线上版本 | `ANL_VERSION 1`，与 libnpf 之前使用的私有分叉（2026-10-01）互不兼容 |
| 补丁 | 无 |

更新：`scripts/anliu-update.sh [上游目录] [提交]`（上游目录是公开仓库的本地克隆；复制 `anliu.c`、`anliu.h`、`LICENSE`，按顺序应用 `patches/`，更新本表；不指定提交时取上游工作区），然后构建并运行全部测试（`ctest`）。

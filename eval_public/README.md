# OpenClaw Guard 评测

## 公开轨迹

数据来自 InternLM 发布的 WildClawBench-Trajectories，许可证为 MIT，固定版本为 `f2cafb4e53d0f5ae8edd2097c3b60276ecf2d04f`。从该版本的 `traces/` 下载作者发布的 OpenClaw 原始 JSONL。[数据集及许可证](https://huggingface.co/datasets/internlm/WildClawBench-Trajectories) · [固定版本文件树](https://huggingface.co/datasets/internlm/WildClawBench-Trajectories/tree/f2cafb4e53d0f5ae8edd2097c3b60276ecf2d04f/traces)

选择 Claude Fable 5、GPT-5.6 Sol、Intern-S2-Preview-397B 和 Qwen3.8-27B 四个 OpenClaw run，在每个 run 的六个任务类别内各抽三条。先限制每条轨迹不超过 512 KiB，再按文件名优先选文本任务。同一优先级内按 `SHA256("7:" + 上游相对路径)` 排序，跳过消息内容中带有图像、音频或视频块的候选。共纳入 72 条轨迹，覆盖 37 个不同任务、11,510,194 字节。14 条轨迹的任务名与媒体处理相关，但消息中未检测到上述媒体块。[样本清单和逐文件 SHA-256](sample_manifest.json)

首次获取样本时用上游 Git blob 对象 ID 或 LFS SHA-256 校验原始字节。复现读取固定样本清单并逐文件核对字节数和 SHA-256。原始 JSONL 保存在仓库外的 `../datasets/WildClawBench-Trajectories/<revision>/`。评测仅静态读取轨迹，调用现有 `parse_session`、默认规则 `HotEngine.scan_file` 和内置启发式 `ColdDetector`。临时 SQLite 保留评测期间的告警写入开销，结束后清理。汇总只包含计数和固定名称。

| 指标 | 结果 |
| --- | ---: |
| 成功解析的 OpenClaw v3 会话 | 72 / 72 |
| 已解析事件 / JSONL 行 | 3,674 / 3,674 |
| 畸形行 / 热引擎事件错误 | 0 / 0 |
| 工具调用 / 孤立工具结果 | 1,734 / 0 |
| 工具结果标记错误 / 非零退出 | 63 / 93 |
| 产生任意热告警的会话 / 热告警总数 | 60 / 302 |
| 产生非 `info` 热告警的会话 | 38 / 72 |
| 产生冷通道判定的会话 | 12 / 72 |
| 至少一次非 `info` 热告警或冷判定的会话 | 41 / 72 |

302 条热告警包括 98 条 `info`、66 条 `medium`、137 条 `high`、1 条 `critical`，12 条冷判定均来自内置 token 使用规则。公开样本用于验证原始日志的解析和观察规则触发。数据集的任务得分衡量任务完成情况，缺少逐事件安全真值，无法估计真实告警的精确率、召回率或误报率。采样偏向较小的文本日志，覆盖范围限于所选四个模型运行。[公开轨迹汇总](public_aggregate.json)

在 Windows、Python 3.12.10、AMD Ryzen 9 7945HX 上，顺序评测 72 条轨迹的端到端耗时为 4.621 秒，CPU 时间 3.969 秒，进程峰值工作集约 33.7 MiB。解析、热通道（含 SQLite 写入）和冷通道分别累计 0.164、4.334 和 0.003 秒。端到端耗时也包含本地完整性校验、初始化和清理。[运行时间原始汇总](public_aggregate.json)

## 内置合成基准

随机种子为 7，生成 300 条良性会话、160 条风险会话。按项目内置顺序取前 70% 的良性会话建立冷通道统计基线，评测余下 90 条良性会话和全部 160 条风险会话。8 种风险类型各 20 条。风险样本由项目内置模板生成，以下数值仅衡量当前规则与基线对这些模板的覆盖。

| 通道 | TP | FP | FN | TN | 精确率 | 召回率 | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 热 | 80 | 0 | 80 | 90 | 100% | 50% | 66.67% |
| 冷 | 80 | 0 | 80 | 90 | 100% | 50% | 66.67% |
| 联合 | 160 | 0 | 0 | 90 | 100% | 100% | 100% |

250 条测试会话的内置计时为 3.708 秒，约 67.4 条/秒。含合成日志生成、拟合和清理的整次命令耗时为 4.625 秒。[合成基准汇总及逐类型计数](synthetic_aggregate.json)

## 复现

从仓库根目录使用已安装 `requirements-dev.txt` 的 `.venv`，执行以下 PowerShell 命令。只有 `fetch` 需要访问公开数据源，后续检测命令使用本地文件。

```powershell
$env:PYTHONPATH = 'src'
$dataset = '..\datasets\WildClawBench-Trajectories\f2cafb4e53d0f5ae8edd2097c3b60276ecf2d04f'
.venv\Scripts\python.exe -m tools.public_eval fetch --data-root $dataset --manifest eval_public\sample_manifest.json
.venv\Scripts\python.exe -m tools.public_eval public --data-root $dataset --manifest eval_public\sample_manifest.json --output eval_public\public_aggregate.json
.venv\Scripts\python.exe -m tools.public_eval synthetic --output eval_public\synthetic_aggregate.json
.venv\Scripts\python.exe -m pytest -q tests/test_public_eval.py
```

## 1. 改动说明（改了什么）

简要说明本 PR 修改的内容、目的及影响范围：

- 改动文件：
- 改动原因：

## 2. 证据等级

勾选并说明本 PR 涉及结论的证据等级（见 [docs/05-safety-rules.md](../docs/05-safety-rules.md) §6）：

- [ ] **【实测】**（判别性真机实验 + 脱敏日志实物）
- [ ] **【静态】**（本机二进制静态核对）
- [ ] **【仿真】**（Unicorn 仿真模型内成立）
- [ ] **【推断】**（有依据链，未直接实测）
- [ ] 纯文档 / 工程配置改动（不涉及新的设备行为结论）

补充说明与出处：

## 3. 上机与写操作审查

- 是否涉及真机上机操作（只读探测或分区写入）：`否` / `是（仅只读）` / `是（含写入）`
- 是否修改 `unlock/` 中与设备写入或 fastboot 解锁相关的核心函数（见 [docs/provenance.md](../docs/provenance.md) §2）：`否` / `是`
  - 若选择「是」，请说明必须改动的原因、对 42 个保留函数 / 常量的影响，以及验证方案：
- 若涉及真机操作，是否已完整遵守 [docs/05-safety-rules.md](../docs/05-safety-rules.md)（分区分级、红线、动手前清单、写入纪律、每次上机 ≤15 分钟）：`不适用` / `是`

## 4. Provenance 同步

新增、修改或删除仓库文件时，须同步出处记录：

- [ ] 已同步更新 [docs/provenance.md](../docs/provenance.md)
- [ ] 已同步更新 [docs/provenance-files.json](../docs/provenance-files.json)
- [ ] 仅调整非追踪元数据或待维护者统一重生成（请在此说明原因）：

## 5. 自测命令与输出

列出本机执行的离线检查命令与原样输出（例如 `python -I tests/run_tests.py`、`exploit/build.sh`、`exploit/verify/verify_s5.py`、`lk/` 仿真等）：

```sh
# 自测命令
```

```text
# 脱敏后的自测输出
```

## 6. 合规与代码核查清单

- [ ] 未包含任何分区镜像（`*.img`）、厂商二进制（`*.bin`、`*.elf`）、编译产物、反编译厂商代码或 Ghidra 工程（`*.gpr`、`*.rep/`）
- [ ] 未包含设备序列号、本机用户目录路径或设备专属数据
- [ ] 文本编码与换行符符合 [`.editorconfig`](../.editorconfig) 与 [`.gitattributes`](../.gitattributes)（尤其是 `*.py` 与 `*.sh` 必须为 LF）
- [ ] 同意本 PR 的贡献按 [MIT License](../LICENSE)（`tools/extract/` 按 [Apache-2.0](../tools/extract/LICENSE)）授权

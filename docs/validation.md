# Broker 验收

2026-11-09，Windows x64 的本地自包含组件 `0.3.0` 已通过 B2/B3 协议验证。协议为 1，API 为 3，存储格式为 1。完整组件内含 .NET 和 SQLite，Windows DPAPI 保护实际服务密钥及客户端授权。

| 检查 | 结果 | 覆盖范围 |
| --- | --- | --- |
| .NET 构建与格式 | 通过 | SDK 10.0.300，锁定依赖 |
| 单元及管道测试 | 135 通过，1 个 Unix 专用测试跳过 | 独立发布、失败恢复、权限与幂等、稳定身份唯一性、租约与 fence、事件、认证、跨运行时密码向量 |
| 自包含进程测试 | 33 通过 | 四客户端并发启动、发布后直接写入、服务重启、DPAPI 解锁、安装中断恢复、权限保留、显式迁址及旧登记隔离 |
| 在线组件升级 | 7 通过 | 0.2.0 → 0.3.0，升级排空、密钥与授权保留、原存储版本和记录修订可读 |

以下命令使用虚构凭据和隔离安装目录。升级测试需要完整的旧版自包含组件。

```powershell
dotnet restore --locked-mode
dotnet build --no-restore
dotnet test --no-build
dotnet format --verify-no-changes --no-restore
./scripts/publish.ps1
./scripts/verify-local.ps1
./scripts/verify-compatibility-upgrade.ps1 -OldPublish 'X:\old-publish' -Publish './artifacts/publish/win-x64'
```

产品页面、双向迁移、私有快照和两款 Electron 的联合验收由 AstraConductor 仓库的 `test:credential-sharing-loop` 运行。

## Linux

2026-12-14，Linux x64（Debian 13，.NET SDK 10.0.303）的自包含组件 `0.3.1` 在隔离的 D-Bus 会话 + 一次性 gnome-keyring 中验证。

| 检查 | 结果 | 覆盖范围 |
| --- | --- | --- |
| 构建 | 通过，0 警告 | warnings-as-errors，锁定依赖（含 Tmds.DBus.Protocol） |
| 单元及适配器集成测试 | 148 通过，3 个 Windows DACL 测试跳过（无 Secret Service 时 94 通过、49 个适配器集成测试跳过） | 原 Windows 专用的 vault/存储/服务/兼容性测试改用 Linux 生产适配器运行；新增 POSIX 权限、socket 位置、Secret Service 封装、进程身份、systemd unit 测试 |
| 自包含进程测试 | 39 通过 | 与 Windows 相同的 Smoke 流程：并发启动、崩溃重启、缺失密钥槽 LOCKED 与解锁、安装中断恢复、CLI 受保护输出、迁址、卸载重装 |

```bash
sudo apt-get install -y dbus gnome-keyring
dotnet restore --locked-mode
dotnet build -c Release --no-restore
ASTRA_REQUIRE_SECRET_SERVICE=1 scripts/with-secret-service.sh dotnet test -c Release --no-build
scripts/publish.sh
scripts/with-secret-service.sh scripts/verify-local.sh
```

linux-arm64 由 CI 的原生 arm64 runner 执行同样的测试与 Smoke。无头 Linux 与 macOS 仍需提供密钥保护等适配。

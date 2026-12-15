# Linux 安装与运行

Linux 适配面向 **桌面环境**：Broker 的使用方 PolyQuota、GraphAgent 都是 GUI 客户端，因此密钥保护只实现 freedesktop **Secret Service**（GNOME Keyring、KWallet、KeePassXC 等）。没有桌面会话的服务器/无头环境暂不支持，见文末“后续工作”。

支持的发行 RID：`linux-x64`、`linux-arm64`（glibc）。协议、存储格式、API 与 Windows 相同（协议 1、存储 v1）。

## 1. 依赖

| 依赖 | 用途 | 说明 |
| --- | --- | --- |
| D-Bus 会话总线 | 与 Secret Service 通信 | 桌面登录会话自带（`DBUS_SESSION_BUS_ADDRESS`） |
| Secret Service 提供者 | 保护存储密钥 | GNOME 桌面自带 gnome-keyring；KDE Plasma 5.97+ 的 KWallet；或启用 KeePassXC 的 Secret Service 集成 |
| `XDG_RUNTIME_DIR` | 本地通信 socket 目录 | systemd-logind 会话自动提供 `/run/user/<uid>` |
| `/usr/bin/nohup`、`/bin/sh` | 按需启动独立监督进程 | coreutils / 任意 POSIX shell |

发布产物是自包含的（内含 .NET runtime 与 SQLite），运行机器无需安装 .NET，也不需要 libsecret：Broker 通过托管的 [Tmds.DBus.Protocol](https://github.com/tmds/Tmds.DBus) 直接调用 D-Bus。

## 2. 从源码构建与试用

安装 .NET SDK 10.0.3xx（见 `global.json`），然后：

~~~bash
dotnet restore --locked-mode
scripts/publish.sh            # 默认使用本机架构：linux-x64 或 linux-arm64

publish=artifacts/publish/linux-x64
ctl=$publish/brokerctl
vault=${XDG_DATA_HOME:-$HOME/.local/share}/AstraCredentialBrokerData/v1

$ctl install-local --source $publish
$ctl register-vault --vault $vault
$ctl ensure-running --vault $vault
$ctl status --vault $vault
~~~

`make-manifest` 会运行发布出的 brokerctl，因此 `publish.sh` 只能为本机架构发布（CI 用原生 x64 与 arm64 runner）。发行包为 `astra-credential-broker-<version>-<rid>.tar.gz`，文件直接位于归档根目录并保留可执行位：

~~~bash
mkdir -p ~/astra-broker && tar -xzf astra-credential-broker-0.3.2-linux-x64.tar.gz -C ~/astra-broker
~/astra-broker/brokerctl install-local --source ~/astra-broker
~~~

与 Windows 相同，重装/卸载需从组件目录之外的发布副本执行。

## 3. 平台实现

| 能力 | Linux 实现 |
| --- | --- |
| 用户身份 | `uid:<有效 uid>`（写入 manifest/登记的 `ownerSid` 字段，并参与管道名哈希） |
| 私有目录 | broker 新建目录为 `0700`，受限文件为 `0600`（包括 SQLite `-wal`/`-shm`）；所有校验项必须属于当前用户、不能是符号链接、只能是普通文件或目录；不在 `0700` 父目录之下的条目不得对组/其他用户可写；已有目录的权限不会被改写 |
| 用户所选 vault 目录 | 可以是 `0755` 等可读目录，但不得对组/其他用户可写；broker 自己的文件仍为 `0600` |
| 密钥保护 | Secret Service，见第 4 节；密钥槽后缀 `.sskey` |
| 本地通信 | 共享的 `NamedPipeTransport`（.NET 在 Unix 上用 Unix domain socket 实现），双端 `CurrentUserOnly` 校验对端有效 uid；位置见第 5 节 |
| 进程身份 | PID + `/proc/<pid>/stat` 第 22 字段（内核启动时钟滴答），见第 6 节 |
| 默认 home | `$XDG_DATA_HOME/AstraCredentialBroker/v1`，否则 `~/.local/share/AstraCredentialBroker/v1` |

## 4. 密钥保护与威胁模型

- 首次需要保护密钥时，broker 生成一个随机 256 位“存储包装密钥”，作为一个条目存入用户默认钥匙环（alias `default`，通常是随桌面登录解锁的 login 钥匙环）。条目属性：`xdg:schema=io.github.swingcosmic.AstraCredentialBroker.StorageKey`、`application=astra-credential-broker`、`astra-key-format=v1`、`astra-key-id=<id>`，标签 “Astra Credential Broker storage key”。
- `keys/*.sskey` 槽文件只包含 AES-256-GCM 密文，AAD 绑定格式、包装密钥 ID 与用途（与 DPAPI entropy 的用途字符串一致），因此槽文件不能被换用到其他用途。同一用户的多个 vault 共用一个包装密钥条目；进程内会缓存已读取的包装密钥。
- 钥匙环被锁定时，Secret Service 会弹出桌面解锁提示；用户取消或 2 分钟内未完成时返回 `secret-service-locked` / `secret-service-prompt-timeout`。
- 找不到 Secret Service（无会话总线、无提供者、无默认钥匙环）时 **失败关闭**：返回 `secret-service-unavailable` / `secret-service-no-default-keyring`，CLI 在 stderr 中附带固定的说明文字；不会退回明文或弱保护存储，也不会留下半初始化的版本。
- 钥匙环条目丢失（例如重置了钥匙环）时，已有槽文件无法解开，返回 `secret-service-key-missing`；服务进入 LOCKED，可用迁移/主密钥通过管理 `unlock` RPC 恢复，与 Windows 缺失 DPAPI 槽时的流程相同。
- 与 DPAPI CurrentUser 一样，**同一 OS 用户的任何进程**都可以向 Secret Service 读取该条目（Secret Service 不按应用隔离）；root 可以读取一切。OS 用户仍是本地安全边界，scopes 只约束协议客户端。
- 与 Secret Service 之间使用 `plain` 传输算法：会话总线只接受同一用户的连接，这与钥匙环本身的信任边界相同。没有实现 DH 加密会话。

## 5. 本地 socket 位置

.NET 的 `NamedPipeServerStream`/`NamedPipeClientStream` 在 Unix 上把 **绝对路径形式的管道名直接作为 socket 路径**（[`PipeStream.Unix.cs` GetPipePath](https://github.com/dotnet/runtime/blob/main/src/libraries/System.IO.Pipes/src/System/IO/Pipes/PipeStream.Unix.cs)：“Caller is in full control of file location”），普通名称则放在 `$TMPDIR`（默认 `/tmp`）下的 `CoreFxPipe_<name>`。因此 broker 只改变 socket 的位置，传输实现仍是原有的 `NamedPipeTransport`：

- 设置了 `XDG_RUNTIME_DIR`：`$XDG_RUNTIME_DIR/astra-credential-broker/v1-<hash>`。目录由 broker 以 `0700` 创建并校验属主；`XDG_RUNTIME_DIR` 本身必须是当前用户所有的 `0700` 绝对目录，否则报 `insecure-runtime-directory`（不会悄悄换到与对端不同的位置）。文件名是协议管道名 `astra-credentials-v1-<hash>` 去掉冗余前缀 `astra-credentials-`，这样 `XDG_RUNTIME_DIR` 不超过 36 字节时都能满足 `sun_path` 107 字节限制；超过时报 `pipe-path-too-long`。
- 未设置 `XDG_RUNTIME_DIR`：保持 .NET 默认位置 `$TMPDIR/CoreFxPipe_astra-credentials-v1-<hash>`，但要求该临时目录要么属于当前用户且组/其他不可写，要么带 sticky 位（如 `/tmp`），否则报 `insecure-pipe-directory`。
- `<hash>` = base64url(SHA-256(UTF-8(`"<ownerSid>:<vaultId>"`)))，Linux 上 `ownerSid` 为 `uid:<uid>`；Windows 管道名不变。
- 已验证：.NET 10 服务端会替换崩溃残留的同名文件，释放时删除 socket；`CurrentUserOnly` 在服务端校验连接方 uid、在客户端校验服务端 uid。

非 .NET 客户端（例如 AstraConductor 的 Node 客户端）需要按上述规则计算路径并用 `net.createConnection(path)` 连接。

## 6. 进程身份

Linux 上 `Process.StartTime` 由每次调用时计算的开机时间推导，不同进程读取同一进程会相差数微秒，不能作为跨进程的身份比较值。因此 Linux 端点文件中的 `processStartTime` 使用内核记录的启动时间（`/proc/<pid>/stat` 第 22 字段，开机以来的时钟滴答），它与 PID 一起防止 PID 复用。Windows 继续使用 UTC ticks，取值不变。

## 7. 可选：systemd 用户服务

默认仍是按需启动（`ensure-running` 启动独立监督进程，空闲 60 秒后退出）。如果希望登录后由 systemd 拉起并接入 journald，可以生成一个 **用户** unit：

~~~bash
$ctl systemd-unit --vault $vault > /tmp/unit 2> /tmp/unit.json
name=$(jq -r .unit /tmp/unit.json)        # astra-credential-broker-<vaultId>.service
install -Dm600 /tmp/unit ~/.config/systemd/user/$name
systemctl --user daemon-reload
systemctl --user enable --now $name
~~~

- unit 以前台 `serve` 运行已安装组件，`Restart=on-failure`；正常空闲退出不会被 systemd 重启，`install-local`/`uninstall` 的停止请求也不会被 systemd 对抗。客户端照常使用 `ensure-running`。
- 加固项：`NoNewPrivileges`、`RestrictSUIDSGID`、`LockPersonality`、`RestrictRealtime`、`RestrictNamespaces`、`SystemCallArchitectures=native`、`RestrictAddressFamilies=AF_UNIX`、`UMask=0077`。未使用需要挂载命名空间的选项（`ProtectSystem`/`ProtectHome`/`PrivateTmp`），因为它们在用户管理器中依赖非特权用户命名空间，且 `PrivateTmp` 会隐藏回退位置的 socket。
- 组件目录会随 `install-local` 改变，升级后需要重新生成并 `daemon-reload`。
- 只生成用户 unit，不提供系统级 unit：Secret Service 属于用户的桌面会话。

## 8. 测试

普通 `dotnet test` 不需要 Secret Service；依赖真实适配器的集成测试（`[AdapterFact]`）在找不到 Secret Service 时跳过。要在隔离环境中运行全部测试（不会触碰你的真实钥匙环）：

~~~bash
sudo apt-get install -y dbus gnome-keyring
ASTRA_REQUIRE_SECRET_SERVICE=1 scripts/with-secret-service.sh dotnet test -c Release
scripts/publish.sh && scripts/with-secret-service.sh scripts/verify-local.sh
~~~

`with-secret-service.sh` 用 `dbus-run-session` 启动私有会话总线，并在临时目录中创建、解锁一次性的 gnome-keyring。`ASTRA_REQUIRE_SECRET_SERVICE=1` 让缺失的 Secret Service 变成测试失败而不是跳过（CI 使用）。

## 9. 后续工作

- **无头/服务器环境**：需要单独设计的密钥保护后端（例如加密文件 + 明确的威胁模型、systemd-creds/TPM 或口令派生）。`LinuxSecretProtection.Select()` 是预留的选择点，本次未实现任何文件后端。
- **AstraConductor 接入**：其 `packages/credentials` 目前只选择 `win-x64` 的 zip 资产、调用 `brokerctl.exe`、校验 `S-1-…` 形式的 ownerSid 并连接 `\\.\pipe\…`。Linux 需要按 `process.platform/arch` 选择 `linux-x64`/`linux-arm64` 的 tar.gz 资产，接受 `uid:<n>` 身份，并按第 5 节规则计算 socket 路径。
- macOS 仍只有共享传输与组件宿主，身份/私有目录/密钥保护尚未实现。

# 技术路径补充说明

## Rust — 使用安全的封装 crate

Rust 已有成熟的 safe wrapper，无需手写 unsafe 的 ioctl/struct 操作。

- uhid-virt：对 uhid-sys 的 safe 封装，目标是接近 tokio-linux-uhid 的 drop-in 替代。仓库自带示例，发送换行即可让虚拟鼠标向右移动。
- soft-fido2-transport 的 uhid 模块：以创建虚拟 FIDO2 认证器为目标场景，展示了 UhidDevice::create_fido_device() → read_packet() / write_packet() 的极简调用模式。
- 通用 crate：uhid crate 也可直接使用，同样以 UhidDevice 为核心抽象。

这些 crate 封装了 UHID_CREATE2/UHID_INPUT2 的字节布局和 fd 读写，你只需聚焦于报告描述符和设备事件逻辑。

## 权限与内核模块（三条路径共通）

/dev/uhid 默认通常仅 root 可访问。推荐的最小权限方案是：

1. 确保 uhid 内核模块已加载：sudo modprobe uhid（如需开机加载，写入 /etc/modules-load.d/uhid.conf）。
2. 将运行用户加入 input 组：sudo usermod -a -G input $USER。
3. 添加 udev 规则：KERNEL=="uhid", GROUP="input", MODE="0660"，写入 /etc/udev/rules.d/99-uhid.rules。

之后程序即可非 root 运行。

## 最小验证闭环

任何路径实现后，按以下顺序验证即可确认设备已“被应用层认为是真实设备”：

1. 注册成功：程序日志中出现 UHID_START，无内核超时错误。
2. 节点出现：libinput list-devices 或 evtest 能看到配置的设备名称。
3. 数据通行：通过你的数据源触发一次上报，evtest 捕获到对应事件；若描述符含 LED 输出报告，主机侧 setleds 应被你的程序以 UHID_OUTPUT 收到。

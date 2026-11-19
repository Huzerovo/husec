# Android 设备 B

RemoteFIDO 的远程认证器端。核心协议（QUIC 隧道、CTAP2 引擎、审计）由 Rust 实现，
通过 **UniFFI** 暴露给 Kotlin；Android 只负责 UI、Keystore 与生物识别。

## 1. 结构

```text
app/src/main/java/
├── dev/husec/authenticator/
│   ├── MainActivity.kt          # FragmentActivity（BiometricPrompt 需要）
│   ├── ServerController.kt      # Rust 实例持有 + 状态轮询
│   ├── HusecPrefs.kt            # 端口 / mDNS / 审批粒度
│   ├── authn/AndroidKeyStore.kt # PlatformKeyStore → Keystore/StrongBox
│   ├── authn/BiometricGate.kt   # CryptoObject + 每次签名级 UV
│   ├── service/AuthnService.kt  # 前台服务 + MulticastLock
│   └── ui/                      # Compose 界面
└── uniffi/husec_core/           # 由 uniffi-bindgen 生成的绑定
```

## 2. 构建前提

- JDK 17+
- Android SDK：platform 35、build-tools 35
- NDK 27（`sdkmanager "ndk;27.0.12077973"`）
- Rust Android 目标：

```bash
rustup target add aarch64-linux-android x86_64-linux-android
cargo install cargo-ndk
```

Gradle 任务 `cargoNdkBuild` 会自动执行：

```bash
cargo ndk -t arm64-v8a -t x86_64 \
  -o android/app/src/main/jniLibs \
  build --release -p husec-core --features ffi
```

## 3. 构建

```bash
cd android
./gradlew assembleDebug      # 或 assembleRelease
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

若 UniFFI 接口有改动，重新生成绑定：

```bash
cd android && ./gradlew uniffiBindings
```

（等价命令：`cargo run --features ffi --bin uniffi-bindgen -- generate --library target/release/libhusec_core.so --language kotlin --out-dir android/app/src/main/java`）

## 4. 发布签名

```bash
cd android
keytool -genkeypair -v -keystore husec-release.jks -alias husec \
  -keyalg RSA -keysize 4096 -validity 10000
```

在 `app/build.gradle.kts` 中读取 `keystore.properties`（不入库）：

```properties
storeFile=../husec-release.jks
storePassword=...
keyAlias=husec
keyPassword=...
```

## 5. 运行时说明

- **前台服务**：`dataSync` 类型，常驻通知显示指纹前缀。系统在极端省电策略下可能终止服务，
  终止后需重新握手（符合协议对会话失效的要求）。
- **密钥**：EC P-256，优先 StrongBox，不可用回退 TEE；开启
  `setUserAuthenticationRequired(true)` + `setUserAuthenticationParameters(0, BIOMETRIC_STRONG)`，
  即每次签名都需要生物识别（`CryptoObject`）。
- **UV 语义**：`getAssertion` 的 UV 由 Keystore 在签名时强制执行；
  `makeCredential` 等无签名操作由审批弹窗触发生物识别。
- **mDNS**：Rust 侧使用 `mdns-sd`，App 启动时持有 `WifiManager.MulticastLock`；
  TXT 仅含 `ver`/`sid`/`caps`。
- **审批**：UI 每 500ms 轮询待审批队列，跨语言不做阻塞式回调，避免主线程卡死。

## 6. 已知限制

- Android 无法充当设备 A（系统不提供对外扮演 FIDO 认证器的 API）。
- 首版仅支持 ES256；RS256 请求返回 `CTAP2_ERR_UNSUPPORTED_ALGORITHM`。
- 跨网络 NAT 穿透不在范围内：A 必须能直连 B 的 UDP 8443。

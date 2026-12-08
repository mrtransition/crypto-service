# 通用加解密服务（Spring Boot）

基于 [`密码算法与参数推荐.md`](./密码算法与参数推荐.md) 实现的通用加解密服务，覆盖国际标准算法与国密算法，提供统一的 REST API、算法白名单、密钥托管、数字信封、口令保护和密钥派生能力。

- Spring Boot 2.7.18（兼容 Java 8）
- BouncyCastle 1.78.1（SM2/SM3/SM4、SHA-3、Ed25519、ChaCha20-Poly1305、Argon2、scrypt）
- 所有随机数使用 `SecureRandom`（CSPRNG）
- 所有对称加密均为 AEAD，密文自带完整性校验

---

## 1. 快速开始

```bash
mvn clean package
java -jar target/crypto-service-1.0.0.jar
```

或使用 Docker：

```bash
docker build -t crypto-service:1.0.0 .
docker run --rm -p 8080:8080 crypto-service:1.0.0
```

启动后：

- 服务地址：<http://localhost:8080>
- Swagger UI：<http://localhost:8080/swagger-ui.html>
- 健康检查：<http://localhost:8080/actuator/health>

开发模式下会自动生成一批 `demo-*` 演示密钥，可直接调用接口体验；应用重启后演示密钥失效。

```bash
mvn test
```

已覆盖 AES-GCM、SM4-GCM、ChaCha20-Poly1305、RSA-OAEP、SM2、四种签名、摘要、HMAC、四种口令算法、PBKDF2、数字信封、篡改检测与弱算法拦截。

---

## 2. 算法与参数

| 能力 | 接口算法 ID | 实现与参数 |
|---|---|---|
| 对称加密 | `AES-GCM-128`、`AES-GCM-256` | AES-GCM，IV 12 字节，128 位 tag，支持 AAD |
| 国密对称 | `SM4-GCM` | SM4-GCM，IV 12 字节，128 位 tag，支持 AAD |
| 轻量端侧 | `CHACHA20-POLY1305` | IETF ChaCha20-Poly1305，Nonce 12 字节 |
| 非对称加密 | `RSA-OAEP-SHA256` | RSA-OAEP，SHA-256 + MGF1-SHA256，密钥 ≥ 2048 位 |
| 国密公钥加密 | `SM2` | SM2 公钥加密，C1C3C2 格式 |
| 签名 | `RSA-PSS-SHA256` | RSA-PSS，SHA-256，salt 32 字节 |
| 签名 | `ECDSA-SHA256` | ECDSA P-256 + SHA-256 |
| 签名 | `ED25519` | Ed25519 |
| 国密签名 | `SM2-SIGN` | SM3withSM2，默认用户 ID `1234567812345678` |
| 摘要 | `SHA-256`、`SHA-384`、`SHA-512`、`SHA3-256`、`SHA3-384`、`SHA3-512`、`SM3` | 单向摘要 |
| 消息认证 | `HMAC-SHA256`、`HMAC-SM3` | 接口参数签名、防篡改 |
| 口令哈希 | `ARGON2ID`、`BCRYPT`、`SCRYPT`、`PBKDF2-SHA256` | Argon2id 默认 64 MiB / t=3 / p=1；bcrypt cost 12；scrypt N=16384,r=8,p=1；PBKDF2 310000 次 |
| 密钥派生 | `PBKDF2-SHA256` | 默认 310000 次、16 字节盐、256 位输出 |
| 随机数 | `POST /api/v1/crypto/random` | `SecureRandom`，用于 IV、nonce、盐、临时密钥 |

已明确拒绝：`DES`、`3DES`、`RC4`、`AES-ECB`、`AES-CBC`、`RSA-PKCS1`、`MD5`、`SHA-1`、`HMAC-MD5`、`HMAC-SHA1`。其中 AES-CBC 需要额外独立 MAC，本服务不提供新增使用入口。

### 报文约定

- 文本字段（`plaintext`、`data`、`aad`、`password`）使用 UTF-8 文本。
- 二进制字段（`ciphertext`、`signature`、`iv`、`key`、`publicKey`、`privateKey`、`payload`、`salt`）使用 Base64。
- 对称加密输出的 `ciphertext` 为 **密文 + 认证 tag** 的 Base64；解密时整体传入。
- 统一响应：

```json
{
  "code": 0,
  "message": "ok",
  "data": {}
}
```

失败时 HTTP 400（参数/密码学错误）或 500，`code` 非 0。

---

## 3. 密钥管理

生产环境推荐：`keyId` 引用服务端托管密钥，关闭内联密钥。当前实现为内存密钥仓库，可替换为 KMS/密码机而不影响接口。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/v1/keys` | 列出密钥元信息（不返回对称密钥/私钥） |
| GET | `/api/v1/keys/{id}` | 查询单个密钥，非对称密钥返回公钥 |
| POST | `/api/v1/keys` | 生成密钥 |
| POST | `/api/v1/keys/import` | 导入密钥 |

生成 AES-256 密钥：

```bash
curl -X POST http://localhost:8080/api/v1/keys \
  -H "Content-Type: application/json" \
  -d '{"type":"AES","size":256,"id":"biz-aes-256"}'
```

导入 RSA 密钥（PEM 或 Base64 均可）：

```bash
curl -X POST http://localhost:8080/api/v1/keys/import \
  -H "Content-Type: application/json" \
  -d '{
    "id":"biz-rsa",
    "type":"RSA",
    "privateKey":"-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----",
    "publicKey":"-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
  }'
```

演示密钥 ID：`demo-aes-128`、`demo-aes-256`、`demo-sm4`、`demo-chacha20`、`demo-hmac`、`demo-rsa`、`demo-ec`、`demo-ed25519`、`demo-sm2`。

---

## 4. API 示例

### 4.1 对称加密 / 解密

```bash
curl -X POST http://localhost:8080/api/v1/crypto/symmetric/encrypt \
  -H "Content-Type: application/json" \
  -d '{
    "algorithm":"AES-GCM-256",
    "keyId":"demo-aes-256",
    "plaintext":"敏感报文 hello world",
    "aad":"biz-no-0001"
  }'
```

响应：

```json
{
  "code": 0,
  "message": "ok",
  "data": {
    "algorithm": "AES-GCM-256",
    "keyId": "demo-aes-256",
    "iv": "q83v...",
    "aad": "biz-no-0001",
    "ciphertext": "3xY...=="
  }
}
```

解密（`aad` 必须与加密时一致）：

```bash
curl -X POST http://localhost:8080/api/v1/crypto/symmetric/decrypt \
  -H "Content-Type: application/json" \
  -d '{
    "algorithm":"AES-GCM-256",
    "keyId":"demo-aes-256",
    "iv":"q83v...",
    "aad":"biz-no-0001",
    "ciphertext":"3xY...=="
  }'
```

国密场景将算法与 keyId 换成 `SM4-GCM` / `demo-sm4` 即可。

### 4.2 非对称加密 / 解密

仅用于数据密钥等小数据，不要直接加密业务大报文。

```bash
curl -X POST http://localhost:8080/api/v1/crypto/asymmetric/encrypt \
  -H "Content-Type: application/json" \
  -d '{"algorithm":"RSA-OAEP-SHA256","keyId":"demo-rsa","plaintext":"one-time-data-key"}'
```

```bash
curl -X POST http://localhost:8080/api/v1/crypto/asymmetric/decrypt \
  -H "Content-Type: application/json" \
  -d '{"algorithm":"RSA-OAEP-SHA256","keyId":"demo-rsa","ciphertext":"..."}'
```

国密：`algorithm` 使用 `SM2`，keyId 使用 `demo-sm2`。

### 4.3 签名 / 验签

```bash
curl -X POST http://localhost:8080/api/v1/crypto/sign \
  -H "Content-Type: application/json" \
  -d '{
    "algorithm":"SM2-SIGN",
    "keyId":"demo-sm2",
    "data":"order=123&amount=99.00"
  }'
```

```bash
curl -X POST http://localhost:8080/api/v1/crypto/verify \
  -H "Content-Type: application/json" \
  -d '{
    "algorithm":"SM2-SIGN",
    "keyId":"demo-sm2",
    "data":"order=123&amount=99.00",
    "signature":"..."
  }'
```

其他算法：`RSA-PSS-SHA256` + `demo-rsa`、`ECDSA-SHA256` + `demo-ec`、`ED25519` + `demo-ed25519`。ECDSA/SM2 签名输出为 ASN.1 DER 的 Base64。

### 4.4 摘要 / HMAC

```bash
curl -X POST http://localhost:8080/api/v1/crypto/digest \
  -H "Content-Type: application/json" \
  -d '{"algorithm":"SM3","data":"abc"}'
```

返回 `hex` 与 `base64` 两种编码。

```bash
curl -X POST http://localhost:8080/api/v1/crypto/hmac \
  -H "Content-Type: application/json" \
  -d '{"algorithm":"HMAC-SM3","keyId":"demo-hmac","data":"appId=1&nonce=abc"}'
```

### 4.5 数字信封

流程：服务端生成一次性数据密钥 → AEAD 加密业务数据 → 公钥封装数据密钥 → 一并下发。打开时先用私钥解出数据密钥，再解密业务数据。

```bash
curl -X POST http://localhost:8080/api/v1/crypto/envelope/create \
  -H "Content-Type: application/json" \
  -d '{
    "payload":"5Lia5Yqh5pWw5o2u",
    "symmetricAlgorithm":"AES-GCM-256",
    "keyEncryptionAlgorithm":"RSA-OAEP-SHA256",
    "publicKeyId":"demo-rsa",
    "aad":"trace-001"
  }'
```

响应：

```json
{
  "code": 0,
  "message": "ok",
  "data": {
    "symmetricAlgorithm": "AES-GCM-256",
    "keyEncryptionAlgorithm": "RSA-OAEP-SHA256",
    "publicKeyId": "demo-rsa",
    "iv": "...",
    "aad": "trace-001",
    "encryptedKey": "...",
    "ciphertext": "..."
  }
}
```

```bash
curl -X POST http://localhost:8080/api/v1/crypto/envelope/open \
  -H "Content-Type: application/json" \
  -d '{
    "encryptedKey":"...",
    "ciphertext":"...",
    "iv":"...",
    "symmetricAlgorithm":"AES-GCM-256",
    "keyEncryptionAlgorithm":"RSA-OAEP-SHA256",
    "privateKeyId":"demo-rsa",
    "aad":"trace-001"
  }'
```

国密链路：`symmetricAlgorithm` 使用 `SM4-GCM`，`keyEncryptionAlgorithm` 使用 `SM2`，密钥 ID 使用 `demo-sm2`。

### 4.6 口令哈希 / 校验

```bash
curl -X POST http://localhost:8080/api/v1/crypto/password/hash \
  -H "Content-Type: application/json" \
  -d '{"algorithm":"ARGON2ID","password":"P@ssw0rd"}'
```

返回的 `encoded` 自包含算法、参数、盐和哈希，可直接入库：

```text
$argon2id$v=19$m=65536,t=3,p=1$...$...
```

```bash
curl -X POST http://localhost:8080/api/v1/crypto/password/verify \
  -H "Content-Type: application/json" \
  -d '{"algorithm":"ARGON2ID","encoded":"$argon2id$...","password":"P@ssw0rd"}'
```

### 4.7 密钥派生

```bash
curl -X POST http://localhost:8080/api/v1/crypto/kdf \
  -H "Content-Type: application/json" \
  -d '{
    "algorithm":"PBKDF2-SHA256",
    "password":"passphrase",
    "iterations":310000,
    "keyLengthBits":256
  }'
```

不传 `salt` 时自动生成 16 字节随机盐；响应返回 `key`、`salt`、`iterations`、`keyLengthBits`。

### 4.8 随机数

```bash
curl -X POST http://localhost:8080/api/v1/crypto/random \
  -H "Content-Type: application/json" \
  -d '{"length":16}'
```

返回 Base64 与 Hex 两种表示。

---

## 5. 配置

`src/main/resources/application.yml`：

```yaml
crypto:
  demo-keys: true
  policy:
    allowed-algorithms: []      # 为空 = 允许全部推荐算法
    allow-inline-keys: true     # 生产建议 false
  keys:
    - id: biz-aes-256
      type: AES
      secret: <32 字节 Base64>
    - id: biz-rsa
      type: RSA
      private-key: <PKCS#8 Base64/PEM>
      public-key: <X.509 Base64/PEM>
```

生产环境建议：

1. 设置 `crypto.demo-keys=false`。
2. 设置 `crypto.policy.allow-inline-keys=false`，仅允许 `keyId`。
3. 用 `crypto.policy.allowed-algorithms` 收敛到业务实际需要的算法；有商密合规要求时整条链路统一 `SM2/SM3/SM4`。
4. 将 `KeyRegistry` 替换为 KMS/密码机实现，根密钥不落地业务服务。
5. 服务前置 TLS、鉴权、限流与审计；不要记录明文、密钥、口令。
6. 数据密钥支持缓存与轮换，同一密钥下 GCM IV 绝不复用。
7. 签名场景将业务流水号、时间戳、appId 纳入签名串；AAD 中放入业务标识/流水号。

---

## 6. 项目结构

```text
src/main/java/com/example/cryptoservice
├── common/          统一响应、异常、全局异常处理
├── config/          配置属性、OpenAPI
├── crypto/          算法枚举、策略、密钥仓库、编码工具
├── dto/             请求/响应模型
├── service/         对称/非对称/签名/摘要/HMAC/口令/KDF/信封/随机
└── controller/      REST 接口
```

### 设计要点

- **算法白名单 + 黑名单**：服务端配置优先，调用方无法通过传入算法名绕过弱算法禁用。
- **AEAD 优先**：AES-GCM、SM4-GCM、ChaCha20-Poly1305 均带 tag；解密失败统一提示“密钥/IV/AAD 不匹配或密文被篡改”。
- **IV/Nonce**：固定 12 字节，未传时由 CSPRNG 生成；解密必须使用原 IV。
- **AAD**：放入业务标识、流水号，纳入完整性校验。
- **密钥最小暴露**：查询接口只返回公钥与元信息；对称密钥与私钥永不返回。
- **口令编码自包含**：参数、盐、哈希随编码串持久化，便于后续调整强度与平滑升级。

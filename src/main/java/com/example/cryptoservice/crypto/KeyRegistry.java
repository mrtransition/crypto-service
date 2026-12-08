package com.example.cryptoservice.crypto;

import com.example.cryptoservice.common.CryptoException;
import com.example.cryptoservice.config.CryptoProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * 内存密钥仓库：支持配置加载、启动演示密钥、运行时生成与导入。
 * 生产环境可替换为 KMS/密码机实现，保持接口不变即可。
 */
@Slf4j
@Component
public class KeyRegistry {

    private final Map<String, CryptoKey> keys = new ConcurrentHashMap<>();
    private final CryptoProperties properties;

    public KeyRegistry(CryptoProperties properties) {
        CryptoProviders.ensureInstalled();
        this.properties = properties;
        loadConfiguredKeys();
        if (properties.isDemoKeys()) {
            initDemoKeys();
        }
    }

    private void loadConfiguredKeys() {
        for (CryptoProperties.KeyConfig config : properties.getKeys()) {
            if (config.getId() == null || config.getId().trim().isEmpty()) {
                throw new IllegalStateException("crypto.keys 中存在未配置 id 的密钥");
            }
            try {
                CryptoKey key = buildKey(
                        config.getId().trim(),
                        KeyType.from(config.getType()),
                        config.getSecret(),
                        config.getPrivateKey(),
                        config.getPublicKey());
                keys.put(key.getId(), key);
                log.info("已加载密钥: {} ({})", key.getId(), key.getType());
            } catch (Exception e) {
                throw new IllegalStateException("加载密钥 " + config.getId() + " 失败: " + e.getMessage(), e);
            }
        }
    }

    private void initDemoKeys() {
        registerDemo("demo-aes-256", KeyType.AES, 256);
        registerDemo("demo-aes-128", KeyType.AES, 128);
        registerDemo("demo-sm4", KeyType.SM4, 128);
        registerDemo("demo-chacha20", KeyType.CHACHA20, 256);
        registerDemo("demo-hmac", KeyType.HMAC, 256);
        registerDemo("demo-rsa", KeyType.RSA, 2048);
        registerDemo("demo-ec", KeyType.EC, 256);
        registerDemo("demo-ed25519", KeyType.ED25519, 256);
        registerDemo("demo-sm2", KeyType.SM2, 256);
        log.warn("已生成演示密钥（仅用于开发测试，重启后失效）。生产环境请设置 crypto.demo-keys=false 并通过配置或导入接口托管密钥。");
    }

    private void registerDemo(String id, KeyType type, int size) {
        if (keys.containsKey(id)) {
            return;
        }
        keys.put(id, generateInternal(id, type, size));
    }

    public CryptoKey generate(KeyType type, Integer size) {
        return generate(null, type, size);
    }

    public CryptoKey generate(String id, KeyType type, Integer size) {
        String keyId = id == null || id.trim().isEmpty()
                ? "key-" + type.name().toLowerCase() + "-" + UUID.randomUUID().toString().replace("-", "").substring(0, 12)
                : id.trim();
        if (keys.containsKey(keyId)) {
            throw new CryptoException("密钥 id 已存在: " + keyId);
        }
        CryptoKey key = generateInternal(keyId, type, size);
        keys.put(keyId, key);
        log.info("已生成密钥: {} ({})", keyId, type);
        return key;
    }

    private CryptoKey generateInternal(String id, KeyType type, Integer size) {
        try {
            switch (type) {
                case AES: {
                    int bits = size == null ? 256 : size;
                    if (bits != 128 && bits != 256) {
                        throw new CryptoException("AES 密钥长度仅支持 128/256 位");
                    }
                    return new CryptoKey(id, type, CryptoUtils.randomBytes(bits / 8), null, null);
                }
                case SM4:
                    if (size != null && size != 128) {
                        throw new CryptoException("SM4 密钥长度固定为 128 位");
                    }
                    return new CryptoKey(id, type, CryptoUtils.randomBytes(16), null, null);
                case CHACHA20:
                    if (size != null && size != 256) {
                        throw new CryptoException("ChaCha20-Poly1305 密钥长度固定为 256 位");
                    }
                    return new CryptoKey(id, type, CryptoUtils.randomBytes(32), null, null);
                case HMAC: {
                    int bits = size == null ? 256 : size;
                    if (bits < 128 || bits > 1024 || bits % 8 != 0) {
                        throw new CryptoException("HMAC 密钥长度需为 128~1024 位且为 8 的倍数");
                    }
                    return new CryptoKey(id, type, CryptoUtils.randomBytes(bits / 8), null, null);
                }
                case RSA: {
                    int bits = size == null ? 2048 : size;
                    if (bits != 2048 && bits != 3072 && bits != 4096) {
                        throw new CryptoException("RSA 密钥长度仅支持 2048/3072/4096 位");
                    }
                    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
                    generator.initialize(bits);
                    return fromKeyPair(id, type, generator.generateKeyPair());
                }
                case EC: {
                    if (size != null && size != 256) {
                        throw new CryptoException("ECDSA 当前仅提供 P-256 曲线");
                    }
                    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", CryptoProviders.BC);
                    generator.initialize(new ECGenParameterSpec("secp256r1"), CryptoUtils.secureRandom());
                    return fromKeyPair(id, type, generator.generateKeyPair());
                }
                case ED25519: {
                    KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519", CryptoProviders.BC);
                    return fromKeyPair(id, type, generator.generateKeyPair());
                }
                case SM2: {
                    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", CryptoProviders.BC);
                    generator.initialize(new ECGenParameterSpec("sm2p256v1"), CryptoUtils.secureRandom());
                    return fromKeyPair(id, type, generator.generateKeyPair());
                }
                default:
                    throw new CryptoException("不支持的密钥类型: " + type);
            }
        } catch (CryptoException e) {
            throw e;
        } catch (Exception e) {
            throw new CryptoException("生成 " + type + " 密钥失败: " + e.getMessage(), e);
        }
    }

    private CryptoKey fromKeyPair(String id, KeyType type, KeyPair keyPair) {
        return new CryptoKey(id, type, null, keyPair.getPrivate(), keyPair.getPublic());
    }

    public CryptoKey importKey(String id, KeyType type, String secret, String privateKey, String publicKey) {
        if (id == null || id.trim().isEmpty()) {
            throw new CryptoException("密钥 id 不能为空");
        }
        if (keys.containsKey(id)) {
            throw new CryptoException("密钥 id 已存在: " + id);
        }
        CryptoKey key = buildKey(id.trim(), type, secret, privateKey, publicKey);
        keys.put(key.getId(), key);
        log.info("已导入密钥: {} ({})", key.getId(), key.getType());
        return key;
    }

    private CryptoKey buildKey(String id, KeyType type, String secret, String privateKey, String publicKey) {
        if (type.isSymmetric()) {
            if (secret == null || secret.trim().isEmpty()) {
                throw new CryptoException("对称密钥必须提供 secret");
            }
            byte[] secretBytes = CryptoUtils.fromBase64(secret);
            validateSecretLength(type, secretBytes);
            return new CryptoKey(id, type, secretBytes, null, null);
        }
        if ((privateKey == null || privateKey.trim().isEmpty())
                && (publicKey == null || publicKey.trim().isEmpty())) {
            throw new CryptoException("非对称密钥至少需要提供 publicKey 或 privateKey");
        }
        PrivateKey priv = privateKey == null || privateKey.trim().isEmpty() ? null : parsePrivate(type, privateKey);
        PublicKey pub = publicKey == null || publicKey.trim().isEmpty() ? null : parsePublic(type, publicKey);
        return new CryptoKey(id, type, null, priv, pub);
    }

    private void validateSecretLength(KeyType type, byte[] secret) {
        int length = secret.length;
        switch (type) {
            case AES:
                if (length != 16 && length != 32) {
                    throw new CryptoException("AES 密钥必须为 16 或 32 字节（128/256 位）");
                }
                break;
            case SM4:
                if (length != 16) {
                    throw new CryptoException("SM4 密钥必须为 16 字节（128 位）");
                }
                break;
            case CHACHA20:
                if (length != 32) {
                    throw new CryptoException("ChaCha20-Poly1305 密钥必须为 32 字节（256 位）");
                }
                break;
            case HMAC:
                if (length < 16 || length > 128) {
                    throw new CryptoException("HMAC 密钥长度需为 16~128 字节");
                }
                break;
            default:
                throw new CryptoException("非对称密钥类型错误: " + type);
        }
    }

    private PrivateKey parsePrivate(KeyType type, String base64) {
        try {
            KeyFactory factory = KeyFactory.getInstance(jcaKeyAlgorithm(type), CryptoProviders.BC);
            return factory.generatePrivate(new PKCS8EncodedKeySpec(CryptoUtils.fromBase64(base64)));
        } catch (Exception e) {
            throw new CryptoException("私钥解析失败，需为 PKCS#8 格式: " + e.getMessage(), e);
        }
    }

    private PublicKey parsePublic(KeyType type, String base64) {
        try {
            KeyFactory factory = KeyFactory.getInstance(jcaKeyAlgorithm(type), CryptoProviders.BC);
            return factory.generatePublic(new X509EncodedKeySpec(CryptoUtils.fromBase64(base64)));
        } catch (Exception e) {
            throw new CryptoException("公钥解析失败，需为 X.509 格式: " + e.getMessage(), e);
        }
    }

    private String jcaKeyAlgorithm(KeyType type) {
        switch (type) {
            case ED25519:
                return "Ed25519";
            case SM2:
            case EC:
                return "EC";
            case RSA:
                return "RSA";
            default:
                throw new CryptoException("非对称密钥类型错误: " + type);
        }
    }

    public CryptoKey require(String keyId) {
        if (keyId == null || keyId.trim().isEmpty()) {
            throw new CryptoException("keyId 不能为空");
        }
        CryptoKey key = keys.get(keyId.trim());
        if (key == null) {
            throw new CryptoException("密钥不存在: " + keyId);
        }
        return key;
    }

    public CryptoKey require(String keyId, KeyType expected) {
        CryptoKey key = require(keyId);
        if (key.getType() != expected) {
            throw new CryptoException("密钥 " + keyId + " 类型为 " + key.getType() + "，但算法需要 " + expected);
        }
        return key;
    }

    public List<KeyInfo> list() {
        List<KeyInfo> result = new ArrayList<>();
        for (CryptoKey key : keys.values()) {
            result.add(new KeyInfo(key));
        }
        return result.stream()
                .sorted(Comparator.comparing(KeyInfo::getId))
                .collect(Collectors.toList());
    }

    public KeyInfo getInfo(String keyId) {
        return new KeyInfo(require(keyId));
    }

    public boolean exists(String keyId) {
        return keyId != null && keys.containsKey(keyId.trim());
    }
}

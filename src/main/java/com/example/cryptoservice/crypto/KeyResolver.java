package com.example.cryptoservice.crypto;

import com.example.cryptoservice.common.CryptoException;
import org.springframework.stereotype.Component;

import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * 统一解析 keyId 或请求内联密钥。内联密钥可被 crypto.policy.allow-inline-keys=false 关闭。
 */
@Component
public class KeyResolver {

    private final KeyRegistry keyRegistry;
    private final AlgorithmPolicy policy;

    public KeyResolver(KeyRegistry keyRegistry, AlgorithmPolicy policy) {
        this.keyRegistry = keyRegistry;
        this.policy = policy;
    }

    public byte[] resolveSecret(String keyId, String inlineBase64, KeyType expectedType, int expectedLength) {
        byte[] secret;
        if (keyId != null && !keyId.trim().isEmpty()) {
            CryptoKey key = keyRegistry.require(keyId, expectedType);
            secret = key.getSecret();
        } else if (inlineBase64 != null && !inlineBase64.trim().isEmpty()) {
            requireInlineAllowed();
            secret = CryptoUtils.fromBase64(inlineBase64);
        } else {
            throw new CryptoException("必须提供 keyId 或内联密钥");
        }
        if (secret == null) {
            throw new CryptoException("密钥不包含对称密钥材料");
        }
        if (expectedLength > 0 && secret.length != expectedLength) {
            throw new CryptoException("密钥长度不匹配，算法要求 " + (expectedLength * 8) + " 位，实际 "
                    + (secret.length * 8) + " 位");
        }
        return secret;
    }

    public PublicKey resolvePublicKey(String keyId, String inlineBase64, KeyType expectedType) {
        if (keyId != null && !keyId.trim().isEmpty()) {
            CryptoKey key = keyRegistry.require(keyId, expectedType);
            if (key.getPublicKey() == null) {
                throw new CryptoException("密钥 " + keyId + " 不包含公钥");
            }
            return key.getPublicKey();
        }
        if (inlineBase64 == null || inlineBase64.trim().isEmpty()) {
            throw new CryptoException("必须提供 keyId 或内联公钥");
        }
        requireInlineAllowed();
        return parsePublic(expectedType, inlineBase64);
    }

    public PrivateKey resolvePrivateKey(String keyId, String inlineBase64, KeyType expectedType) {
        if (keyId != null && !keyId.trim().isEmpty()) {
            CryptoKey key = keyRegistry.require(keyId, expectedType);
            if (key.getPrivateKey() == null) {
                throw new CryptoException("密钥 " + keyId + " 不包含私钥");
            }
            return key.getPrivateKey();
        }
        if (inlineBase64 == null || inlineBase64.trim().isEmpty()) {
            throw new CryptoException("必须提供 keyId 或内联私钥");
        }
        requireInlineAllowed();
        return parsePrivate(expectedType, inlineBase64);
    }

    private void requireInlineAllowed() {
        if (!policy.isInlineKeyAllowed()) {
            throw new CryptoException("服务已关闭内联密钥，请使用 keyId 引用托管密钥");
        }
    }

    private PublicKey parsePublic(KeyType type, String base64) {
        try {
            KeyFactory factory = KeyFactory.getInstance(jcaKeyAlgorithm(type), CryptoProviders.BC);
            return factory.generatePublic(new X509EncodedKeySpec(CryptoUtils.fromBase64(base64)));
        } catch (Exception e) {
            throw new CryptoException("内联公钥解析失败，需为 X.509 格式: " + e.getMessage(), e);
        }
    }

    private PrivateKey parsePrivate(KeyType type, String base64) {
        try {
            KeyFactory factory = KeyFactory.getInstance(jcaKeyAlgorithm(type), CryptoProviders.BC);
            return factory.generatePrivate(new PKCS8EncodedKeySpec(CryptoUtils.fromBase64(base64)));
        } catch (Exception e) {
            throw new CryptoException("内联私钥解析失败，需为 PKCS#8 格式: " + e.getMessage(), e);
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
}

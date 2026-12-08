package com.example.cryptoservice.crypto;

import com.example.cryptoservice.common.CryptoException;

import java.util.Arrays;

/**
 * 对称 AEAD 算法。全部自带完整性校验，IV/Nonce 固定 12 字节。
 */
public enum SymmetricAlgorithm {

    AES_GCM_128("AES-GCM-128", KeyType.AES, "AES", 16, "AES/GCM/NoPadding", "SunJCE", true),
    AES_GCM_256("AES-GCM-256", KeyType.AES, "AES", 32, "AES/GCM/NoPadding", "SunJCE", true),
    SM4_GCM("SM4-GCM", KeyType.SM4, "SM4", 16, "SM4/GCM/NoPadding", CryptoProviders.BC, true),
    CHACHA20_POLY1305("CHACHA20-POLY1305", KeyType.CHACHA20, "ChaCha20", 32,
            "ChaCha20-Poly1305", CryptoProviders.BC, false);

    private final String id;
    private final KeyType keyType;
    private final String keyAlgorithm;
    private final int keyLength;
    private final String transformation;
    private final String provider;
    private final boolean gcm;

    SymmetricAlgorithm(String id, KeyType keyType, String keyAlgorithm, int keyLength,
                       String transformation, String provider, boolean gcm) {
        this.id = id;
        this.keyType = keyType;
        this.keyAlgorithm = keyAlgorithm;
        this.keyLength = keyLength;
        this.transformation = transformation;
        this.provider = provider;
        this.gcm = gcm;
    }

    public String getId() {
        return id;
    }

    public KeyType getKeyType() {
        return keyType;
    }

    public String getKeyAlgorithm() {
        return keyAlgorithm;
    }

    public int getKeyLength() {
        return keyLength;
    }

    public String getTransformation() {
        return transformation;
    }

    public String getProvider() {
        return provider;
    }

    public boolean isGcm() {
        return gcm;
    }

    public static SymmetricAlgorithm from(String algorithm) {
        String normalized = AlgorithmPolicy.normalize(algorithm);
        for (SymmetricAlgorithm value : values()) {
            if (value.id.equals(normalized)) {
                return value;
            }
        }
        throw new CryptoException("不支持的对称算法: " + algorithm + "，可选值: " + Arrays.toString(ids()));
    }

    public static String[] ids() {
        return Arrays.stream(values()).map(SymmetricAlgorithm::getId).toArray(String[]::new);
    }
}

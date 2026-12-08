package com.example.cryptoservice.crypto;

import com.example.cryptoservice.common.CryptoException;

import java.util.Arrays;

public enum AsymmetricAlgorithm {

    RSA_OAEP_SHA256("RSA-OAEP-SHA256", KeyType.RSA),
    SM2("SM2", KeyType.SM2);

    private final String id;
    private final KeyType keyType;

    AsymmetricAlgorithm(String id, KeyType keyType) {
        this.id = id;
        this.keyType = keyType;
    }

    public String getId() {
        return id;
    }

    public KeyType getKeyType() {
        return keyType;
    }

    public static AsymmetricAlgorithm from(String algorithm) {
        String normalized = AlgorithmPolicy.normalize(algorithm);
        for (AsymmetricAlgorithm value : values()) {
            if (value.id.equals(normalized)) {
                return value;
            }
        }
        throw new CryptoException("不支持的非对称加密算法: " + algorithm + "，可选值: " + Arrays.toString(ids()));
    }

    public static String[] ids() {
        return Arrays.stream(values()).map(AsymmetricAlgorithm::getId).toArray(String[]::new);
    }
}

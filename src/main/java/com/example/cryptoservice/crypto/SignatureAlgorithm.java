package com.example.cryptoservice.crypto;

import com.example.cryptoservice.common.CryptoException;

import java.util.Arrays;

public enum SignatureAlgorithm {

    RSA_PSS_SHA256("RSA-PSS-SHA256", KeyType.RSA),
    ECDSA_SHA256("ECDSA-SHA256", KeyType.EC),
    ED25519("ED25519", KeyType.ED25519),
    SM2_SIGN("SM2-SIGN", KeyType.SM2);

    private final String id;
    private final KeyType keyType;

    SignatureAlgorithm(String id, KeyType keyType) {
        this.id = id;
        this.keyType = keyType;
    }

    public String getId() {
        return id;
    }

    public KeyType getKeyType() {
        return keyType;
    }

    public static SignatureAlgorithm from(String algorithm) {
        String normalized = AlgorithmPolicy.normalize(algorithm);
        for (SignatureAlgorithm value : values()) {
            if (value.id.equals(normalized)) {
                return value;
            }
        }
        throw new CryptoException("不支持的签名算法: " + algorithm + "，可选值: " + Arrays.toString(ids()));
    }

    public static String[] ids() {
        return Arrays.stream(values()).map(SignatureAlgorithm::getId).toArray(String[]::new);
    }
}

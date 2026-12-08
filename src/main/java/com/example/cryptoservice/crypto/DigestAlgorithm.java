package com.example.cryptoservice.crypto;

import com.example.cryptoservice.common.CryptoException;

import java.util.Arrays;

public enum DigestAlgorithm {

    SHA_256("SHA-256", "SHA-256"),
    SHA_384("SHA-384", "SHA-384"),
    SHA_512("SHA-512", "SHA-512"),
    SHA3_256("SHA3-256", "SHA3-256"),
    SHA3_384("SHA3-384", "SHA3-384"),
    SHA3_512("SHA3-512", "SHA3-512"),
    SM3("SM3", "SM3");

    private final String id;
    private final String jceName;

    DigestAlgorithm(String id, String jceName) {
        this.id = id;
        this.jceName = jceName;
    }

    public String getId() {
        return id;
    }

    public String getJceName() {
        return jceName;
    }

    public static DigestAlgorithm from(String algorithm) {
        String normalized = AlgorithmPolicy.normalize(algorithm);
        for (DigestAlgorithm value : values()) {
            if (value.id.equals(normalized)) {
                return value;
            }
        }
        throw new CryptoException("不支持的摘要算法: " + algorithm + "，可选值: " + Arrays.toString(ids()));
    }

    public static String[] ids() {
        return Arrays.stream(values()).map(DigestAlgorithm::getId).toArray(String[]::new);
    }
}

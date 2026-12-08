package com.example.cryptoservice.crypto;

import com.example.cryptoservice.common.CryptoException;

import java.util.Arrays;

public enum MacAlgorithm {

    HMAC_SHA256("HMAC-SHA256", "HmacSHA256"),
    HMAC_SM3("HMAC-SM3", "HmacSM3");

    private final String id;
    private final String jceName;

    MacAlgorithm(String id, String jceName) {
        this.id = id;
        this.jceName = jceName;
    }

    public String getId() {
        return id;
    }

    public String getJceName() {
        return jceName;
    }

    public static MacAlgorithm from(String algorithm) {
        String normalized = AlgorithmPolicy.normalize(algorithm);
        for (MacAlgorithm value : values()) {
            if (value.id.equals(normalized)) {
                return value;
            }
        }
        throw new CryptoException("不支持的 HMAC 算法: " + algorithm + "，可选值: " + Arrays.toString(ids()));
    }

    public static String[] ids() {
        return Arrays.stream(values()).map(MacAlgorithm::getId).toArray(String[]::new);
    }
}

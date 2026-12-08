package com.example.cryptoservice.crypto;

import com.example.cryptoservice.common.CryptoException;

import java.util.Arrays;

public enum PasswordAlgorithm {

    ARGON2ID("ARGON2ID"),
    BCRYPT("BCRYPT"),
    SCRYPT("SCRYPT"),
    PBKDF2_SHA256("PBKDF2-SHA256");

    private final String id;

    PasswordAlgorithm(String id) {
        this.id = id;
    }

    public String getId() {
        return id;
    }

    public static PasswordAlgorithm from(String algorithm) {
        String normalized = AlgorithmPolicy.normalize(algorithm);
        for (PasswordAlgorithm value : values()) {
            if (value.id.equals(normalized)) {
                return value;
            }
        }
        throw new CryptoException("不支持的口令算法: " + algorithm + "，可选值: " + Arrays.toString(ids()));
    }

    public static String[] ids() {
        return Arrays.stream(values()).map(PasswordAlgorithm::getId).toArray(String[]::new);
    }
}

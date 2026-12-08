package com.example.cryptoservice.crypto;

import com.example.cryptoservice.common.CryptoException;

import java.util.Arrays;

public enum KeyType {
    AES,
    SM4,
    CHACHA20,
    HMAC,
    RSA,
    EC,
    ED25519,
    SM2;

    public static KeyType from(String value) {
        if (value == null) {
            throw new CryptoException("密钥类型不能为空");
        }
        String normalized = value.trim().toUpperCase().replace('-', '_');
        for (KeyType type : values()) {
            if (type.name().equals(normalized)) {
                return type;
            }
        }
        throw new CryptoException("不支持的密钥类型: " + value + "，可选值: " + Arrays.toString(values()));
    }

    public boolean isSymmetric() {
        return this == AES || this == SM4 || this == CHACHA20 || this == HMAC;
    }

    public boolean isAsymmetric() {
        return !isSymmetric();
    }
}

package com.example.cryptoservice.crypto;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;

/**
 * 服务端托管的密钥。对称密钥只保存在内存中，不会通过查询接口返回。
 */
public class CryptoKey {

    private final String id;
    private final KeyType type;
    private final byte[] secret;
    private final PrivateKey privateKey;
    private final PublicKey publicKey;
    private final Instant createdAt;

    public CryptoKey(String id, KeyType type, byte[] secret, PrivateKey privateKey, PublicKey publicKey) {
        this.id = id;
        this.type = type;
        this.secret = secret;
        this.privateKey = privateKey;
        this.publicKey = publicKey;
        this.createdAt = Instant.now();
    }

    public String getId() {
        return id;
    }

    public KeyType getType() {
        return type;
    }

    public byte[] getSecret() {
        return secret;
    }

    public PrivateKey getPrivateKey() {
        return privateKey;
    }

    public PublicKey getPublicKey() {
        return publicKey;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}

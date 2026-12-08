package com.example.cryptoservice.crypto;

import lombok.Getter;

import java.time.Instant;

/**
 * 密钥元信息视图，不包含任何私钥或对称密钥材料。
 */
@Getter
public class KeyInfo {

    private final String id;
    private final String type;
    private final boolean hasPrivateKey;
    private final boolean hasPublicKey;
    private final String publicKey;
    private final Instant createdAt;

    public KeyInfo(CryptoKey key) {
        this.id = key.getId();
        this.type = key.getType().name();
        this.hasPrivateKey = key.getPrivateKey() != null;
        this.hasPublicKey = key.getPublicKey() != null;
        this.publicKey = key.getPublicKey() == null ? null : CryptoUtils.toBase64(key.getPublicKey().getEncoded());
        this.createdAt = key.getCreatedAt();
    }
}

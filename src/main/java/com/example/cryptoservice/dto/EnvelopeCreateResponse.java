package com.example.cryptoservice.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class EnvelopeCreateResponse {

    private String symmetricAlgorithm;
    private String keyEncryptionAlgorithm;
    private String publicKeyId;
    private String iv;
    private String aad;
    /**
     * 一次性数据密钥经公钥加密后的密文，Base64。
     */
    private String encryptedKey;
    /**
     * 业务数据密文（含 tag），Base64。
     */
    private String ciphertext;
}

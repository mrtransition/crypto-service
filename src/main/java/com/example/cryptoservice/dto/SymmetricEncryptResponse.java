package com.example.cryptoservice.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class SymmetricEncryptResponse {

    private String algorithm;
    private String keyId;
    /**
     * 12 字节 IV，Base64。
     */
    private String iv;
    private String aad;
    /**
     * 密文 + 认证 tag，Base64。
     */
    private String ciphertext;
}

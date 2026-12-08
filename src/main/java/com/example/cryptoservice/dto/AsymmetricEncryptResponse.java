package com.example.cryptoservice.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class AsymmetricEncryptResponse {

    private String algorithm;
    private String keyId;
    /**
     * 密文，Base64。
     */
    private String ciphertext;
}

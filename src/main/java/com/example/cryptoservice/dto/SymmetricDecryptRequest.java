package com.example.cryptoservice.dto;

import lombok.Data;

import javax.validation.constraints.NotBlank;

@Data
public class SymmetricDecryptRequest {

    @NotBlank
    private String algorithm;

    private String keyId;

    private String key;

    /**
     * 12 字节 IV/Nonce，Base64。
     */
    @NotBlank
    private String iv;

    private String aad;

    /**
     * 密文 + 认证 tag，Base64。
     */
    @NotBlank
    private String ciphertext;
}

package com.example.cryptoservice.dto;

import lombok.Data;

import javax.validation.constraints.NotBlank;

@Data
public class AsymmetricDecryptRequest {

    @NotBlank
    private String algorithm;

    private String keyId;

    /**
     * 内联私钥，PKCS#8 Base64。
     */
    private String privateKey;

    /**
     * 密文，Base64。
     */
    @NotBlank
    private String ciphertext;
}

package com.example.cryptoservice.dto;

import lombok.Data;

import javax.validation.constraints.NotBlank;

@Data
public class ImportKeyRequest {

    @NotBlank
    private String id;

    @NotBlank
    private String type;

    /**
     * 对称/HMAC 密钥，Base64。
     */
    private String secret;

    /**
     * PKCS#8 私钥，Base64 或 PEM。
     */
    private String privateKey;

    /**
     * X.509 公钥，Base64 或 PEM。
     */
    private String publicKey;
}

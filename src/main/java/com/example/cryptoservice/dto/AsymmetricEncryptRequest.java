package com.example.cryptoservice.dto;

import lombok.Data;

import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;

@Data
public class AsymmetricEncryptRequest {

    /**
     * RSA-OAEP-SHA256 / SM2
     */
    @NotBlank
    private String algorithm;

    private String keyId;

    /**
     * 内联公钥，X.509 Base64。
     */
    private String publicKey;

    /**
     * 明文，UTF-8 文本。非对称加密仅用于数字信封等小数据场景。
     */
    @NotNull
    private String plaintext;
}

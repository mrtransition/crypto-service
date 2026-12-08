package com.example.cryptoservice.dto;

import lombok.Data;

import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;

@Data
public class SignRequest {

    /**
     * RSA-PSS-SHA256 / ECDSA-SHA256 / ED25519 / SM2-SIGN
     */
    @NotBlank
    private String algorithm;

    private String keyId;

    private String privateKey;

    /**
     * 待签名数据，UTF-8 文本。
     */
    @NotNull
    private String data;
}

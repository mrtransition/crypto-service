package com.example.cryptoservice.dto;

import lombok.Data;

import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;

@Data
public class VerifyRequest {

    @NotBlank
    private String algorithm;

    private String keyId;

    private String publicKey;

    @NotNull
    private String data;

    /**
     * 签名值，Base64。
     */
    @NotBlank
    private String signature;
}

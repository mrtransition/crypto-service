package com.example.cryptoservice.dto;

import lombok.Data;

import javax.validation.constraints.NotBlank;

@Data
public class EnvelopeOpenRequest {

    @NotBlank
    private String encryptedKey;

    @NotBlank
    private String ciphertext;

    @NotBlank
    private String iv;

    @NotBlank
    private String symmetricAlgorithm;

    @NotBlank
    private String keyEncryptionAlgorithm;

    private String privateKeyId;

    private String privateKey;

    private String aad;
}

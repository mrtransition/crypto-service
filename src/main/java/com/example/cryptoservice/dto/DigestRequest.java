package com.example.cryptoservice.dto;

import lombok.Data;

import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;

@Data
public class DigestRequest {

    /**
     * SHA-256 / SHA-384 / SHA-512 / SHA3-256 / SHA3-384 / SHA3-512 / SM3
     */
    @NotBlank
    private String algorithm;

    @NotNull
    private String data;
}

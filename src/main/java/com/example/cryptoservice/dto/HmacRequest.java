package com.example.cryptoservice.dto;

import lombok.Data;

import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;

@Data
public class HmacRequest {

    /**
     * HMAC-SHA256 / HMAC-SM3
     */
    @NotBlank
    private String algorithm;

    private String keyId;

    private String key;

    @NotNull
    private String data;
}

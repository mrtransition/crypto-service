package com.example.cryptoservice.dto;

import lombok.Data;

import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;

@Data
public class PasswordVerifyRequest {

    @NotBlank
    private String algorithm;

    @NotBlank
    private String encoded;

    @NotNull
    private String password;
}

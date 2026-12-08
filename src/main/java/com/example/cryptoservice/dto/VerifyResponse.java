package com.example.cryptoservice.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class VerifyResponse {

    private String algorithm;
    private String keyId;
    private boolean valid;
}

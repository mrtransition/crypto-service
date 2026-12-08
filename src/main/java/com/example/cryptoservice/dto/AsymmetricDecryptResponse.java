package com.example.cryptoservice.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class AsymmetricDecryptResponse {

    private String algorithm;
    private String keyId;
    private String plaintext;
}

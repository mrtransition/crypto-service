package com.example.cryptoservice.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class HmacResponse {

    private String algorithm;
    private String keyId;
    private String hex;
    private String base64;
}

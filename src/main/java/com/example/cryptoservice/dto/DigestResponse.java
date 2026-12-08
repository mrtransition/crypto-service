package com.example.cryptoservice.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class DigestResponse {

    private String algorithm;
    private String hex;
    private String base64;
}

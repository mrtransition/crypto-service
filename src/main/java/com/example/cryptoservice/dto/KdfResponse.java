package com.example.cryptoservice.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class KdfResponse {

    private String algorithm;
    /**
     * 派生密钥，Base64。
     */
    private String key;
    private String salt;
    private int iterations;
    private int keyLengthBits;
}

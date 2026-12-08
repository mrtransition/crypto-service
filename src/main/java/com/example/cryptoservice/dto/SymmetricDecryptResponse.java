package com.example.cryptoservice.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class SymmetricDecryptResponse {

    private String algorithm;
    private String keyId;
    /**
     * 明文，UTF-8 文本。
     */
    private String plaintext;
}
